//! Background sync worker: walks new blocks through the daemon, scans every
//! transaction for each registered account with
//! [`plugin_xmr::scan::scan_transaction`], and persists outputs + cursor.
//!
//! Per-account cursors are independent because accounts register at different
//! heights. Each chunk is persisted atomically before the next one starts, so
//! a daemon failure only stops progress at a chunk boundary and the next poll
//! resumes from the persisted cursor.

use std::collections::HashMap;
use std::time::Duration;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use plugin_xmr::decode_standard_address_pub;
use plugin_xmr::scan::scan_transaction;

use crate::daemon::DaemonClient;
use crate::error::LwsError;
use crate::state::{AppState, parse_view_scalar};
use crate::storage::{AccountRecord, StoredOutput};

/// Blocks fetched/scanned per persisted chunk.
pub const SYNC_CHUNK_BLOCKS: u64 = 16;
/// Maximum transaction hashes per legacy `/get_transactions` call.
pub const TX_BATCH_SIZE: usize = 50;

/// Result of one [`sync_once`] pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Daemon `get_info.height` seen at the start of the pass (blocks).
    pub chain_height: u64,
    /// Total blocks advanced across all accounts in this pass.
    pub blocks_scanned: u64,
    /// Newly added owned outputs across all accounts.
    pub outputs_found: usize,
    /// Per-account / daemon errors (never contain view keys).
    pub errors: Vec<String>,
}

/// Inclusive block ranges covering `from..=to`, each at most `chunk` blocks.
/// Pure.
pub fn chunk_ranges(from: u64, to: u64, chunk: u64) -> Vec<(u64, u64)> {
    let mut ranges = Vec::new();
    if chunk == 0 || from > to {
        return ranges;
    }
    let mut start = from;
    loop {
        let end = start.saturating_add(chunk - 1).min(to);
        ranges.push((start, end));
        if end >= to {
            break;
        }
        start = end.saturating_add(1);
    }
    ranges
}

/// First block height an account still needs scanned. `scanned_to` is an
/// exclusive cursor; `start_height` is the floor for freshly registered
/// accounts. Pure.
pub fn scan_from(record: &AccountRecord) -> u64 {
    record.scanned_to.max(record.start_height)
}

fn decompress_point(bytes: &[u8; 32], what: &str) -> Result<EdwardsPoint, LwsError> {
    CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or_else(|| LwsError::Scan(format!("{what} is not a valid Edwards point")))
}

/// Scan blocks `from..=to` for one account and return newly owned outputs
/// with their block height and timestamp.
///
/// Blocks are fetched sequentially (chunk sizes are small), their tx hashes
/// deduplicated, transactions batch-fetched (≤ [`TX_BATCH_SIZE`] hashes per
/// legacy `/get_transactions` call), and each transaction scanned locally with
/// the primary address `(0, 0)`.
async fn scan_range(
    daemon: &DaemonClient,
    view_secret: &Scalar,
    spend_pub: &EdwardsPoint,
    view_pub: &EdwardsPoint,
    from: u64,
    to: u64,
) -> Result<Vec<StoredOutput>, LwsError> {
    let mut hash_heights: HashMap<[u8; 32], (u64, Option<u64>)> = HashMap::new();
    let mut ordered_hashes: Vec<[u8; 32]> = Vec::new();
    for height in from..=to {
        let block = daemon.get_block(height).await?;
        for hash in block.tx_hashes {
            if hash_heights
                .insert(hash, (height, block.timestamp))
                .is_none()
            {
                ordered_hashes.push(hash);
            }
        }
    }

    let mut found = Vec::new();
    for batch in ordered_hashes.chunks(TX_BATCH_SIZE) {
        let transactions = daemon.get_transactions(batch).await?;
        for (txid, tx) in transactions {
            let (height, timestamp) = hash_heights.get(&txid).copied().ok_or_else(|| {
                LwsError::Daemon(format!(
                    "daemon returned transaction {} outside the requested block range",
                    hex::encode(txid)
                ))
            })?;
            let owned = scan_transaction(view_secret, spend_pub, view_pub, &tx, txid, &[(0, 0)])
                .map_err(|error| LwsError::Scan(error.to_string()))?;
            for output in owned {
                found.push(StoredOutput::from_owned(output, height, timestamp));
            }
        }
    }
    Ok(found)
}

async fn scan_account(
    state: &AppState,
    address: &str,
    record: &AccountRecord,
    chain_height: u64,
    report: &mut SyncReport,
) {
    let tip = chain_height.saturating_sub(1);
    let cursor = scan_from(record);
    let floor = tip.saturating_sub(state.max_scan_window());
    let cursor = cursor.max(floor);
    if cursor > tip {
        return;
    }
    let (spend_bytes, view_bytes) = match decode_standard_address_pub(address, "") {
        Ok(keys) => keys,
        Err(error) => {
            report.errors.push(format!(
                "account address is not a valid standard address: {error}"
            ));
            tracing::warn!("lws sync: skipping account with invalid address");
            return;
        }
    };
    let spend_pub = match decompress_point(&spend_bytes, "address spend key") {
        Ok(point) => point,
        Err(error) => {
            report.errors.push(error.to_string());
            return;
        }
    };
    let view_pub = match decompress_point(&view_bytes, "address view key") {
        Ok(point) => point,
        Err(error) => {
            report.errors.push(error.to_string());
            return;
        }
    };
    let view_secret = match parse_view_scalar(&record.view_key_hex) {
        Ok(scalar) => scalar,
        Err(error) => {
            report.errors.push(error.to_string());
            return;
        }
    };

    for (from, to) in chunk_ranges(cursor, tip, SYNC_CHUNK_BLOCKS) {
        match scan_range(
            state.daemon(),
            &view_secret,
            &spend_pub,
            &view_pub,
            from,
            to,
        )
        .await
        {
            Ok(new_outputs) => {
                let next_cursor = to.saturating_add(1);
                match state.record_scanned(address, &new_outputs, next_cursor) {
                    Ok(added) => {
                        report.blocks_scanned = report
                            .blocks_scanned
                            .saturating_add(to.saturating_sub(from).saturating_add(1));
                        report.outputs_found = report.outputs_found.saturating_add(added);
                    }
                    Err(error) => {
                        report
                            .errors
                            .push(format!("failed to persist scan progress: {error}"));
                        tracing::warn!("lws sync: failed to persist scan progress: {error}");
                        return;
                    }
                }
            }
            Err(error) => {
                report
                    .errors
                    .push(format!("scan {from}..={to} failed: {error}"));
                tracing::warn!("lws sync: scan {from}..={to} failed: {error}");
                return;
            }
        }
    }
}

/// Perform one sync pass for all registered accounts. Never panics; daemon or
/// per-account errors are collected in [`SyncReport::errors`] and leave the
/// last successfully persisted cursor in place.
pub async fn sync_once(state: &AppState) -> SyncReport {
    let mut report = SyncReport::default();
    let chain_height = match state.daemon().get_info_height().await {
        Ok(height) => height,
        Err(error) => {
            report
                .errors
                .push(format!("daemon get_info failed: {error}"));
            tracing::warn!("lws sync: daemon unavailable: {error}");
            return report;
        }
    };
    state.set_chain_height(chain_height);
    report.chain_height = chain_height;

    for (address, record) in state.accounts_snapshot() {
        scan_account(state, &address, &record, chain_height, &mut report).await;
    }
    report
}

/// Worker loop: sync, then sleep `poll_secs` or wake early on
/// [`AppState::notify_scan`] (new registration).
pub async fn run_worker(state: AppState, poll_secs: u64) {
    let period = Duration::from_secs(poll_secs.max(1));
    loop {
        let report = sync_once(&state).await;
        if !report.errors.is_empty() {
            tracing::warn!(
                "lws sync finished with {} error(s) at chain height {}",
                report.errors.len(),
                report.chain_height
            );
        }
        tokio::select! {
            () = tokio::time::sleep(period) => {}
            () = state.wait_notified() => {}
        }
    }
}

/// Spawn [`run_worker`] on the current tokio runtime.
pub fn spawn_worker(state: AppState, poll_secs: u64) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_worker(state, poll_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(start_height: u64, scanned_to: u64) -> AccountRecord {
        AccountRecord {
            view_key_hex: "00".repeat(32),
            start_height,
            created_at: 0,
            scanned_to,
            generated_locally: true,
        }
    }

    #[test]
    fn chunk_ranges_cover_inclusive_range_without_overlap() {
        assert_eq!(chunk_ranges(5, 4, 16), Vec::new());
        assert_eq!(chunk_ranges(0, 0, 16), vec![(0, 0)]);
        assert_eq!(chunk_ranges(1, 5, 16), vec![(1, 5)]);
        assert_eq!(chunk_ranges(1, 16, 16), vec![(1, 16)]);
        assert_eq!(chunk_ranges(1, 17, 16), vec![(1, 16), (17, 17)]);
        assert_eq!(
            chunk_ranges(0, 49, 16),
            vec![(0, 15), (16, 31), (32, 47), (48, 49)]
        );
        assert_eq!(chunk_ranges(0, 10, 0), Vec::new());
    }

    #[test]
    fn scan_from_uses_cursor_with_start_height_floor() {
        assert_eq!(scan_from(&record(0, 0)), 0);
        assert_eq!(scan_from(&record(100, 100)), 100);
        assert_eq!(scan_from(&record(100, 150)), 150);
        assert_eq!(scan_from(&record(120, 100)), 120);
    }

    #[test]
    fn tx_batch_size_matches_protocol_limit() {
        assert_eq!(TX_BATCH_SIZE, 50);
    }
}
