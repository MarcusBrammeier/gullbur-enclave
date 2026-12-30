//! Pending-transaction tracking handlers (`vault.list_pending_transactions`,
//! `vault.remove_pending_transaction`) and the best-effort recorder used by
//! the broadcast/send/swap handlers.
//!
//! Broadcast handlers (raw `vault.broadcast_transaction`, `vault.send_transaction`,
//! `vault.send_token`, `vault.replace_transaction` with `broadcast: true`, and
//! the multisig finalize → `vault.broadcast_transaction` flow) each call
//! [`record_pending_tx`] after a successful broadcast. Recording is best-effort:
//! a store failure is logged and never fails the broadcast.
//!
//! Entries live in the encrypted `pending_txs` section of `store.enc`
//! ([`vault_store::PendingTxEntry`]). `vault.list_pending_transactions`
//! reconciles each pending entry against the routed plugin's transaction
//! history (`WalletPlugin::get_transaction_history`): a matching txid with
//! status `Confirmed { confirmations >= 1 }` flips the entry to `confirmed`, a
//! `Failed` history row flips it to `dropped`, and entries older than
//! [`PENDING_TX_TTL_SECONDS`] (7 days) are pruned. Per-entry reconciliation
//! failures are non-fatal: the entry stays `pending` with `last_checked` set.

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::RwLock;
use wallet_plugin::{Account, TxStatus};

use crate::SeedPersistence;
use crate::host::PluginHost;
use crate::store::{PendingTxEntry, PendingTxKind, PendingTxStatus};

use super::register::Ctx;

/// Pending entries older than this (7 days) are pruned from the store.
pub const PENDING_TX_TTL_SECONDS: u64 = 7 * 24 * 60 * 60;

/// History page size requested per pending entry during reconciliation.
const PENDING_HISTORY_LIMIT: u32 = 50;

fn store_error(error: impl std::fmt::Display) -> RpcError {
    RpcError::new(-32000, format!("Vault store error: {error}"))
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn required_txid(params: &Value) -> Result<String, RpcError> {
    match params.get("txid") {
        Some(Value::String(value)) => {
            let txid = value.trim();
            if txid.is_empty() {
                return Err(RpcError::new(-32602, "txid must be a non-empty string"));
            }
            Ok(txid.to_string())
        }
        _ => Err(RpcError::new(-32602, "txid must be a string")),
    }
}

fn optional_string(params: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = params.get(*key).and_then(Value::as_str) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn optional_amount(params: &Value) -> Option<String> {
    match params.get("amount") {
        Some(Value::String(value)) if !value.trim().is_empty() => Some(value.trim().to_string()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    }
}

fn optional_kind(params: &Value) -> Option<PendingTxKind> {
    match params.get("kind").and_then(Value::as_str) {
        Some("native") => Some(PendingTxKind::Native),
        Some("token") => Some(PendingTxKind::Token),
        Some("multisig") => Some(PendingTxKind::Multisig),
        Some("replace") => Some(PendingTxKind::Replace),
        _ => None,
    }
}

/// Build a pending entry for a broadcast result. Owner address and metadata
/// come from optional handler params (`from`/`address`, `amount`, `asset`/
/// `token`, `kind`); unknown fields default sensibly and never block recording.
fn build_broadcast_entry(
    txid: String,
    network: String,
    address: Option<String>,
    kind: PendingTxKind,
    amount: Option<String>,
    asset: Option<String>,
) -> PendingTxEntry {
    PendingTxEntry {
        txid,
        network,
        address: address.unwrap_or_default(),
        kind,
        amount,
        asset,
        created_at: unix_seconds(),
        status: PendingTxStatus::Pending,
        last_checked: None,
    }
}

/// Best-effort persistence of a pending entry after a successful broadcast.
/// Any store error is logged and swallowed: the broadcast has already
/// succeeded and must not be reported as failed because bookkeeping failed.
pub(super) async fn record_pending_tx(
    persistence: &SeedPersistence,
    store_lock: &Arc<tokio::sync::Mutex<()>>,
    entry: PendingTxEntry,
) {
    let txid = entry.txid.clone();
    let _guard = store_lock.lock().await;
    let result = persistence.open_store_for_write().and_then(|mut store| {
        store
            .add_pending_tx(entry)
            .map_err(|e| crate::VaultError::StoreError(e.to_string()))?;
        store
            .save()
            .map_err(|e| crate::VaultError::StoreError(e.to_string()))
    });
    if let Err(error) = result {
        tracing::warn!("failed to record pending transaction {txid}: {error}");
    }
}

/// Record a raw `vault.broadcast_transaction` result. Exposed for `send.rs`.
pub(super) async fn record_raw_broadcast(
    persistence: &SeedPersistence,
    store_lock: &Arc<tokio::sync::Mutex<()>>,
    params: &Value,
    txid: String,
    network: String,
    is_multisig_owner: bool,
) {
    let address = optional_string(params, &["from", "address", "owner"]);
    let asset = optional_string(params, &["asset", "token"]);
    let amount = optional_amount(params);
    let kind = optional_kind(params).unwrap_or_else(|| {
        if is_multisig_owner {
            PendingTxKind::Multisig
        } else if asset.is_some() {
            PendingTxKind::Token
        } else {
            PendingTxKind::Native
        }
    });
    let entry = build_broadcast_entry(txid, network, address, kind, amount, asset);
    record_pending_tx(persistence, store_lock, entry).await;
}

/// Record a `vault.send_transaction` native send.
pub(super) async fn record_native_send(
    persistence: &SeedPersistence,
    store_lock: &Arc<tokio::sync::Mutex<()>>,
    txid: String,
    network: String,
    from: String,
    amount: String,
) {
    let entry = build_broadcast_entry(
        txid,
        network,
        Some(from),
        PendingTxKind::Native,
        Some(amount),
        None,
    );
    record_pending_tx(persistence, store_lock, entry).await;
}

/// Record a `vault.send_token` ERC-20 transfer.
#[allow(clippy::too_many_arguments)]
pub(super) async fn record_token_send(
    persistence: &SeedPersistence,
    store_lock: &Arc<tokio::sync::Mutex<()>>,
    txid: String,
    network: String,
    from: String,
    amount: String,
    token: String,
) {
    let entry = build_broadcast_entry(
        txid,
        network,
        Some(from),
        PendingTxKind::Token,
        Some(amount),
        Some(token),
    );
    record_pending_tx(persistence, store_lock, entry).await;
}

/// Record a `vault.replace_transaction` broadcast replacement (`broadcast: true`).
pub(super) async fn record_replacement(
    persistence: &SeedPersistence,
    store_lock: &Arc<tokio::sync::Mutex<()>>,
    params: &Value,
    txid: String,
    network: String,
) {
    let address = optional_string(params, &["from", "address", "owner"]);
    let asset = optional_string(params, &["asset", "token"]);
    let amount = optional_amount(params);
    let entry = build_broadcast_entry(
        txid,
        network,
        address,
        PendingTxKind::Replace,
        amount,
        asset,
    );
    record_pending_tx(persistence, store_lock, entry).await;
}

/// Ask the routed plugin for recent history of the entry's owner address and
/// map a matching txid to its tracked status. `Ok(None)` means the txid is not
/// in the returned history yet (keep pending).
async fn reconcile_entry(
    plugin_host: &Arc<RwLock<PluginHost>>,
    entry: &PendingTxEntry,
) -> Result<Option<PendingTxStatus>, wallet_plugin::PluginError> {
    if entry.address.trim().is_empty() {
        return Ok(None);
    }
    let account = Account {
        id: format!("pending:{}", entry.txid),
        network: entry.network.clone(),
        address: entry.address.clone(),
        path: None,
        label: None,
        index: 0,
        watch_only: true,
        multisig: None,
        hardware: None,
    };
    let host = plugin_host.read().await;
    let records = host
        .get_transaction_history(&account, &entry.network, PENDING_HISTORY_LIMIT)
        .await?;
    Ok(records
        .iter()
        .find(|record| record.txid == entry.txid)
        .map(|record| match &record.status {
            TxStatus::Confirmed { confirmations } if *confirmations >= 1 => {
                PendingTxStatus::Confirmed
            }
            TxStatus::Confirmed { .. } | TxStatus::Pending => PendingTxStatus::Pending,
            TxStatus::Failed { .. } => PendingTxStatus::Dropped,
        }))
}

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.list_pending_transactions ─────────────────────────────────
    // Protected like vault.get_transaction_history: entries contain per-address
    // activity (txids, owner addresses, amounts) and reconciliation queries the
    // plugin network layer. Reads the encrypted store, reconciles pending rows
    // (non-fatal per entry), prunes rows older than the 7-day TTL, persists
    // status/last_checked changes, and returns `{entries: [...]}` newest first.
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        handler.register("vault.list_pending_transactions", move |_params: Value| {
            let ph = Arc::clone(&ph);
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            async move {
                let now = unix_seconds();

                // Snapshot the current entries under the store lock, then
                // release it before any network work.
                let entries = {
                    let _guard = lock.lock().await;
                    let store = persistence.open_store_for_read().map_err(store_error)?;
                    store.pending_txs().map_err(store_error)?
                };
                if entries.is_empty() {
                    return Ok(json!({ "entries": [] }));
                }

                let ttl_cutoff = now.saturating_sub(PENDING_TX_TTL_SECONDS);
                let mut kept = Vec::with_capacity(entries.len());
                let mut removed_txids = Vec::new();
                let mut updates = Vec::new();

                for mut entry in entries {
                    if entry.created_at.saturating_add(PENDING_TX_TTL_SECONDS) < now
                        || entry.created_at < ttl_cutoff
                    {
                        removed_txids.push(entry.txid);
                        continue;
                    }
                    if entry.status == PendingTxStatus::Pending {
                        match reconcile_entry(&ph, &entry).await {
                            Ok(Some(status)) => {
                                entry.status = status;
                            }
                            Ok(None) => {}
                            Err(error) => {
                                tracing::warn!(
                                    "pending tx {} reconciliation failed ({}): {error}",
                                    entry.txid,
                                    entry.network
                                );
                            }
                        }
                        entry.last_checked = Some(now);
                        updates.push(entry.clone());
                    }
                    kept.push(entry);
                }

                if !removed_txids.is_empty() || !updates.is_empty() {
                    let _guard = lock.lock().await;
                    let mut store = persistence.open_store_for_write().map_err(store_error)?;
                    for txid in &removed_txids {
                        store.remove_pending_tx(txid).map_err(store_error)?;
                    }
                    for entry in &updates {
                        store
                            .update_pending_tx(entry.clone())
                            .map_err(store_error)?;
                    }
                    store.save().map_err(store_error)?;
                }

                kept.sort_by(|a, b| {
                    b.created_at
                        .cmp(&a.created_at)
                        .then_with(|| a.txid.cmp(&b.txid))
                });
                let entries = serde_json::to_value(kept)
                    .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))?;
                Ok(json!({ "entries": entries }))
            }
        });
    }

    // ── vault.remove_pending_transaction ────────────────────────────────
    // Protected (dismisses an entry from the tracked list); unknown txid → -32602.
    {
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        handler.register("vault.remove_pending_transaction", move |params: Value| {
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            async move {
                let txid = required_txid(&params)?;
                let _guard = lock.lock().await;
                let mut store = persistence.open_store_for_write().map_err(store_error)?;
                let removed = store.remove_pending_tx(&txid).map_err(store_error)?;
                if removed.is_none() {
                    return Err(RpcError::new(
                        -32602,
                        format!("unknown pending transaction: {txid}"),
                    ));
                }
                store.save().map_err(store_error)?;
                Ok(json!({
                    "success": true,
                    "txid": txid,
                }))
            }
        });
    }
}
