//! Local XMR scanner: daemon-only balance and history.
//!
//! Walks a block range through `monerod`'s JSON-RPC `get_block` (block header +
//! tx hash list), batch-fetches the referenced transactions through the legacy
//! `/get_transactions` endpoint (up to 100 hashes per call), and scans each
//! transaction locally with the cached view secret (`scan::scan_transaction`).
//! No wallet-rpc and no spend key are involved; the view secret never leaves
//! the process.

use std::collections::{HashMap, HashSet};

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use serde_json::Value;
use wallet_plugin::{PluginError, TxRecord, TxStatus};

use crate::daemon_rpc_with;
use crate::scan::{self, OwnedOutput};
use crate::tx_format::Transaction;

/// Confirmations required before an output counts as unlocked/spendable.
pub const MONERO_CONFIRMATIONS: u64 = 10;

/// Blocks walked per scan chunk (bounds the in-flight hash→height map).
const SCAN_CHUNK_BLOCKS: usize = 16;
/// Maximum concurrent `get_block` RPC calls.
///
/// Public nodes reset connections when a burst of new sockets lands at once
/// ("Connection reset by peer" at 8 parallel); 4 with retries is reliable.
const BLOCK_CONCURRENCY: usize = 4;
/// Attempts per daemon URL before failing over (transient resets are common).
const DAEMON_ATTEMPTS: u32 = 3;
/// Maximum tx hashes per legacy `/get_transactions` call.
const TX_BATCH_SIZE: usize = 50;
/// Maximum concurrent `/get_transactions` batch calls.
const TX_BATCH_CONCURRENCY: usize = 4;

/// Tx-hash list returned for one block.
type BlockHashes = Vec<[u8; 32]>;
/// `(height, tx hashes)` produced by one block-fetch task.
type BlockFetchResult = Result<(u64, BlockHashes), PluginError>;
/// `(txid, transaction)` pairs produced by one batch-fetch task.
type FetchedTransactions = Vec<([u8; 32], Transaction)>;
/// Result of one transaction-batch fetch task.
type TxBatchResult = Result<FetchedTransactions, PluginError>;

/// An owned output discovered by the local scanner together with the height of
/// the block that contains its transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedOutput {
    pub output: OwnedOutput,
    pub height: u64,
}

/// Incremental per-address scan cache held by [`crate::XmrPlugin`].
#[derive(Clone, Debug, Default)]
pub struct ScanCache {
    /// Highest block height scanned into `outputs` (0 before the first scan).
    pub scanned_to: u64,
    /// Every owned output discovered so far, sorted by `(height, txid, index)`.
    pub outputs: Vec<ScannedOutput>,
    /// Outpoints `(txid, output_index)` spent by transactions this process
    /// built and successfully broadcast, plus any output proven spent via a
    /// known key image (`known_key_images` + daemon `is_key_image_spent` or a
    /// matching on-chain input key image).
    pub spent: HashSet<([u8; 32], u32)>,
    /// First height ever scanned for this account (wallet start height). A
    /// fresh scan derives its start from this when present instead of the
    /// hardcoded lookback; a reorg rescan rewinds to it.
    pub start_height: Option<u64>,
    /// Hash of the canonical block at `scanned_to`, used to detect a chain
    /// reorganisation on the next scan (a mismatch forces a rescan from
    /// `start_height`).
    pub tip_hash: Option<[u8; 32]>,
    /// Key images `(txid, output_index) -> key image` learned when this
    /// process signed/spent an output. Used for spent detection against the
    /// daemon's `is_key_image_spent` (the view key alone cannot derive key
    /// images for outputs that were never spent through this plugin).
    pub known_key_images: HashMap<([u8; 32], u32), [u8; 32]>,
}

/// Output unlock_time values at or above this are Unix timestamps, not block
/// heights (Monero consensus: any value >= 500_000_000 is a timestamp).
pub const UNLOCK_TIME_TIMESTAMP_THRESHOLD: u64 = 500_000_000;

/// Whether an output with `unlock_time` is spendable in a block at height
/// `tip` whose timestamp is `tip_time` (seconds since the Unix epoch).
///
/// Values below the timestamp threshold are block heights; values at or above
/// it are Unix timestamps and must be compared against block time — treating
/// them as heights (the old code) locks such outputs effectively forever.
pub(crate) fn unlock_time_reached(unlock_time: u64, tip: u64, tip_time: u64) -> bool {
    if unlock_time == 0 {
        return true;
    }
    if unlock_time < UNLOCK_TIME_TIMESTAMP_THRESHOLD {
        unlock_time <= tip
    } else {
        unlock_time <= tip_time
    }
}

/// Version tag of the persisted scan-state JSON envelope.
pub(crate) const SCAN_STATE_VERSION: u64 = 1;
/// AAD binding the encrypted scan-state file to its context.
pub(crate) const SCAN_STATE_AAD: &[u8] = b"xmr-scan-state";

/// How [`crate::XmrPlugin::scan_account_outputs`] should proceed for the
/// current cache entry at `tip`. Pure; persistence never changes the rules.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ScanDecision {
    /// Cache is already at the tip: reuse it without scanning.
    Cached {
        outputs: Vec<ScannedOutput>,
        spent: HashSet<([u8; 32], u32)>,
    },
    /// Scan from `from_height..=tip`, optionally replacing cached outputs
    /// (an explicit `GULLBUR_XMR_SCAN_FROM` override forces a fresh start)
    /// while always preserving the spent outpoint set.
    Scan {
        from_height: u64,
        cached_outputs: Vec<ScannedOutput>,
        spent: HashSet<([u8; 32], u32)>,
        replace_outputs: bool,
    },
}

/// Decide whether to reuse the cache or scan, honouring an explicit
/// `GULLBUR_XMR_SCAN_FROM` override even when the persisted/cached entry
/// already covers `tip`. Pure.
pub(crate) fn decide_scan(
    entry: Option<&ScanCache>,
    tip: u64,
    override_start: Option<u64>,
    fresh_start: u64,
) -> ScanDecision {
    if let Some(start) = override_start {
        return ScanDecision::Scan {
            from_height: start.min(tip),
            cached_outputs: Vec::new(),
            spent: entry.map(|e| e.spent.clone()).unwrap_or_default(),
            replace_outputs: true,
        };
    }
    match entry {
        Some(entry) if entry.scanned_to >= tip => ScanDecision::Cached {
            outputs: entry.outputs.clone(),
            spent: entry.spent.clone(),
        },
        Some(entry) => ScanDecision::Scan {
            from_height: entry.scanned_to.saturating_add(1),
            cached_outputs: entry.outputs.clone(),
            spent: entry.spent.clone(),
            replace_outputs: false,
        },
        None => ScanDecision::Scan {
            from_height: fresh_start.min(tip),
            cached_outputs: Vec::new(),
            spent: HashSet::new(),
            replace_outputs: false,
        },
    }
}

/// Serialize the whole scan cache to the persisted JSON envelope:
/// `{version: 1, accounts: {<address>: {scanned_to, outputs: [{height,
/// output: {...}}], spent: [[txid_hex, output_index], ...]}}}`. Pure.
pub(crate) fn encode_scan_state(caches: &HashMap<String, ScanCache>) -> Value {
    let mut keys: Vec<&String> = caches.keys().collect();
    keys.sort();
    let mut accounts = serde_json::Map::new();
    for key in keys {
        let entry = &caches[key];
        let outputs: Vec<Value> = entry
            .outputs
            .iter()
            .map(|scanned| {
                let output = &scanned.output;
                serde_json::json!({
                    "height": scanned.height,
                    "output": {
                        "txid": hex::encode(output.txid),
                        "output_index": output.output_index,
                        "amount": output.amount,
                        "amount_key": hex::encode(output.amount_key),
                        "mask": hex::encode(output.mask),
                        "one_time_key": hex::encode(output.one_time_key),
                        "tweak": hex::encode(output.tweak),
                        "subaddress_major": output.subaddress_major,
                        "subaddress_minor": output.subaddress_minor,
                        "unlock_time": output.unlock_time,
                        "global_index": output.global_index,
                        "commitment": hex::encode(output.commitment),
                        "spent": output.spent,
                    }
                })
            })
            .collect();
        let mut spent: Vec<(String, u32)> = entry
            .spent
            .iter()
            .map(|(txid, output_index)| (hex::encode(txid), *output_index))
            .collect();
        spent.sort();
        let mut known_key_images: Vec<(String, [u8; 32])> = entry
            .known_key_images
            .iter()
            .map(|((txid, output_index), key_image)| {
                (
                    format!("{}:{}", hex::encode(txid), output_index),
                    *key_image,
                )
            })
            .collect();
        known_key_images.sort_by(|a, b| a.0.cmp(&b.0));
        accounts.insert(
            key.clone(),
            serde_json::json!({
                "scanned_to": entry.scanned_to,
                "start_height": entry.start_height,
                "tip_hash": entry.tip_hash.as_ref().map(hex::encode),
                "known_key_images": known_key_images
                    .into_iter()
                    .map(|(outpoint, ki)| serde_json::json!([outpoint, hex::encode(ki)]))
                    .collect::<Vec<_>>(),
                "outputs": outputs,
                "spent": spent,
            }),
        );
    }
    serde_json::json!({
        "version": SCAN_STATE_VERSION,
        "accounts": accounts,
    })
}

fn decode_hash32_field(obj: &Value, key: &str) -> Result<[u8; 32], String> {
    let Some(field) = obj.get(key) else {
        return Ok([0u8; 32]);
    };
    if field.is_null() {
        return Ok([0u8; 32]);
    }
    let text = field
        .as_str()
        .ok_or_else(|| format!("'{key}' must be a hex string"))?;
    let bytes = hex::decode(text.trim()).map_err(|e| format!("invalid '{key}' hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "'{key}' must be 32 bytes (64 hex characters), got {} bytes",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_u64_field(obj: &Value, key: &str) -> Result<u64, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(value) => value
            .as_u64()
            .ok_or_else(|| format!("'{key}' must be a non-negative integer")),
    }
}

fn decode_u32_field(obj: &Value, key: &str) -> Result<u32, String> {
    let value = decode_u64_field(obj, key)?;
    u32::try_from(value).map_err(|_| format!("'{key}' {value} exceeds u32"))
}

fn decode_bool_field(obj: &Value, key: &str) -> Result<bool, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("'{key}' must be a boolean")),
    }
}

fn decode_global_index(obj: &Value) -> Result<Option<u64>, String> {
    match obj.get("global_index") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| "'global_index' must be null or a non-negative integer".to_string()),
    }
}

fn decode_scanned_output(value: &Value) -> Result<ScannedOutput, String> {
    if !value.is_object() {
        return Err("scan-state output entry must be an object".into());
    }
    let output_value = value
        .get("output")
        .ok_or_else(|| "scan-state output entry missing 'output'".to_string())?;
    if !output_value.is_object() {
        return Err("scan-state 'output' must be an object".into());
    }
    let height = decode_u64_field(value, "height")?;
    let output = OwnedOutput {
        txid: decode_hash32_field(output_value, "txid")?,
        output_index: decode_u32_field(output_value, "output_index")?,
        amount: decode_u64_field(output_value, "amount")?,
        amount_key: decode_hash32_field(output_value, "amount_key")?,
        mask: decode_hash32_field(output_value, "mask")?,
        one_time_key: decode_hash32_field(output_value, "one_time_key")?,
        tweak: decode_hash32_field(output_value, "tweak")?,
        subaddress_major: decode_u32_field(output_value, "subaddress_major")?,
        subaddress_minor: decode_u32_field(output_value, "subaddress_minor")?,
        unlock_time: decode_u64_field(output_value, "unlock_time")?,
        global_index: decode_global_index(output_value)?,
        commitment: decode_hash32_field(output_value, "commitment")?,
        spent: decode_bool_field(output_value, "spent")?,
    };
    Ok(ScannedOutput { output, height })
}

/// Parse the persisted JSON envelope back into a scan cache. Missing optional
/// fields default (`scanned_to` 0, `outputs`/`spent` empty, zeroed 32-byte
/// fields) so entries written by older/newer versions degrade gracefully;
/// malformed hex/types are errors. Pure.
pub(crate) fn decode_scan_state(value: &Value) -> Result<HashMap<String, ScanCache>, String> {
    if let Some(version) = value.get("version")
        && !version.is_null()
    {
        let version = version
            .as_u64()
            .ok_or_else(|| "'version' must be a non-negative integer".to_string())?;
        if version != SCAN_STATE_VERSION {
            return Err(format!("unsupported scan-state version {version}"));
        }
    }
    let accounts = match value.get("accounts") {
        None | Some(Value::Null) => return Ok(HashMap::new()),
        Some(accounts) => accounts
            .as_object()
            .ok_or_else(|| "'accounts' must be an object".to_string())?,
    };
    let mut out = HashMap::with_capacity(accounts.len());
    for (address, entry) in accounts {
        if !entry.is_object() {
            return Err(format!(
                "scan-state entry for '{address}' must be an object"
            ));
        }
        let scanned_to = decode_u64_field(entry, "scanned_to")?;
        let start_height = match entry.get("start_height") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_u64()
                    .ok_or_else(|| format!("'start_height' for '{address}' must be an integer"))?,
            ),
        };
        let tip_hash = match entry.get("tip_hash") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => Some(
                decode_hash32_field(&serde_json::json!({ "h": text }), "h").or_else(
                    |_| -> Result<[u8; 32], String> {
                        let b = hex::decode(text.trim()).map_err(|e| e.to_string())?;
                        if b.len() != 32 {
                            return Err("tip_hash must be 32 bytes".into());
                        }
                        let mut h = [0u8; 32];
                        h.copy_from_slice(&b);
                        Ok(h)
                    },
                )?,
            ),
            Some(_) => return Err(format!("'tip_hash' for '{address}' must be hex or null")),
        };
        let mut known_key_images: HashMap<([u8; 32], u32), [u8; 32]> = HashMap::new();
        match entry.get("known_key_images") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for item in items {
                    let pair = item.as_array().ok_or_else(|| {
                        format!("'known_key_images' entry for '{address}' must be [outpoint, hex]")
                    })?;
                    if pair.len() != 2 {
                        return Err(format!(
                            "'known_key_images' entry for '{address}' must have 2 elements"
                        ));
                    }
                    let outpoint_text = pair[0].as_str().ok_or_else(|| {
                        format!("'known_key_images' outpoint for '{address}' must be a string")
                    })?;
                    let (txid_hex, index_text) =
                        outpoint_text.rsplit_once(':').ok_or_else(|| {
                            format!(
                                "'known_key_images' outpoint '{outpoint_text}' must be txid:index"
                            )
                        })?;
                    let txid_bytes = hex::decode(txid_hex.trim()).map_err(|e| {
                        format!("invalid known_key_images txid for '{address}': {e}")
                    })?;
                    if txid_bytes.len() != 32 {
                        return Err(format!(
                            "known_key_images txid for '{address}' must be 32 bytes"
                        ));
                    }
                    let mut txid = [0u8; 32];
                    txid.copy_from_slice(&txid_bytes);
                    let output_index: u32 = index_text.parse().map_err(|_| {
                        format!("invalid known_key_images output index for '{address}'")
                    })?;
                    let ki_text = pair[1].as_str().ok_or_else(|| {
                        format!("'known_key_images' key image for '{address}' must be hex")
                    })?;
                    let ki_bytes = hex::decode(ki_text.trim()).map_err(|e| {
                        format!("invalid known_key_images key image for '{address}': {e}")
                    })?;
                    if ki_bytes.len() != 32 {
                        return Err(format!(
                            "known_key_images key image for '{address}' must be 32 bytes"
                        ));
                    }
                    let mut ki = [0u8; 32];
                    ki.copy_from_slice(&ki_bytes);
                    known_key_images.insert((txid, output_index), ki);
                }
            }
            Some(_) => {
                return Err(format!(
                    "'known_key_images' for '{address}' must be an array"
                ));
            }
        }
        let mut outputs = Vec::new();
        match entry.get("outputs") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for item in items {
                    outputs.push(decode_scanned_output(item)?);
                }
            }
            Some(_) => return Err(format!("'outputs' for '{address}' must be an array")),
        }
        let mut spent = HashSet::new();
        match entry.get("spent") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for item in items {
                    let pair = item.as_array().ok_or_else(|| {
                        format!("'spent' entry for '{address}' must be [txid_hex, index]")
                    })?;
                    if pair.len() != 2 {
                        return Err(format!(
                            "'spent' entry for '{address}' must have exactly 2 elements"
                        ));
                    }
                    let txid = if let Some(text) = pair[0].as_str() {
                        let bytes = hex::decode(text.trim())
                            .map_err(|e| format!("invalid spent txid for '{address}': {e}"))?;
                        if bytes.len() != 32 {
                            return Err(format!(
                                "spent txid for '{address}' must be 32 bytes, got {}",
                                bytes.len()
                            ));
                        }
                        let mut h = [0u8; 32];
                        h.copy_from_slice(&bytes);
                        h
                    } else {
                        return Err(format!("spent txid for '{address}' must be a hex string"));
                    };
                    let index = pair[1]
                        .as_u64()
                        .ok_or_else(|| format!("spent index for '{address}' must be an integer"))?;
                    let index = u32::try_from(index)
                        .map_err(|_| format!("spent index {index} for '{address}' exceeds u32"))?;
                    spent.insert((txid, index));
                }
            }
            Some(_) => return Err(format!("'spent' for '{address}' must be an array")),
        }
        out.insert(
            address.clone(),
            ScanCache {
                scanned_to,
                outputs,
                spent,
                start_height,
                tip_hash,
                known_key_images,
            },
        );
    }
    Ok(out)
}

/// Decode a 64-character hex hash into 32 raw bytes.
fn decode_hash32(text: &str, what: &str) -> Result<[u8; 32], PluginError> {
    let bytes = hex::decode(text.trim())
        .map_err(|e| PluginError::Internal(format!("invalid {what} hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(PluginError::Internal(format!(
            "{what} must be 32 bytes (64 hex characters), got {} bytes",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Extract the `tx_hashes` of a `get_block` response as raw 32-byte hashes.
///
/// Accepts either the JSON-RPC `result` object or a full response envelope
/// (`{"result": {...}}`), and rejects error / non-OK responses and malformed
/// hash entries. Pure.
pub(crate) fn tx_hashes_from_block_result(v: &Value) -> Result<Vec<[u8; 32]>, PluginError> {
    let root = v.get("result").unwrap_or(v);
    if let Some(err) = root.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown RPC error");
        return Err(PluginError::NetworkError(format!(
            "daemon get_block error: {msg}"
        )));
    }
    if let Some(status) = root.get("status").and_then(Value::as_str)
        && !status.eq_ignore_ascii_case("OK")
    {
        return Err(PluginError::NetworkError(format!(
            "daemon get_block failed: {status}"
        )));
    }
    // Include the miner (coinbase) transaction: `tx_hashes` lists only the
    // non-coinbase transactions, but regtest funding pays coinbase outputs
    // straight to the wallet address and those must be scanned too.
    let mut out = Vec::new();
    if let Some(miner_hash) = root
        .get("miner_tx_hash")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|hash| !hash.is_empty())
    {
        out.push(decode_hash32(miner_hash, "get_block miner_tx_hash")?);
    }
    if let Some(arr) = root.get("tx_hashes").and_then(Value::as_array) {
        out.extend(parse_tx_hash_array(arr)?);
        return Ok(out);
    }
    // monerod's JSON-RPC `get_block` returns the hashes inside the serialized
    // block (`json` string) rather than at the top level: `tx_hashes` there
    // lists the non-coinbase transactions.
    if let Some(block_json) = root.get("json").and_then(Value::as_str) {
        let parsed: Value = serde_json::from_str(block_json).map_err(|e| {
            PluginError::NetworkError(format!("get_block 'json' field is not valid JSON: {e}"))
        })?;
        let arr = parsed
            .get("tx_hashes")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                PluginError::NetworkError("get_block 'json' block is missing 'tx_hashes'".into())
            })?;
        out.extend(parse_tx_hash_array(arr)?);
        return Ok(out);
    }
    if !out.is_empty() {
        return Ok(out);
    }
    // A coinbase-only block has no transaction hashes at all.
    if root.get("num_txes").and_then(Value::as_u64) == Some(0) {
        return Ok(Vec::new());
    }
    Err(PluginError::NetworkError(
        "get_block response has neither 'tx_hashes' nor a 'json' block".into(),
    ))
}

fn parse_tx_hash_array(arr: &[Value]) -> Result<Vec<[u8; 32]>, PluginError> {
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let text = entry.as_str().ok_or_else(|| {
            PluginError::Internal("get_block tx_hashes entry is not a string".into())
        })?;
        out.push(decode_hash32(text, "get_block tx hash")?);
    }
    Ok(out)
}

/// Sum the piconero amount of every output whose outpoint is NOT in `spent`
/// (the wallet's reported confirmed balance is unspent outputs only).
/// Saturates instead of overflowing. Pure.
pub(crate) fn confirmed_piconero(
    outputs: &[ScannedOutput],
    spent: &HashSet<([u8; 32], u32)>,
) -> u64 {
    outputs
        .iter()
        .filter(|scanned| !spent.contains(&scanned.output.outpoint()))
        .fold(0u64, |total, scanned| {
            total.saturating_add(scanned.output.amount)
        })
}

/// Sum the piconero amount of every unspent output that is spendable at
/// `tip` (block timestamp `tip_time`).
///
/// An output is unlocked when `height + MONERO_CONFIRMATIONS <= tip` (i.e. it
/// has at least 10 confirmations including its own block), its `unlock_time`
/// is reached (block height or Unix timestamp — see
/// [`unlock_time_reached`]) and its outpoint is not in `spent`. Saturates
/// instead of overflowing. Pure.
pub(crate) fn unlocked_piconero(
    outputs: &[ScannedOutput],
    tip: u64,
    tip_time: u64,
    spent: &HashSet<([u8; 32], u32)>,
) -> u64 {
    outputs
        .iter()
        .filter(|scanned| {
            scanned.height.saturating_add(MONERO_CONFIRMATIONS) <= tip
                && !spent.contains(&scanned.output.outpoint())
                && unlock_time_reached(scanned.output.unlock_time, tip, tip_time)
        })
        .fold(0u64, |total, scanned| {
            total.saturating_add(scanned.output.amount)
        })
}

/// The outputs spendable at `tip` (block timestamp `tip_time`): unlocked
/// (`height + MONERO_CONFIRMATIONS <= tip`), unlock_time reached and not in
/// the in-process `spent` outpoint set. Pure.
pub(crate) fn spendable_outputs(
    outputs: &[ScannedOutput],
    tip: u64,
    tip_time: u64,
    spent: &HashSet<([u8; 32], u32)>,
) -> Vec<OwnedOutput> {
    outputs
        .iter()
        .filter(|scanned| {
            scanned.height.saturating_add(MONERO_CONFIRMATIONS) <= tip
                && !spent.contains(&scanned.output.outpoint())
                && unlock_time_reached(scanned.output.unlock_time, tip, tip_time)
        })
        .map(|scanned| scanned.output.clone())
        .collect()
}

/// Mark outputs spent when their known key image is in `spent_key_images`.
/// Pure; returns the number of newly-marked outpoints.
pub(crate) fn mark_spent_by_key_images(
    known_key_images: &HashMap<([u8; 32], u32), [u8; 32]>,
    spent_key_images: &HashSet<[u8; 32]>,
    spent: &mut HashSet<([u8; 32], u32)>,
) -> usize {
    let mut marked = 0;
    for (outpoint, key_image) in known_key_images {
        if spent_key_images.contains(key_image) && spent.insert(*outpoint) {
            marked += 1;
        }
    }
    marked
}

/// Group scanned outputs into one incoming [`TxRecord`] per txid.
///
/// `amount` is the sum of all owned outputs of that transaction, `block_height`
/// is the block height, `timestamp` is unknown (`None`; the block-walk scanner
/// does not decode block timestamps), and `status` is `Confirmed` with
/// `tip - height + 1` confirmations. Rows are sorted newest-first (height
/// descending, txid descending tiebreak). Pure.
pub(crate) fn group_transaction_records(
    outputs: &[ScannedOutput],
    account_address: &str,
    tip: u64,
) -> Vec<TxRecord> {
    let mut by_txid: HashMap<[u8; 32], (u64, u64)> = HashMap::new();
    for scanned in outputs {
        let entry = by_txid
            .entry(scanned.output.txid)
            .or_insert((scanned.height, 0));
        entry.0 = entry.0.min(scanned.height);
        entry.1 = entry.1.saturating_add(scanned.output.amount);
    }

    let mut records: Vec<TxRecord> = by_txid
        .into_iter()
        .map(|(txid, (height, amount))| TxRecord {
            txid: hex::encode(txid),
            from_address: None,
            to_address: Some(account_address.to_string()),
            amount: amount.to_string(),
            fee: None,
            block_height: Some(height),
            timestamp: None,
            status: TxStatus::Confirmed {
                confirmations: tip.saturating_sub(height).saturating_add(1),
            },
        })
        .collect();
    records.sort_by(|a, b| {
        b.block_height
            .cmp(&a.block_height)
            .then_with(|| b.txid.cmp(&a.txid))
    });
    records
}

/// JSON-RPC call with per-URL failover that also falls through when a node
/// answers with an RPC error (e.g. a lagging node rejecting a height above its
/// own tip), not only on transport failures.
pub(crate) async fn daemon_rpc_failover(
    client: &reqwest::Client,
    daemon_urls: &[String],
    method: &str,
    params: Value,
) -> Result<Value, PluginError> {
    if daemon_urls.is_empty() {
        return Err(PluginError::NetworkError(
            "no daemon endpoints configured for this network".into(),
        ));
    }
    let mut last_err: Option<String> = None;
    for url in daemon_urls {
        // `daemon_rpc_with` retries transport/decode failures per URL already.
        match daemon_rpc_with(client, std::slice::from_ref(url), method, params.clone()).await {
            Ok(result) => return Ok(result),
            Err(e) => last_err = Some(format!("{url}: {e}")),
        }
    }
    Err(PluginError::NetworkError(format!(
        "all daemon endpoints failed ({method}): {}",
        last_err.unwrap_or_else(|| "no endpoints".into())
    )))
}

/// Fetch the daemon tip (top block height) as the **highest** tip reported by
/// any configured endpoint.
///
/// `get_info.height` is the Monero *blockchain height* (number of blocks, i.e.
/// the top block index + 1 — verified live against monerod: `get_info` reports
/// N+1 while `get_last_block_header.height` and the highest `get_block` height
/// are N), so the top block height used for block scans is `height - 1`.
///
/// Public nodes lag each other by a block or two (live stagenet: node.monerodevs
/// behind stagenet.xmr-tw). Trusting the first endpoint that answered left the
/// scanner on a stale tip: a cached `scanned_to` equal to that stale tip meant
/// no scan ran and a freshly mined output stayed invisible until the node
/// caught up. Every endpoint is probed (concurrently) and the maximum tip
/// wins; a single dead endpoint does not fail the lookup, and the call errors
/// only when no endpoint reports a height. Block/tx fetches tolerate a lagging
/// node separately: `get_block` answers an RPC error there, which
/// `daemon_rpc_failover` falls through to the next URL.
pub(crate) async fn daemon_height(
    client: &reqwest::Client,
    daemon_urls: &[String],
) -> Result<u64, PluginError> {
    if daemon_urls.is_empty() {
        return Err(PluginError::NetworkError(
            "no daemon endpoints configured for this network".into(),
        ));
    }

    let mut set = tokio::task::JoinSet::new();
    for url in daemon_urls.iter().cloned() {
        let client = client.clone();
        set.spawn(async move {
            let result = daemon_rpc_with(
                &client,
                std::slice::from_ref(&url),
                "get_info",
                serde_json::json!({}),
            )
            .await
            .map_err(|e| format!("{url}: {e}"))?;
            result
                .get("height")
                .and_then(Value::as_u64)
                .map(|height| height.saturating_sub(1))
                .ok_or_else(|| format!("{url}: get_info response missing 'height'"))
        });
    }

    let mut best: Option<u64> = None;
    let mut last_err: Option<String> = None;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(tip)) => best = Some(best.map_or(tip, |current| current.max(tip))),
            Ok(Err(err)) => last_err = Some(err),
            Err(join_err) => last_err = Some(format!("get_info task failed: {join_err}")),
        }
    }

    best.ok_or_else(|| {
        PluginError::NetworkError(format!(
            "all daemon endpoints failed (get_info): {}",
            last_err.unwrap_or_else(|| "no endpoints".into())
        ))
    })
}

/// Parse a batch `/get_transactions` response into `(txid, Transaction)` pairs.
///
/// `requested` lists the hashes sent in `txs_hashes`; every requested hash must
/// be present in the response (a missing transaction is an error, not a silent
/// partial result). The txid is recomputed from the deserialized transaction so
/// it always matches the block `tx_hashes` map. Pure.
pub(crate) fn parse_get_transactions_batch(
    value: &Value,
    requested: &[[u8; 32]],
) -> Result<Vec<([u8; 32], Transaction)>, PluginError> {
    let root = value.get("result").unwrap_or(value);
    if let Some(err) = root.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown RPC error");
        return Err(PluginError::NetworkError(format!(
            "daemon get_transactions error: {msg}"
        )));
    }
    if let Some(status) = root.get("status").and_then(Value::as_str)
        && !status.eq_ignore_ascii_case("OK")
    {
        return Err(PluginError::NetworkError(format!(
            "daemon get_transactions failed: {status}"
        )));
    }
    if let Some(missed) = root.get("missed_tx").and_then(Value::as_array)
        && !missed.is_empty()
    {
        return Err(PluginError::NetworkError(format!(
            "daemon does not know {} requested transaction(s)",
            missed.len()
        )));
    }
    let txs = root
        .get("txs")
        .and_then(Value::as_array)
        .ok_or_else(|| PluginError::NetworkError("daemon response missing 'txs' array".into()))?;
    let mut out = Vec::with_capacity(txs.len());
    for entry in txs {
        // Coinbase transactions have an empty `as_hex` on monerod 0.18 and
        // expose their full bytes in `pruned_as_hex` instead (RCT-null has no
        // prunable part).
        let hex_text = entry
            .get("as_hex")
            .and_then(Value::as_str)
            .filter(|hex_text| !hex_text.is_empty())
            .or_else(|| {
                entry
                    .get("pruned_as_hex")
                    .and_then(Value::as_str)
                    .filter(|hex_text| !hex_text.is_empty())
            })
            .ok_or_else(|| {
                PluginError::NetworkError(
                    "daemon get_transactions entry missing 'as_hex'/'pruned_as_hex'".into(),
                )
            })?;
        let raw = hex::decode(hex_text.trim())
            .map_err(|e| PluginError::Internal(format!("daemon returned invalid tx hex: {e}")))?;
        let tx = Transaction::deserialize(&raw)?;
        let txid = tx.transaction_hash();
        out.push((txid, tx));
    }
    for hash in requested {
        if !out.iter().any(|(txid, _)| txid == hash) {
            return Err(PluginError::NetworkError(format!(
                "daemon response is missing requested transaction {}",
                hex::encode(hash)
            )));
        }
    }
    Ok(out)
}

/// Fetch a batch of transactions (up to [`TX_BATCH_SIZE`] hashes) through the
/// legacy `/get_transactions` endpoint, trying each daemon URL in order.
async fn fetch_transaction_batch(
    client: reqwest::Client,
    daemon_urls: Vec<String>,
    hashes: Vec<[u8; 32]>,
) -> Result<Vec<([u8; 32], Transaction)>, PluginError> {
    if daemon_urls.is_empty() {
        return Err(PluginError::NetworkError(
            "no daemon endpoints configured for this network".into(),
        ));
    }
    let txids_hex: Vec<String> = hashes.iter().map(hex::encode).collect();
    let mut last_err: Option<String> = None;
    let mut tried_legacy = false;
    for url in &daemon_urls {
        let Some(endpoint) = scan::legacy_endpoint(url, "/get_transactions") else {
            continue;
        };
        tried_legacy = true;
        let body = serde_json::json!({
            "txs_hashes": &txids_hex,
            "decode_as_json": false,
        });
        for attempt in 0..DAEMON_ATTEMPTS {
            match scan::post_json(&client, &endpoint, &body).await {
                Ok(json) => match parse_get_transactions_batch(&json, &hashes) {
                    Ok(txs) => return Ok(txs),
                    Err(e) => last_err = Some(format!("{endpoint}: {e}")),
                },
                Err(e) => last_err = Some(e.to_string()),
            }
            if attempt + 1 < DAEMON_ATTEMPTS {
                tokio::time::sleep(std::time::Duration::from_millis(
                    250 * u64::from(attempt + 1),
                ))
                .await;
            }
        }
    }
    if !tried_legacy {
        // No URL ends in `/json_rpc`: fall back to the JSON-RPC method per tx.
        let mut out = Vec::with_capacity(hashes.len());
        for hash in &hashes {
            let txid_hex = hex::encode(hash);
            let result = daemon_rpc_with(
                &client,
                &daemon_urls,
                "get_transaction",
                serde_json::json!({ "tx_hash": txid_hex, "decode_as_json": false }),
            )
            .await?;
            let tx = scan::transaction_from_daemon_response(&result)?;
            out.push((tx.transaction_hash(), tx));
        }
        return Ok(out);
    }
    Err(PluginError::NetworkError(format!(
        "all daemon endpoints failed to fetch {} transaction(s): {}",
        hashes.len(),
        last_err.unwrap_or_else(|| "no legacy /get_transactions endpoint".into())
    )))
}

/// Spawn one `get_block` RPC into `set`.
fn spawn_block_fetch(
    set: &mut tokio::task::JoinSet<BlockFetchResult>,
    client: &reqwest::Client,
    daemon_urls: &[String],
    height: u64,
) {
    let client = client.clone();
    let urls = daemon_urls.to_vec();
    set.spawn(async move {
        let result = daemon_rpc_failover(
            &client,
            &urls,
            "get_block",
            serde_json::json!({ "height": height }),
        )
        .await?;
        let hashes = tx_hashes_from_block_result(&result)?;
        Ok((height, hashes))
    });
}

/// Spawn one transaction batch fetch into `set`.
fn spawn_tx_batch(
    set: &mut tokio::task::JoinSet<TxBatchResult>,
    client: &reqwest::Client,
    daemon_urls: &[String],
    hashes: Vec<[u8; 32]>,
) {
    let client = client.clone();
    let urls = daemon_urls.to_vec();
    set.spawn(async move { fetch_transaction_batch(client, urls, hashes).await });
}

/// Flatten a spawned task's result into the plugin error domain.
fn join_result<T>(
    joined: Result<Result<T, PluginError>, tokio::task::JoinError>,
    what: &str,
) -> Result<T, PluginError> {
    match joined {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(PluginError::Internal(format!("{what} task failed: {e}"))),
    }
}

/// Scan one chunk of blocks: fetch tx hash lists in parallel, batch-fetch the
/// transactions, then scan each transaction locally.
async fn scan_chunk(
    client: &reqwest::Client,
    daemon_urls: &[String],
    view_secret: &Scalar,
    spend_pub: &EdwardsPoint,
    view_pub: &EdwardsPoint,
    from_height: u64,
    to_height: u64,
) -> Result<Vec<ScannedOutput>, PluginError> {
    // 1) Fetch block tx-hash lists with bounded parallelism.
    let mut heights = from_height..=to_height;
    let mut blocks_set = tokio::task::JoinSet::new();
    for _ in 0..BLOCK_CONCURRENCY {
        let Some(height) = heights.next() else {
            break;
        };
        spawn_block_fetch(&mut blocks_set, client, daemon_urls, height);
    }
    let mut blocks: Vec<(u64, Vec<[u8; 32]>)> = Vec::new();
    while let Some(joined) = blocks_set.join_next().await {
        let block = join_result(joined, "get_block")?;
        blocks.push(block);
        if let Some(height) = heights.next() {
            spawn_block_fetch(&mut blocks_set, client, daemon_urls, height);
        }
    }
    blocks.sort_by_key(|(height, _)| *height);

    // 2) Build the hash -> height map and the ordered unique tx hash list.
    let mut hash_heights: HashMap<[u8; 32], u64> = HashMap::new();
    let mut tx_hashes: Vec<[u8; 32]> = Vec::new();
    for (height, hashes) in &blocks {
        for hash in hashes {
            if hash_heights.insert(*hash, *height).is_none() {
                tx_hashes.push(*hash);
            }
        }
    }
    if tx_hashes.is_empty() {
        return Ok(Vec::new());
    }

    // 3) Fetch transactions in batches of up to TX_BATCH_SIZE with bounded parallelism.
    let batches: Vec<Vec<[u8; 32]>> = tx_hashes
        .chunks(TX_BATCH_SIZE)
        .map(|chunk| chunk.to_vec())
        .collect();
    let mut batch_iter = batches.into_iter();
    let mut tx_set = tokio::task::JoinSet::new();
    for _ in 0..TX_BATCH_CONCURRENCY {
        let Some(batch) = batch_iter.next() else {
            break;
        };
        spawn_tx_batch(&mut tx_set, client, daemon_urls, batch);
    }
    let mut transactions: Vec<([u8; 32], Transaction)> = Vec::with_capacity(tx_hashes.len());
    while let Some(joined) = tx_set.join_next().await {
        let mut fetched = join_result(joined, "get_transactions")?;
        transactions.append(&mut fetched);
        if let Some(batch) = batch_iter.next() {
            spawn_tx_batch(&mut tx_set, client, daemon_urls, batch);
        }
    }

    // 4) Scan every transaction. Errors propagate (no silent partial result).
    let mut owned = Vec::new();
    for (txid, tx) in transactions {
        let height = hash_heights.get(&txid).copied().ok_or_else(|| {
            PluginError::NetworkError(format!(
                "daemon returned transaction {} that was not in the scanned block range",
                hex::encode(txid)
            ))
        })?;
        let found = scan::scan_transaction(view_secret, spend_pub, view_pub, &tx, txid, &[])?;
        for output in found {
            owned.push(ScannedOutput { output, height });
        }
    }
    Ok(owned)
}

/// Fetch a block header's `(timestamp, hash)` at `height` from the daemon.
pub(crate) async fn block_header_at(
    client: &reqwest::Client,
    daemon_urls: &[String],
    height: u64,
) -> Result<(u64, [u8; 32]), PluginError> {
    let result = daemon_rpc_with(
        client,
        daemon_urls,
        "get_block_header_by_height",
        serde_json::json!({ "height": height }),
    )
    .await?;
    let header = result.get("block_header").unwrap_or(&result);
    let timestamp = header
        .get("timestamp")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            PluginError::NetworkError(format!(
                "get_block_header_by_height({height}) missing timestamp"
            ))
        })?;
    let hash_hex = header.get("hash").and_then(Value::as_str).ok_or_else(|| {
        PluginError::NetworkError(format!("get_block_header_by_height({height}) missing hash"))
    })?;
    let hash = decode_hash32(hash_hex, "block header hash")?;
    Ok((timestamp, hash))
}

/// Query the daemon's `/is_key_image_spent` for a list of key images, returning
/// the subset reported spent. An empty input skips the network call.
pub(crate) async fn key_images_spent(
    client: &reqwest::Client,
    daemon_urls: &[String],
    key_images: &[[u8; 32]],
) -> Result<HashSet<[u8; 32]>, PluginError> {
    if key_images.is_empty() {
        return Ok(HashSet::new());
    }
    let body = serde_json::json!({
        "key_images": key_images.iter().map(hex::encode).collect::<Vec<_>>(),
    });
    let result = scan::post_daemon_uri(client, daemon_urls, "/is_key_image_spent", &body).await?;
    let status = result.get("status").and_then(Value::as_str);
    if let Some(status) = status
        && !status.eq_ignore_ascii_case("OK")
    {
        return Err(PluginError::NetworkError(format!(
            "is_key_image_spent failed: {status}"
        )));
    }
    let statuses = result
        .get("spent_status")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            PluginError::NetworkError("is_key_image_spent response missing spent_status".into())
        })?;
    if statuses.len() != key_images.len() {
        return Err(PluginError::NetworkError(format!(
            "is_key_image_spent returned {} statuses for {} key images",
            statuses.len(),
            key_images.len()
        )));
    }
    let mut spent = HashSet::new();
    for (key_image, flag) in key_images.iter().zip(statuses) {
        let is_spent = match flag {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_u64().unwrap_or(0) != 0,
            _ => false,
        };
        if is_spent {
            spent.insert(*key_image);
        }
    }
    Ok(spent)
}

/// Scan the inclusive block range `from_height..=to_height` for outputs owned by
/// the account identified by `(view_secret, spend_pub, view_pub)`.
///
/// Each block is fetched with JSON-RPC `get_block` through the ordered daemon
/// URL fallback list; its `tx_hashes` are batched through the legacy
/// `/get_transactions` endpoint (up to 100 hashes per call) and every
/// transaction is scanned with `scan::scan_transaction` (primary address
/// `(0, 0)`). Results are sorted by `(height, txid, output_index)` so the output
/// is deterministic regardless of task completion order. Any RPC/parse/scan
/// error fails the whole call — there is no partial result.
pub async fn scan_blocks(
    client: &reqwest::Client,
    daemon_urls: &[String],
    view_secret: &Scalar,
    spend_pub: &EdwardsPoint,
    view_pub: &EdwardsPoint,
    from_height: u64,
    to_height: u64,
) -> Result<Vec<ScannedOutput>, PluginError> {
    if daemon_urls.is_empty() {
        return Err(PluginError::NetworkError(
            "no daemon endpoints configured for this network".into(),
        ));
    }
    // Block 0 is the genesis block, whose miner transaction is the legacy v1
    // format (RCT type null, version 1) that the type-6 parser does not decode;
    // it can never pay to a wallet account. Start at block 1.
    let from_height = from_height.max(1);
    if from_height > to_height {
        return Ok(Vec::new());
    }

    let mut scanned = Vec::new();
    let mut chunk_start = from_height;
    loop {
        let chunk_end = chunk_start
            .saturating_add(SCAN_CHUNK_BLOCKS as u64 - 1)
            .min(to_height);
        let mut chunk = scan_chunk(
            client,
            daemon_urls,
            view_secret,
            spend_pub,
            view_pub,
            chunk_start,
            chunk_end,
        )
        .await?;
        scanned.append(&mut chunk);
        if chunk_end == to_height {
            break;
        }
        chunk_start = chunk_end + 1;
    }

    scanned.sort_by_key(|item| (item.height, item.output.txid, item.output.output_index));
    Ok(scanned)
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

    const TX6_KAT_HEX: &str = include_str!("../tests/data/tx6_kat.hex");
    const TX6_KAT_TXID: &str = "2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c";

    fn test_keys() -> (Scalar, EdwardsPoint, EdwardsPoint) {
        let a = Scalar::from(7u64);
        let spend_pub = ED25519_BASEPOINT_POINT * Scalar::from(11u64);
        let view_pub = ED25519_BASEPOINT_POINT * a;
        (a, spend_pub, view_pub)
    }

    fn scanned(amount: u64, txid_byte: u8, output_index: u32, height: u64) -> ScannedOutput {
        ScannedOutput {
            output: OwnedOutput {
                txid: [txid_byte; 32],
                output_index,
                amount,
                amount_key: [0u8; 32],
                mask: [0u8; 32],
                one_time_key: [0u8; 32],
                tweak: [0u8; 32],
                subaddress_major: 0,
                subaddress_minor: 0,
                unlock_time: 0,
                global_index: None,
                commitment: [0u8; 32],
                spent: false,
            },
            height,
        }
    }

    fn hash_hex(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    // ── tx_hashes_from_block_result ────────────────────────────────────────

    #[test]
    fn tx_hashes_parses_wrapped_and_result_shapes() {
        let h1 = hash_hex(0xaa);
        let h2 = hash_hex(0xbb);
        let result = serde_json::json!({
            "status": "OK",
            "tx_hashes": [h1, h2],
        });
        let wrapped = serde_json::json!({ "result": result.clone() });

        let expected = vec![[0xaau8; 32], [0xbbu8; 32]];
        assert_eq!(
            tx_hashes_from_block_result(&result).expect("result shape"),
            expected
        );
        assert_eq!(
            tx_hashes_from_block_result(&wrapped).expect("envelope shape"),
            expected
        );
    }

    #[test]
    fn tx_hashes_parses_serialized_block_json_shape() {
        // Real monerod JSON-RPC `get_block` result: hashes live in the `json`
        // string field (the serialized block), not at the top level.
        let h1 = hash_hex(0xaa);
        let h2 = hash_hex(0xbb);
        let block_json = serde_json::json!({
            "major_version": 16,
            "num_txes": 2,
            "tx_hashes": [h1, h2],
        })
        .to_string();
        let result = serde_json::json!({
            "blob": "00",
            "json": block_json,
            "num_txes": 2,
            "status": "OK",
        });
        assert_eq!(
            tx_hashes_from_block_result(&result).expect("json shape"),
            vec![[0xaau8; 32], [0xbbu8; 32]]
        );

        // Coinbase-only block: no tx_hashes and num_txes 0 -> empty, not an error.
        let coinbase_only = serde_json::json!({ "blob": "00", "num_txes": 0, "status": "OK" });
        assert!(
            tx_hashes_from_block_result(&coinbase_only)
                .expect("coinbase-only block")
                .is_empty()
        );

        // Neither top-level hashes nor a json block -> error.
        let broken = serde_json::json!({ "blob": "00", "status": "OK" });
        assert!(tx_hashes_from_block_result(&broken).is_err());
    }

    #[test]
    fn tx_hashes_empty_list_is_ok() {
        let result = serde_json::json!({ "status": "OK", "tx_hashes": [] });
        assert!(
            tx_hashes_from_block_result(&result)
                .expect("empty block")
                .is_empty()
        );
    }

    #[test]
    fn tx_hashes_rejects_bad_shapes() {
        let missing = serde_json::json!({ "status": "OK" });
        assert!(tx_hashes_from_block_result(&missing).is_err());

        let failed = serde_json::json!({ "status": "BUSY", "tx_hashes": [] });
        assert!(tx_hashes_from_block_result(&failed).is_err());

        let rpc_error = serde_json::json!({ "error": { "message": "bad height" } });
        assert!(tx_hashes_from_block_result(&rpc_error).is_err());

        let non_string = serde_json::json!({ "tx_hashes": [123] });
        assert!(tx_hashes_from_block_result(&non_string).is_err());

        let bad_hex = serde_json::json!({ "tx_hashes": ["zz"] });
        assert!(tx_hashes_from_block_result(&bad_hex).is_err());

        let short = serde_json::json!({ "tx_hashes": ["aabb"] });
        assert!(tx_hashes_from_block_result(&short).is_err());
    }

    // ── unlocked_piconero ──────────────────────────────────────────────────

    #[test]
    fn unlocked_piconero_uses_ten_confirmations() {
        let outputs = vec![
            scanned(100, 0xaa, 0, 90),  // 90 + 10 == 100 -> unlocked at tip 100
            scanned(200, 0xbb, 0, 91),  // 91 + 10 > 100 -> locked
            scanned(400, 0xcc, 0, 100), // fresh -> locked
            scanned(800, 0xdd, 0, 0),   // old -> unlocked
        ];
        let none = HashSet::new();
        assert_eq!(unlocked_piconero(&outputs, 100, 0, &none), 900);
        // 101 blocks + 10 confirmations reaches the 11-block output.
        assert_eq!(unlocked_piconero(&outputs, 101, 0, &none), 1100);
        assert_eq!(unlocked_piconero(&[], 100, 0, &none), 0);
    }

    #[test]
    fn unlocked_piconero_saturates_instead_of_overflowing() {
        let outputs = vec![scanned(u64::MAX, 0xaa, 0, 1), scanned(u64::MAX, 0xbb, 0, 1)];
        assert_eq!(
            unlocked_piconero(&outputs, 100, 0, &HashSet::new()),
            u64::MAX
        );
    }

    #[test]
    fn balance_helpers_exclude_spent_outputs() {
        // Live E12f case shape: A is the already-spent faucet output, B is the
        // unspent change output. Both are unlocked at tip 200.
        let outputs = vec![
            scanned(100_000_000_000, 0xaa, 0, 90),
            scanned(49_836_160_000, 0xbb, 0, 95),
        ];
        let mut spent = HashSet::new();
        spent.insert(([0xaau8; 32], 0));

        assert_eq!(
            confirmed_piconero(&outputs, &spent),
            49_836_160_000,
            "confirmed must exclude the spent output"
        );
        assert_eq!(
            unlocked_piconero(&outputs, 200, 0, &spent),
            49_836_160_000,
            "unlocked must exclude the spent output"
        );
        // With nothing spent the old totals still sum every output.
        assert_eq!(
            confirmed_piconero(&outputs, &HashSet::new()),
            149_836_160_000
        );
        assert_eq!(
            unlocked_piconero(&outputs, 200, 0, &HashSet::new()),
            149_836_160_000
        );
        // A spent outpoint only hides the matching (txid, output_index).
        let mut other_index = HashSet::new();
        other_index.insert(([0xaau8; 32], 1));
        assert_eq!(confirmed_piconero(&outputs, &other_index), 149_836_160_000);
    }

    // ── scan-state persistence encoding ────────────────────────────────────

    #[test]
    fn scan_state_encode_decode_roundtrip() {
        let mut caches = HashMap::new();
        let spent_outpoint = ([0xaau8; 32], 0);
        let mut spent = HashSet::new();
        spent.insert(spent_outpoint);
        caches.insert(
            "4address-one".to_string(),
            ScanCache {
                scanned_to: 2_500_000,
                outputs: vec![
                    scanned(100_000_000_000, 0xaa, 0, 90),
                    ScannedOutput {
                        output: OwnedOutput {
                            global_index: Some(123_456),
                            subaddress_major: 1,
                            subaddress_minor: 2,
                            unlock_time: 42,
                            spent: true,
                            amount_key: [0x11u8; 32],
                            mask: [0x22u8; 32],
                            one_time_key: [0x33u8; 32],
                            tweak: [0x44u8; 32],
                            commitment: [0x55u8; 32],
                            ..scanned(49_836_160_000, 0xbb, 1, 95).output
                        },
                        height: 95,
                    },
                ],
                spent,
                ..Default::default()
            },
        );
        caches.insert("4address-two".to_string(), ScanCache::default());

        let encoded = encode_scan_state(&caches);
        assert_eq!(encoded["version"], 1);
        let decoded = decode_scan_state(&encoded).expect("round-trip decodes");
        assert_eq!(decoded.len(), 2);
        let one = decoded.get("4address-one").expect("first account");
        assert_eq!(one.scanned_to, 2_500_000);
        assert_eq!(one.outputs, caches["4address-one"].outputs);
        assert_eq!(one.spent, caches["4address-one"].spent);
        let two = decoded.get("4address-two").expect("second account");
        assert_eq!(two.scanned_to, 0);
        assert!(two.outputs.is_empty());
        assert!(two.spent.is_empty());
    }

    #[test]
    fn scan_state_decode_tolerates_missing_optional_fields_and_rejects_bad_shapes() {
        // Older/smaller entry: only scanned_to present, no outputs/spent.
        let minimal = serde_json::json!({
            "version": 1,
            "accounts": {
                "4addr": { "scanned_to": 123 }
            }
        });
        let decoded = decode_scan_state(&minimal).expect("minimal entry decodes");
        assert_eq!(decoded["4addr"].scanned_to, 123);
        assert!(decoded["4addr"].outputs.is_empty());
        assert!(decoded["4addr"].spent.is_empty());

        // Missing version and empty/missing accounts are accepted.
        assert!(
            decode_scan_state(&serde_json::json!({}))
                .expect("empty")
                .is_empty()
        );
        assert!(
            decode_scan_state(&serde_json::json!({ "accounts": null }))
                .expect("null accounts")
                .is_empty()
        );

        // Output entry with only a minimal output object defaults the rest.
        let sparse = serde_json::json!({
            "version": 1,
            "accounts": {
                "4addr": {
                    "scanned_to": 5,
                    "outputs": [{ "height": 1, "output": { "txid": hex::encode([0x33u8; 32]), "amount": 9 } }],
                    "spent": [[hex::encode([0x44u8; 32]), 2]]
                }
            }
        });
        let decoded = decode_scan_state(&sparse).expect("sparse output decodes");
        let entry = &decoded["4addr"];
        assert_eq!(entry.outputs.len(), 1);
        assert_eq!(entry.outputs[0].output.txid, [0x33u8; 32]);
        assert_eq!(entry.outputs[0].output.amount, 9);
        assert_eq!(entry.outputs[0].output.global_index, None);
        assert!(entry.spent.contains(&([0x44u8; 32], 2)));

        // Wrong version / bad hex / wrong lengths are errors.
        assert!(decode_scan_state(&serde_json::json!({ "version": 2 })).is_err());
        assert!(
            decode_scan_state(&serde_json::json!({
                "accounts": { "4addr": { "spent": [["zz", 0]] } }
            }))
            .is_err()
        );
        assert!(
            decode_scan_state(&serde_json::json!({
                "accounts": { "4addr": { "outputs": [{ "output": { "txid": "aabb" } }] } }
            }))
            .is_err()
        );
        assert!(
            decode_scan_state(
                &serde_json::json!({ "accounts": { "4addr": { "spent": [["aabb", 0]] } } })
            )
            .is_err()
        );
    }

    #[test]
    fn decide_scan_reuses_cache_at_tip_and_override_forces_fresh_scan() {
        let mut entry = ScanCache {
            scanned_to: 100,
            outputs: vec![scanned(1000, 0xaa, 0, 90)],
            spent: HashSet::from([([0xaau8; 32], 0)]),
            ..Default::default()
        };

        // Cache covering the tip is reused without a scan.
        match decide_scan(Some(&entry), 100, None, 0) {
            ScanDecision::Cached { outputs, spent } => {
                assert_eq!(outputs, entry.outputs);
                assert_eq!(spent, entry.spent);
            }
            other => panic!("expected Cached, got {other:?}"),
        }

        // Cache below the tip resumes at scanned_to + 1 and keeps outputs/spent.
        match decide_scan(Some(&entry), 105, None, 0) {
            ScanDecision::Scan {
                from_height,
                cached_outputs,
                spent,
                replace_outputs,
            } => {
                assert_eq!(from_height, 101);
                assert_eq!(cached_outputs, entry.outputs);
                assert_eq!(spent, entry.spent);
                assert!(!replace_outputs);
            }
            other => panic!("expected Scan, got {other:?}"),
        }

        // An explicit GULLBUR_XMR_SCAN_FROM override forces a fresh scan even
        // when the persisted/cached entry already covers the tip; spent is kept.
        match decide_scan(Some(&entry), 100, Some(50), 0) {
            ScanDecision::Scan {
                from_height,
                cached_outputs,
                spent,
                replace_outputs,
            } => {
                assert_eq!(from_height, 50);
                assert!(cached_outputs.is_empty());
                assert_eq!(spent, entry.spent);
                assert!(replace_outputs);
            }
            other => panic!("expected forced Scan, got {other:?}"),
        }
        // Override above tip is clamped to tip.
        match decide_scan(Some(&entry), 100, Some(500), 0) {
            ScanDecision::Scan { from_height, .. } => assert_eq!(from_height, 100),
            other => panic!("expected Scan, got {other:?}"),
        }

        // No entry: fresh scan starts at fresh_start (clamped to tip).
        entry.scanned_to = 0;
        match decide_scan(None, 100, None, 80) {
            ScanDecision::Scan {
                from_height,
                cached_outputs,
                spent,
                replace_outputs,
            } => {
                assert_eq!(from_height, 80);
                assert!(cached_outputs.is_empty());
                assert!(spent.is_empty());
                assert!(!replace_outputs);
            }
            other => panic!("expected fresh Scan, got {other:?}"),
        }
    }

    // ── spendable_outputs ──────────────────────────────────────────────────

    #[test]
    fn spendable_outputs_keeps_only_unlocked_and_unspent() {
        let outputs = vec![
            scanned(100, 0xaa, 0, 90), // unlocked at tip 100
            scanned(200, 0xbb, 0, 91), // still locked at tip 100
            scanned(400, 0xcc, 0, 50), // unlocked, but spent below
            scanned(800, 0xdd, 1, 0),  // old -> unlocked
        ];
        let mut spent = HashSet::new();
        spent.insert(([0xccu8; 32], 0));

        let spendable = spendable_outputs(&outputs, 100, 0, &spent);
        let outpoints: Vec<_> = spendable.iter().map(|o| o.outpoint()).collect();
        assert_eq!(
            outpoints,
            vec![([0xaau8; 32], 0), ([0xddu8; 32], 1)],
            "locked and spent outputs must be excluded"
        );

        // One block later the height-91 output unlocks.
        let spendable = spendable_outputs(&outputs, 101, 0, &spent);
        assert_eq!(
            spendable.iter().map(|o| o.outpoint()).collect::<Vec<_>>(),
            vec![([0xaau8; 32], 0), ([0xbbu8; 32], 0), ([0xddu8; 32], 1)]
        );

        // Spent set matches on (txid, output_index), not txid alone.
        let mut only_index_zero = HashSet::new();
        only_index_zero.insert(([0xddu8; 32], 0));
        let spendable = spendable_outputs(&outputs, 101, 0, &only_index_zero);
        assert!(
            spendable.iter().any(|o| o.outpoint() == ([0xddu8; 32], 1)),
            "spending output 0 of a tx must not hide output 1"
        );

        assert!(spendable_outputs(&[], 100, 0, &HashSet::new()).is_empty());
    }

    #[test]
    fn unlock_time_timestamp_is_compared_to_block_time_not_height() {
        // unlock_time >= 500_000_000 is a Unix timestamp; treating it as a
        // block height locked such outputs practically forever.
        let mut out = scanned(1_000, 0xaa, 0, 10);
        out.output.unlock_time = 1_700_000_000;
        let outputs = vec![out];
        let none = HashSet::new();
        assert_eq!(unlocked_piconero(&outputs, 1_000, 1_699_999_999, &none), 0);
        assert_eq!(
            unlocked_piconero(&outputs, 1_000, 1_700_000_000, &none),
            1_000
        );
        assert_eq!(
            spendable_outputs(&outputs, 1_000, 1_699_999_999, &none).len(),
            0
        );
        assert_eq!(
            spendable_outputs(&outputs, 1_000, 1_700_000_000, &none).len(),
            1
        );

        // ...while a value below the threshold is still a block height.
        let mut height_locked = scanned(1_000, 0xbb, 0, 10);
        height_locked.output.unlock_time = 500;
        let outputs = vec![height_locked];
        assert_eq!(unlocked_piconero(&outputs, 499, 0, &none), 0);
        assert_eq!(unlocked_piconero(&outputs, 500, 0, &none), 1_000);
    }

    #[test]
    fn local_balance_unconfirmed_is_locked_portion_not_unlocked() {
        // Matches LWS semantics: confirmed = all unspent, unconfirmed = locked
        // (confirmed - unlocked). Two outputs: one unlocked at tip 200, one
        // with a timestamp unlock_time in the future.
        let unlocked_out = scanned(1_000, 0xaa, 0, 10);
        let mut locked_out = scanned(500, 0xbb, 0, 20);
        locked_out.output.unlock_time = 1_700_000_000;
        let outputs = vec![unlocked_out, locked_out];
        let spent = HashSet::new();
        let tip = 200;
        let tip_time = 1_600_000_000;
        let confirmed = confirmed_piconero(&outputs, &spent);
        let unlocked = unlocked_piconero(&outputs, tip, tip_time, &spent);
        assert_eq!(confirmed, 1_500);
        assert_eq!(unlocked, 1_000);
        assert_eq!(confirmed.saturating_sub(unlocked), 500);
    }

    #[test]
    fn mark_spent_by_key_images_marks_only_matching_outpoints() {
        let outpoint = ([0xaau8; 32], 0);
        let key_image = [0x77u8; 32];
        let known = HashMap::from([(outpoint, key_image)]);
        let mut spent = HashSet::new();
        let other = HashSet::from([[0x88u8; 32]]);
        assert_eq!(mark_spent_by_key_images(&known, &other, &mut spent), 0);
        assert!(spent.is_empty());
        let matched = HashSet::from([key_image]);
        assert_eq!(mark_spent_by_key_images(&known, &matched, &mut spent), 1);
        assert!(spent.contains(&outpoint));
        // Idempotent second pass.
        assert_eq!(mark_spent_by_key_images(&known, &matched, &mut spent), 0);
    }

    #[test]
    fn scan_state_roundtrips_start_height_tip_hash_and_key_images() {
        let mut caches = HashMap::new();
        let mut known = HashMap::new();
        known.insert(([0xaau8; 32], 1), [0x99u8; 32]);
        caches.insert(
            "4addr".to_string(),
            ScanCache {
                scanned_to: 500,
                outputs: vec![scanned(1000, 0xaa, 0, 90)],
                spent: HashSet::new(),
                start_height: Some(42),
                tip_hash: Some([0x55u8; 32]),
                known_key_images: known,
            },
        );
        let encoded = encode_scan_state(&caches);
        let decoded = decode_scan_state(&encoded).expect("roundtrip");
        let entry = &decoded["4addr"];
        assert_eq!(entry.start_height, Some(42));
        assert_eq!(entry.tip_hash, Some([0x55u8; 32]));
        assert_eq!(entry.known_key_images[&([0xaau8; 32], 1)], [0x99u8; 32]);
        assert_eq!(entry.start_height, Some(42));
    }

    // ── group_transaction_records ──────────────────────────────────────────

    #[test]
    fn group_transaction_records_sums_per_txid_and_sets_confirmations() {
        let address = "4address";
        let outputs = vec![
            scanned(100, 0xaa, 0, 50),
            scanned(250, 0xaa, 1, 50),
            scanned(700, 0xbb, 0, 60),
        ];
        let records = group_transaction_records(&outputs, address, 64);
        assert_eq!(records.len(), 2, "one row per txid");

        // Newest first: tx bb (height 60) then tx aa (height 50).
        let newest = &records[0];
        assert_eq!(newest.txid, hash_hex(0xbb));
        assert_eq!(newest.amount, "700");
        assert_eq!(newest.block_height, Some(60));
        assert_eq!(newest.timestamp, None);
        assert_eq!(newest.from_address, None);
        assert_eq!(newest.to_address.as_deref(), Some(address));
        assert_eq!(newest.fee, None);
        assert!(matches!(
            newest.status,
            TxStatus::Confirmed { confirmations: 5 }
        ));

        let older = &records[1];
        assert_eq!(older.txid, hash_hex(0xaa));
        assert_eq!(older.amount, "350", "sum of both outputs of the txid");
        assert_eq!(older.block_height, Some(50));
        assert!(matches!(
            older.status,
            TxStatus::Confirmed { confirmations: 15 }
        ));

        assert!(group_transaction_records(&[], address, 64).is_empty());
    }

    #[test]
    fn group_transaction_records_confirmation_count_saturates_at_tip() {
        let outputs = vec![scanned(1, 0xaa, 0, 200)];
        let records = group_transaction_records(&outputs, "4addr", 100);
        assert!(matches!(
            records[0].status,
            TxStatus::Confirmed { confirmations: 1 }
        ));
    }

    // ── get_transactions batch parser ──────────────────────────────────────

    #[test]
    fn parse_batch_matches_kat_transaction() {
        let response = serde_json::json!({
            "status": "OK",
            "txs": [{ "as_hex": TX6_KAT_HEX.trim(), "tx_hash": TX6_KAT_TXID }],
            "txs_as_hex": [TX6_KAT_HEX.trim()],
        });
        let requested = [decode_hash32(TX6_KAT_TXID, "txid").expect("txid")];
        let parsed = parse_get_transactions_batch(&response, &requested).expect("batch parses");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, requested[0]);
        assert_eq!(parsed[0].1.txid(), TX6_KAT_TXID);
        assert_eq!(parsed[0].1.vout.len(), 4);
    }

    #[test]
    fn parse_batch_rejects_missing_or_malformed_entries() {
        let txid = decode_hash32(TX6_KAT_TXID, "txid").expect("txid");
        let response = serde_json::json!({
            "status": "OK",
            "txs": [{ "as_hex": TX6_KAT_HEX.trim() }],
        });
        // A requested hash that is not in the response is an error.
        let other = [0x99u8; 32];
        assert!(parse_get_transactions_batch(&response, &[other]).is_err());

        let missed = serde_json::json!({
            "status": "OK",
            "txs": [],
            "missed_tx": [TX6_KAT_TXID],
        });
        assert!(parse_get_transactions_batch(&missed, &[txid]).is_err());

        let failed = serde_json::json!({ "status": "Failed" });
        assert!(parse_get_transactions_batch(&failed, &[txid]).is_err());

        let no_hex = serde_json::json!({
            "status": "OK",
            "txs": [{ "tx_hash": TX6_KAT_TXID }],
        });
        assert!(parse_get_transactions_batch(&no_hex, &[txid]).is_err());

        let bad_hex = serde_json::json!({
            "status": "OK",
            "txs": [{ "as_hex": "zz" }],
        });
        assert!(parse_get_transactions_batch(&bad_hex, &[txid]).is_err());
    }

    // ── scan_blocks error paths (no network) ───────────────────────────────

    #[tokio::test]
    async fn scan_blocks_empty_daemon_list_errors_cleanly() {
        let client = reqwest::Client::new();
        let (a, spend_pub, view_pub) = test_keys();
        let err = scan_blocks(&client, &[], &a, &spend_pub, &view_pub, 1, 2)
            .await
            .expect_err("empty daemon list must error");
        assert!(matches!(err, PluginError::NetworkError(_)));
        assert!(
            err.to_string().contains("no daemon endpoints"),
            "err: {err}"
        );
    }

    #[tokio::test]
    async fn scan_blocks_invalid_daemon_list_errors_cleanly() {
        let client = reqwest::Client::new();
        let (a, spend_pub, view_pub) = test_keys();
        let urls = vec!["http://127.0.0.1:1/json_rpc".to_string()];
        let err = scan_blocks(&client, &urls, &a, &spend_pub, &view_pub, 1, 2)
            .await
            .expect_err("unreachable daemon must error");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");
    }

    #[tokio::test]
    async fn scan_blocks_empty_range_returns_empty_without_network() {
        let client = reqwest::Client::new();
        let (a, spend_pub, view_pub) = test_keys();
        let urls = vec!["http://127.0.0.1:1/json_rpc".to_string()];
        let out = scan_blocks(&client, &urls, &a, &spend_pub, &view_pub, 5, 4)
            .await
            .expect("inverted range is empty");
        assert!(out.is_empty());
    }

    // ── Live scan (ignored; requires network) ──────────────────────────────

    #[tokio::test]
    #[ignore = "requires network access to a public Monero daemon (stagenet)"]
    async fn live_scan_last_blocks_stagenet() {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .expect("test client");
        let urls = vec![
            "http://node.monerodevs.org:38089/json_rpc".to_string(),
            "http://stagenet.xmr-tw.org:38081/json_rpc".to_string(),
        ];
        let tip = daemon_height(&client, &urls).await.expect("stagenet tip");
        let from = tip.saturating_sub(4);

        // Count the transactions referenced by the 5 blocks.
        let mut tx_count = 0usize;
        for height in from..=tip {
            let result = daemon_rpc_failover(
                &client,
                &urls,
                "get_block",
                serde_json::json!({ "height": height }),
            )
            .await
            .expect("get_block");
            let hashes = tx_hashes_from_block_result(&result).expect("tx hashes");
            tx_count += hashes.len();
        }

        // Scan with unrelated keys: should succeed and find no owned outputs.
        let (a, spend_pub, view_pub) = test_keys();
        let outputs = scan_blocks(&client, &urls, &a, &spend_pub, &view_pub, from, tip)
            .await
            .expect("scan_blocks over last 5 stagenet blocks");
        eprintln!(
            "live_scan_last_blocks_stagenet: blocks {from}..={tip}, scanned {tx_count} transactions, {} owned outputs",
            outputs.len()
        );
        assert!(
            outputs.is_empty(),
            "random keys must not own any stagenet output, got {}",
            outputs.len()
        );
    }

    // ── daemon_height: max tip across alternates ───────────────────────────

    /// Serve one fixed JSON-RPC body on a loopback port for the duration of
    /// the test process (tiny std-only HTTP responder, `Connection: close`).
    fn spawn_fixed_json_rpc_server(body: &'static str) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
        let addr = listener.local_addr().expect("mock addr");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 4096];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = std::io::Write::write_all(&mut stream, response.as_bytes());
            }
        });
        format!("http://{addr}/json_rpc")
    }

    #[tokio::test]
    async fn daemon_height_takes_the_max_tip_across_alternate_endpoints() {
        let client = reqwest::Client::new();
        let low =
            spawn_fixed_json_rpc_server(r#"{"jsonrpc":"2.0","id":"0","result":{"height":101}}"#);
        let high =
            spawn_fixed_json_rpc_server(r#"{"jsonrpc":"2.0","id":"0","result":{"height":105}}"#);
        // Either order: the lagging endpoint must not win over the advanced one.
        let urls = vec![low.clone(), high.clone()];
        assert_eq!(
            daemon_height(&client, &urls).await.expect("max tip"),
            104,
            "lagging first endpoint must not hide the higher tip (105 - 1)"
        );
        let urls = vec![high, low];
        assert_eq!(daemon_height(&client, &urls).await.expect("max tip"), 104);
    }

    #[tokio::test]
    async fn daemon_height_ignores_a_failing_endpoint_and_errors_when_all_fail() {
        let client = reqwest::Client::new();
        let ok =
            spawn_fixed_json_rpc_server(r#"{"jsonrpc":"2.0","id":"0","result":{"height":200}}"#);
        let urls = vec!["http://127.0.0.1:1/json_rpc".to_string(), ok];
        assert_eq!(
            daemon_height(&client, &urls)
                .await
                .expect("reachable alternate"),
            199
        );

        let only_dead = vec!["http://127.0.0.1:1/json_rpc".to_string()];
        let err = daemon_height(&client, &only_dead)
            .await
            .expect_err("all endpoints dead must error");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");

        let empty: Vec<String> = Vec::new();
        let err = daemon_height(&client, &empty)
            .await
            .expect_err("no endpoints must error");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");

        let no_height = spawn_fixed_json_rpc_server(r#"{"jsonrpc":"2.0","id":"0","result":{}}"#);
        let err = daemon_height(&client, &[no_height])
            .await
            .expect_err("missing height must error");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");
    }
}
