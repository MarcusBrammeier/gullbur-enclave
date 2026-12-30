//! Own-output scanning, UTXO model, daemon helpers, fee/weight calculation and
//! deterministic input selection.
//!
//! ## Scanning rules (verified against upstream `monero-project/monero`)
//!
//! * `src/cryptonote_basic/cryptonote_format_utils.cpp` `is_out_to_acc_precomp`:
//!   for output `i`, the wallet tries the **main** derivation
//!   `der = 8·a·R` (from the `0x01` tx pubkey in `tx.extra`) first, then the
//!   **additional** derivation `der_i = 8·a·D_i` from the `0x04` additional tx
//!   pubkey list, **indexed by the output index** (`output_index <
//!   additional_tx_pub_keys.size()`). Both candidate derivations are filtered
//!   by the output's view tag (`derive_view_tag(der, i)`) before any key
//!   derivation, then the one-time key `K = Hs(der ‖ varint(i))·G + B_sub` is
//!   checked against the output key for every candidate subaddress.
//! * `src/device/device_default.cpp` `generate_output_ephemeral_keys`: a single
//!   subaddress destination uses `R = r·B_sub` as main tx pubkey (so the
//!   recipient's `8·a·R` equals the sender's `8·r·A_sub`); mixed or
//!   multi-subaddress transactions use `R = r·G` plus one additional pubkey
//!   per output (`D_i = s_i·G` for a standard destination, `D_i = s_i·B_sub`
//!   for a subaddress). Change back to the sender always uses the main
//!   derivation `8·a·R`, even when additional pubkeys are present.
//! * Amount decode is `decode_amount(der, i, ecdhInfo[i].amount, outPk[i])`,
//!   which also re-derives the commitment and refuses a mismatch.
//!
//! ## Weight and fee (verified upstream)
//!
//! * `cryptonote_format_utils.cpp` `get_transaction_weight(tx, blob_size)` is
//!   **`blob_size + bp_clawback`**, where `blob_size` is the full serialized
//!   transaction (`prefix + rct base + prunable`) and `bp_clawback` is zero
//!   unless a Bulletproofs+ proof has more than 2 padded outputs:
//!   `bp_base = (32·(6 + 7·2))/2 = 320`, `nlr = 6 + ceil_log2(n_padded)`,
//!   `bp_size = 32·(6 + 2·nlr)`,
//!   `clawback = (bp_base·n_padded − bp_size)·4/5`.
//!   (The older "base + 4·prunable" rule is **not** in upstream: v0.13 through
//!   master all use `blob_size + clawback`; for ≤ 2 outputs clawback = 0 so
//!   weight = prefix + base + prunable.)
//! * `wallet2.cpp` `calculate_fee(fee_per_kb, bytes)` =
//!   `ceil(bytes / 1024) · min(fee_per_kb, 240_000_000·1024)`. (Modern wallets
//!   use the per-byte path `calculate_fee_from_weight`: `weight ·
//!   fee_per_byte` rounded up to the daemon's `quantization_mask`; when
//!   `fee_per_kb = fee_per_byte·1024` the per-kB formula over-reserves by at
//!   most one kB. [`fee_from_weight`] implements the per-kB helper upstream
//!   exposes as `calculate_fee`.)
//! * `wallet2.cpp` `estimate_rct_tx_size` / `estimate_tx_weight` is the model
//!   used by [`estimate_tx_weight`] (11-ring CLSAG, BP+ proof, tagged keys).
//!
//! ## Daemon endpoints
//!
//! `monerod` exposes `get_fee_estimate` over JSON-RPC, but transactions and
//! output indices through the legacy JSON endpoints `/get_transactions`
//! (which also carries per-tx `output_indices`) and `/get_o_indexes.bin`
//! (binary). The helpers here therefore prefer the JSON-RPC method names when
//! a daemon/proxy answers them and fall back to `/get_transactions` derived
//! from the configured `.../json_rpc` URL (verified live against
//! `node.monerodevs.org`, 2026-12).
//!
//! None of the functions in this module ever handles a spend key: scanning,
//! selection and fee estimation only need the view secret, public keys and
//! public transaction data. The spend scalar stays in the signer.

use std::collections::HashSet;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use serde_json::Value;

use crypto_core::monero::Commitment;
use crypto_core::monero_tx::{
    commitment_mask, decode_amount, derivation_scalar, derive_output_key,
    derive_subaddress_spend_pub, derive_view_tag, generate_key_derivation,
};
use wallet_plugin::PluginError;

use crate::daemon_rpc_with;
use crate::tx_format::{self, Transaction};

/// One transaction output owned by the scanned account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedOutput {
    /// Transaction hash bytes (natural order, same as [`Transaction::transaction_hash`]).
    pub txid: [u8; 32],
    /// Index of the output in `tx.vout`.
    pub output_index: u32,
    /// Decrypted amount in piconero.
    pub amount: u64,
    /// `Hs(der ‖ varint(output_index))` — the amount-encryption / commitment key.
    pub amount_key: [u8; 32],
    /// Commitment mask `Hs("commitment_mask" ‖ amount_key)`.
    pub mask: [u8; 32],
    /// Compressed one-time output key `K` from the output itself.
    pub one_time_key: [u8; 32],
    /// The scalar added to the spend secret to sign this output:
    /// `x = Hs(der ‖ varint(output_index)) + b` (equal to `amount_key`).
    pub tweak: [u8; 32],
    /// Subaddress major index this output pays to (0, 0 = primary address).
    pub subaddress_major: u32,
    /// Subaddress minor index.
    pub subaddress_minor: u32,
    /// `tx.unlock_time` (block height or timestamp; 0 = unlocked immediately).
    pub unlock_time: u64,
    /// Global output index on chain, once filled in from the daemon.
    pub global_index: Option<u64>,
    /// Compressed Pedersen commitment `rct.outPk[i]`.
    pub commitment: [u8; 32],
    /// Whether this output has been spent (filled in by the wallet's UTXO set).
    pub spent: bool,
}

impl OwnedOutput {
    /// The `(txid, output_index)` outpoint this output identifies.
    pub fn outpoint(&self) -> ([u8; 32], u32) {
        (self.txid, self.output_index)
    }

    /// The subaddress index `(major, minor)`.
    pub fn subaddress(&self) -> (u32, u32) {
        (self.subaddress_major, self.subaddress_minor)
    }
}

/// Decompress a 32-byte compressed Edwards point, mapping failure to a plugin error.
fn decompress_point(bytes: &[u8; 32], what: &str) -> Result<EdwardsPoint, PluginError> {
    CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or_else(|| PluginError::Internal(format!("invalid {what} point in transaction")))
}

/// Scan one transaction for outputs belonging to the account.
///
/// `view_secret` is the account view secret `a`, `spend_pub` the account spend
/// public key `B` and `view_pub` the account view public key `A` (accepted for
/// API symmetry; the recipient derivation only needs `view_secret`).
///
/// `subaddresses` lists the `(major, minor)` indices to test; an empty slice
/// means the primary address `(0, 0)` only (Monero wallets always include
/// `(0, 0)`). Each output is matched against the main tx pubkey derivation and
/// then the additional tx pubkey for that output index, with the view tag as a
/// prefilter — see the module docs for the upstream rules.
///
/// Outputs are returned in increasing output index order. A matched output
/// whose amount fails the commitment check is an error: the key matched, so a
/// corrupted ciphertext is a malformed transaction, not a non-owned output.
pub fn scan_transaction(
    view_secret: &Scalar,
    spend_pub: &EdwardsPoint,
    _view_pub: &EdwardsPoint,
    tx: &Transaction,
    txid: [u8; 32],
    subaddresses: &[(u32, u32)],
) -> Result<Vec<OwnedOutput>, PluginError> {
    let coinbase = tx.is_coinbase();
    if !coinbase
        && (tx.rct.ecdh_amounts.len() != tx.vout.len() || tx.rct.out_pk.len() != tx.vout.len())
    {
        return Err(PluginError::Internal(
            "transaction output count does not match RCT ecdhInfo/outPk".into(),
        ));
    }

    let extra = tx_format::parse_extra_pubkeys(&tx.extra)?;
    let tx_pubkey_bytes = extra.tx_pubkey.ok_or_else(|| {
        PluginError::Internal("transaction extra has no transaction public key".into())
    })?;
    let tx_pubkey = decompress_point(&tx_pubkey_bytes, "tx public key")?;

    if !extra.additional_pubkeys.is_empty() && extra.additional_pubkeys.len() != tx.vout.len() {
        return Err(PluginError::Internal(
            "additional tx public key count does not match output count".into(),
        ));
    }
    let mut additional_points = Vec::with_capacity(extra.additional_pubkeys.len());
    for key in &extra.additional_pubkeys {
        additional_points.push(decompress_point(key, "additional tx public key")?);
    }

    // Resolve the candidate subaddress spend public keys once.
    let requested: Vec<(u32, u32)> = if subaddresses.is_empty() {
        vec![(0, 0)]
    } else {
        subaddresses.to_vec()
    };
    let mut seen_subaddresses = HashSet::new();
    let mut candidates: Vec<((u32, u32), EdwardsPoint)> = Vec::with_capacity(requested.len());
    for (major, minor) in requested {
        if !seen_subaddresses.insert((major, minor)) {
            continue;
        }
        let sub_spend = derive_subaddress_spend_pub(view_secret, spend_pub, major, minor);
        candidates.push(((major, minor), sub_spend));
    }

    // Recipient derivation for the main tx pubkey: 8·a·R.
    let main_der = generate_key_derivation(&tx_pubkey, view_secret);

    let mut owned = Vec::new();
    for (index, out) in tx.vout.iter().enumerate() {
        let out_key = *out.target.key();
        let view_tag = out.target.view_tag();

        // Main derivation first, then the additional pubkey for this output
        // index (upstream `is_out_to_acc_precomp` order).
        let mut ders = Vec::with_capacity(2);
        ders.push(main_der);
        if let Some(additional) = additional_points.get(index) {
            ders.push(generate_key_derivation(additional, view_secret));
        }

        'derivations: for der in &ders {
            // View-tag prefilter: one byte rejects almost all foreign outputs
            // before the costlier scalar multiplication per subaddress.
            if let Some(tag) = view_tag
                && derive_view_tag(der, index) != tag
            {
                continue;
            }

            for ((major, minor), sub_spend) in &candidates {
                let (derived_key, _) = derive_output_key(der, index, sub_spend);
                if derived_key.compress().to_bytes() != out_key {
                    continue;
                }

                let amount_key = derivation_scalar(der, index);
                let (amount, mask, commitment_bytes) = if coinbase {
                    // Coinbase outputs are RCTTypeNull: the amount is stored in
                    // plaintext in `tx_out.amount` and there is no Pedersen
                    // commitment mask in the transaction. Monero's database
                    // assigns every cleartext coinbase output the fixed
                    // placeholder commitment `1·G + amount·H` (mask scalar 1,
                    // `rct::zeroCommit(amount)`) and requires spends to open it
                    // with that mask; `get_outs` returns the same commitment.
                    let amount = out.amount;
                    let mask = Scalar::from(1u8);
                    let commitment = Commitment::new(mask, amount)
                        .calculate()
                        .compress()
                        .to_bytes();
                    (amount, mask.to_bytes(), commitment)
                } else {
                    let commitment_bytes = *tx.rct.out_pk.get(index).ok_or_else(|| {
                        PluginError::Internal("transaction missing outPk for output".into())
                    })?;
                    let commitment_point =
                        decompress_point(&commitment_bytes, "output commitment")?;
                    let ecdh = *tx.rct.ecdh_amounts.get(index).ok_or_else(|| {
                        PluginError::Internal("transaction missing ecdhInfo for output".into())
                    })?;
                    let amount =
                        decode_amount(der, index, ecdh, &commitment_point).ok_or_else(|| {
                            PluginError::Internal(format!(
                                "owned output {index} failed amount/commitment verification"
                            ))
                        })?;
                    let mask = commitment_mask(&amount_key).to_bytes();
                    (amount, mask, commitment_bytes)
                };
                let output_index = u32::try_from(index)
                    .map_err(|_| PluginError::Internal("output index exceeds u32".into()))?;

                owned.push(OwnedOutput {
                    txid,
                    output_index,
                    amount,
                    amount_key: amount_key.to_bytes(),
                    mask,
                    one_time_key: out_key,
                    tweak: amount_key.to_bytes(),
                    subaddress_major: *major,
                    subaddress_minor: *minor,
                    unlock_time: tx.unlock_time,
                    global_index: None,
                    commitment: commitment_bytes,
                    spent: false,
                });
                break 'derivations;
            }
        }
    }

    Ok(owned)
}

// ── Daemon helpers ─────────────────────────────────────────────────────────

/// Validate a 64-character hex transaction id and return its bytes.
fn parse_txid_hex(txid_hex: &str) -> Result<[u8; 32], PluginError> {
    let bytes = hex::decode(txid_hex.trim())
        .map_err(|e| PluginError::Internal(format!("invalid txid hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(PluginError::Internal(
            "txid must be 32 bytes (64 hex characters)".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Derive a legacy JSON endpoint from a configured JSON-RPC URL.
///
/// `http://host:18089/json_rpc` + `/get_transactions` →
/// `http://host:18089/get_transactions`. Returns `None` when the URL does not
/// end in `/json_rpc` (the caller can then fall back to JSON-RPC methods).
pub(crate) fn legacy_endpoint(url: &str, path: &str) -> Option<String> {
    let base = url
        .strip_suffix("/json_rpc")
        .or_else(|| url.strip_suffix("/json_rpc/"))?;
    Some(format!("{base}{path}"))
}

/// POST a raw JSON body (no JSON-RPC envelope) and reject `error` responses.
pub(crate) async fn post_json(
    client: &reqwest::Client,
    url: &str,
    body: &Value,
) -> Result<Value, PluginError> {
    let resp = client
        .post(url)
        .json(body)
        .send()
        .await
        .map_err(|e| PluginError::NetworkError(format!("{url}: {e}")))?;
    let json: Value = resp
        .json()
        .await
        .map_err(|e| PluginError::NetworkError(format!("{url}: bad JSON: {e}")))?;
    if let Some(err) = json.get("error") {
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown RPC error");
        return Err(PluginError::NetworkError(msg.to_string()));
    }
    Ok(json)
}

/// POST a JSON body to a monerod URI endpoint (e.g. `/send_raw_transaction`,
/// `/get_outs`) across the daemon URL list with per-URL retries.
///
/// monerod 0.18 exposes these as URI handlers (`POST /<name>` with JSON), not
/// as JSON-RPC methods — calling them via `/json_rpc` returns -32601.
pub(crate) async fn post_daemon_uri(
    client: &reqwest::Client,
    urls: &[String],
    path: &str,
    body: &Value,
) -> Result<Value, PluginError> {
    let mut last_err: Option<String> = None;
    for url in urls {
        let Some(endpoint) = legacy_endpoint(url, path) else {
            continue;
        };
        for attempt in 0..3u32 {
            match post_json(client, &endpoint, body).await {
                Ok(json) => return Ok(json),
                Err(e) => {
                    last_err = Some(format!("{endpoint}: {e}"));
                    if attempt < 2 {
                        tokio::time::sleep(std::time::Duration::from_millis(
                            250 * u64::from(attempt + 1),
                        ))
                        .await;
                    }
                }
            }
        }
    }
    Err(PluginError::NetworkError(format!(
        "all daemon endpoints failed ({path}): {}",
        last_err.unwrap_or_else(|| "no endpoint".into())
    )))
}

/// Extract the raw transaction hex from a `get_transactions` /
/// `get_transaction` response.
///
/// Accepts both the legacy `/get_transactions` top-level shape
/// (`{"status":"OK","txs":[{"as_hex":"…"}]}` / `"txs_as_hex":[…]`) and a
/// JSON-RPC `result` wrapper. Pure — used by [`fetch_transaction`].
fn parse_transaction_hex(value: &Value) -> Result<String, PluginError> {
    let root = value.get("result").unwrap_or(value);
    if let Some(status) = root.get("status").and_then(|v| v.as_str())
        && !status.eq_ignore_ascii_case("OK")
    {
        return Err(PluginError::NetworkError(format!(
            "daemon get_transactions failed: {status}"
        )));
    }
    if let Some(missed) = root.get("missed_tx").and_then(|v| v.as_array())
        && !missed.is_empty()
    {
        return Err(PluginError::NetworkError(
            "daemon does not know the requested transaction".into(),
        ));
    }
    if let Some(txs) = root.get("txs").and_then(|v| v.as_array())
        && let Some(first) = txs.first()
    {
        if let Some(hex) = first
            .get("as_hex")
            .and_then(|v| v.as_str())
            .filter(|hex| !hex.is_empty())
        {
            return Ok(hex.to_string());
        }
        if let Some(hex) = first
            .get("pruned_as_hex")
            .and_then(|v| v.as_str())
            .filter(|hex| !hex.is_empty())
        {
            return Ok(hex.to_string());
        }
    }
    if let Some(hex) = root
        .get("txs_as_hex")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        && !hex.is_empty()
    {
        return Ok(hex.to_string());
    }
    if let Some(hex) = root.get("as_hex").and_then(|v| v.as_str())
        && !hex.is_empty()
    {
        return Ok(hex.to_string());
    }
    Err(PluginError::NetworkError(
        "daemon response contains no transaction hex".into(),
    ))
}

/// Parse a daemon response into a [`Transaction`]. Pure.
pub(crate) fn transaction_from_daemon_response(value: &Value) -> Result<Transaction, PluginError> {
    let hex_text = parse_transaction_hex(value)?;
    let raw = hex::decode(hex_text.trim())
        .map_err(|e| PluginError::Internal(format!("daemon returned invalid tx hex: {e}")))?;
    Ok(Transaction::deserialize(&raw)?)
}

/// Fetch and parse a transaction by txid.
///
/// Uses the legacy `/get_transactions` endpoint derived from each configured
/// `…/json_rpc` URL (with endpoint failover); if no URL has that suffix, falls
/// back to the JSON-RPC method `get_transaction` with `{"tx_hash": txid}`.
pub async fn fetch_transaction(
    client: &reqwest::Client,
    urls: &[String],
    txid_hex: &str,
) -> Result<Transaction, PluginError> {
    let _ = parse_txid_hex(txid_hex)?;
    if urls.is_empty() {
        return Err(PluginError::NetworkError(
            "no daemon endpoints configured for this network".into(),
        ));
    }

    let mut last_err: Option<String> = None;
    let mut tried_legacy = false;
    for url in urls {
        let Some(endpoint) = legacy_endpoint(url, "/get_transactions") else {
            continue;
        };
        tried_legacy = true;
        let body = serde_json::json!({
            "txs_hashes": [txid_hex],
            "decode_as_json": false,
        });
        match post_json(client, &endpoint, &body).await {
            Ok(json) => return transaction_from_daemon_response(&json),
            Err(e) => last_err = Some(e.to_string()),
        }
    }

    if !tried_legacy {
        let result = daemon_rpc_with(
            client,
            urls,
            "get_transaction",
            serde_json::json!({ "tx_hash": txid_hex, "decode_as_json": false }),
        )
        .await?;
        return transaction_from_daemon_response(&result);
    }

    Err(PluginError::NetworkError(format!(
        "all daemon endpoints failed to fetch transaction {txid_hex}: {}",
        last_err.unwrap_or_else(|| "no legacy /get_transactions endpoint".into())
    )))
}

/// Parse a `get_o_indexes` result (`{"o_indexes":[…],"status":"OK"}`). Pure.
fn parse_o_indexes_result(result: &Value) -> Result<Vec<u64>, PluginError> {
    if let Some(status) = result.get("status").and_then(|v| v.as_str())
        && !status.eq_ignore_ascii_case("OK")
    {
        return Err(PluginError::NetworkError(format!(
            "daemon get_o_indexes failed: {status}"
        )));
    }
    let arr = result
        .get("o_indexes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            PluginError::NetworkError("get_o_indexes response missing 'o_indexes'".into())
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        out.push(
            v.as_u64()
                .ok_or_else(|| PluginError::NetworkError("non-u64 entry in o_indexes".into()))?,
        );
    }
    Ok(out)
}

/// Extract global output indices from a `/get_transactions` response's
/// per-transaction `output_indices` array. Pure.
fn parse_output_indices(value: &Value) -> Result<Vec<u64>, PluginError> {
    let root = value.get("result").unwrap_or(value);
    if let Some(status) = root.get("status").and_then(|v| v.as_str())
        && !status.eq_ignore_ascii_case("OK")
    {
        return Err(PluginError::NetworkError(format!(
            "daemon get_transactions failed: {status}"
        )));
    }
    let txs = root
        .get("txs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| PluginError::NetworkError("daemon response missing 'txs' array".into()))?;
    let first = txs
        .first()
        .ok_or_else(|| PluginError::NetworkError("daemon returned no transaction entry".into()))?;
    let arr = first
        .get("output_indices")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            PluginError::NetworkError(
                "transaction entry has no 'output_indices' (still in the pool?)".into(),
            )
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        out.push(
            v.as_u64().ok_or_else(|| {
                PluginError::NetworkError("non-u64 entry in output_indices".into())
            })?,
        );
    }
    Ok(out)
}

/// Fetch the global output indices of a transaction's outputs.
///
/// Tries the JSON-RPC method `get_o_indexes` with `{"txid": txid_hex}` first
/// (returns `o_indexes`); if the daemon does not expose that method, falls
/// back to `/get_transactions`, whose per-tx `output_indices` field lists the
/// same global indices for confirmed transactions.
pub async fn output_global_indices(
    client: &reqwest::Client,
    urls: &[String],
    txid_hex: &str,
) -> Result<Vec<u64>, PluginError> {
    let _ = parse_txid_hex(txid_hex)?;
    if urls.is_empty() {
        return Err(PluginError::NetworkError(
            "no daemon endpoints configured for this network".into(),
        ));
    }

    // Legacy `/get_transactions` carries `output_indices` on monerod 0.18; the
    // JSON-RPC `get_o_indexes` method doesn't exist there (it is a bin-only
    // endpoint, -32601), so it is only a fallback.
    let mut last_err: Option<String> = None;
    for url in urls {
        let Some(endpoint) = legacy_endpoint(url, "/get_transactions") else {
            continue;
        };
        let body = serde_json::json!({
            "txs_hashes": [txid_hex],
            "decode_as_json": false,
        });
        for attempt in 0..3u32 {
            match post_json(client, &endpoint, &body).await {
                Ok(json) => match parse_output_indices(&json) {
                    Ok(indices) => return Ok(indices),
                    Err(e) => {
                        last_err = Some(format!("{endpoint}: {e}"));
                        break;
                    }
                },
                Err(e) => {
                    last_err = Some(format!("{endpoint}: {e}"));
                    if attempt < 2 {
                        tokio::time::sleep(std::time::Duration::from_millis(
                            250 * u64::from(attempt + 1),
                        ))
                        .await;
                    }
                }
            }
        }
    }

    if let Ok(result) = daemon_rpc_with(
        client,
        urls,
        "get_o_indexes",
        serde_json::json!({ "txid": txid_hex }),
    )
    .await
        && let Ok(indices) = parse_o_indexes_result(&result)
    {
        return Ok(indices);
    }

    Err(PluginError::NetworkError(format!(
        "failed to fetch output indices for {txid_hex}: {}",
        last_err.unwrap_or_else(|| "no legacy /get_transactions endpoint".into())
    )))
}

/// Parse the fee-per-kB rate from a `get_fee_estimate` result. Pure.
///
/// Upstream `get_fee_estimate` returns `fee` in piconero **per byte** (since
/// the per-byte fee hard fork; verified live: `{"fee":20000,"fees":[20000,
/// 80000,320000,4000000],"quantization_mask":10000}`), so a response with
/// `fee_per_byte` or `fee` is converted with `× 1024`. Some RPC proxies/docs
/// expose an explicit `fee_per_kb` field, which is returned unchanged.
pub(crate) fn parse_fee_per_kb(result: &Value) -> Result<u64, PluginError> {
    if let Some(status) = result.get("status").and_then(|v| v.as_str())
        && !status.eq_ignore_ascii_case("OK")
    {
        return Err(PluginError::NetworkError(format!(
            "daemon get_fee_estimate failed: {status}"
        )));
    }
    if let Some(v) = result.get("fee_per_kb").and_then(|v| v.as_u64()) {
        return Ok(v);
    }
    if let Some(v) = result.get("fee_per_byte").and_then(|v| v.as_u64()) {
        return Ok(v.saturating_mul(1024));
    }
    if let Some(v) = result.get("fee").and_then(|v| v.as_u64()) {
        return Ok(v.saturating_mul(1024));
    }
    Err(PluginError::NetworkError(
        "get_fee_estimate response has no fee fields".into(),
    ))
}

/// Fetch the daemon's base fee rate in piconero per kB.
pub async fn fee_per_kb(client: &reqwest::Client, urls: &[String]) -> Result<u64, PluginError> {
    let result = daemon_rpc_with(client, urls, "get_fee_estimate", serde_json::json!({})).await?;
    parse_fee_per_kb(&result)
}

// ── Weight and fee ─────────────────────────────────────────────────────────

/// Ring size assumed by [`estimate_tx_weight`] (16 = 15 decoys + 1 real, the
/// HF v15+ minimum mixin of 15).
pub const ESTIMATE_RING_SIZE: usize = 16;

/// Bytes assumed per ring offset in [`estimate_tx_weight`] (upstream
/// `estimate_rct_tx_size` uses 2 bytes per member offset).
const ESTIMATE_OFFSET_BYTES: usize = 2;

/// Upstream `MAX_2021_FEES_PER_BYTE.back() * 1024`, used by `calculate_fee`.
const MAX_FEE_PER_KB: u64 = 240_000_000 * 1024;

/// `ceil(log2(n))` for `n >= 1` (`0` for `n <= 1`).
fn ceil_log2(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    usize::BITS as usize - (n - 1).leading_zeros() as usize
}

/// The next power of two `>= n` (1 for `n <= 1`).
fn next_pow2(n: usize) -> usize {
    if n <= 1 { 1 } else { 1usize << ceil_log2(n) }
}

/// Monero transaction weight for an unpruned RCT v2 transaction.
///
/// `prefix_and_base_size` is `tx_prefix.len() + rct_base.len()` (version …
/// extra, plus rct type/txnFee/ecdhInfo/outPk); `prunable_size` is
/// `rct_prunable.len()` (Bulletproofs+ proof, CLSAGs, pseudoOuts).
///
/// Upstream `get_transaction_weight(tx, blob_size)` is `blob_size +
/// bp_clawback`, i.e. the full serialized size plus the Bulletproofs+ clawback
/// when padded outputs > 2. This helper handles the clawback-free case
/// (weight = prefix + base + prunable, exact for ≤ 2 outputs); use
/// [`tx_weight_for_outputs`] when the output count is known and may exceed 2.
pub fn tx_weight(prefix_and_base_size: usize, prunable_size: usize) -> usize {
    prefix_and_base_size.saturating_add(prunable_size)
}

/// Bulletproofs+ weight clawback for `n_padded_outputs` (a power of two ≥
/// `n_outputs`): `0` for ≤ 2, else `(320·n_padded − 32·(6 + 2·nlr))·4/5`
/// where `nlr = 6 + log2(n_padded)`. Mirrors
/// `get_transaction_weight_clawback` for `RCTTypeBulletproofPlus`.
pub fn bp_plus_clawback(n_padded_outputs: usize) -> usize {
    if n_padded_outputs <= 2 {
        return 0;
    }
    // (32 * ((plus ? 6 : 9) + 7 * 2)) / 2 for plus = true.
    const BP_BASE: usize = (32 * (6 + 7 * 2)) / 2;
    let log_padded = ceil_log2(n_padded_outputs);
    let nlr = 6 + log_padded;
    let bp_size = 32 * (6 + 2 * nlr);
    let notional = BP_BASE.saturating_mul(n_padded_outputs);
    notional.saturating_sub(bp_size).saturating_mul(4) / 5
}

/// [`tx_weight`] plus the Bulletproofs+ clawback for `n_outputs`, matching
/// upstream `get_transaction_weight(tx, blob_size)`.
pub fn tx_weight_for_outputs(
    prefix_and_base_size: usize,
    prunable_size: usize,
    n_outputs: usize,
) -> usize {
    let padded = next_pow2(n_outputs);
    tx_weight(prefix_and_base_size, prunable_size).saturating_add(bp_plus_clawback(padded))
}

/// Fee in piconero for a transaction of `weight` at `fee_per_kb`.
///
/// Upstream `wallet2.cpp` `calculate_fee(fee_per_kb, bytes)`:
/// `kB = ceil(bytes / 1024)`, `fee = kB * fee_per_kb`, with `fee_per_kb`
/// clamped to `240_000_000 * 1024`. Note a zero-weight input yields zero fee;
/// arithmetic saturates instead of overflowing.
pub fn fee_from_weight(weight: usize, fee_per_kb: u64) -> u64 {
    let rate = fee_per_kb.min(MAX_FEE_PER_KB);
    let weight = u64::try_from(weight).unwrap_or(u64::MAX);
    let kb = weight.saturating_add(1023) / 1024;
    kb.saturating_mul(rate)
}

/// Approximate weight of a 1-input/2-output-style RCT type-6 transaction with
/// `n_inputs` inputs and `n_outputs` outputs, for the Amount/fee step before
/// signing.
///
/// Modeled on the type-6 wire layout and upstream `estimate_rct_tx_size`:
/// * prefix overhead: version + unlock_time + vin/vout counts + extra length +
///   `0x01 ‖ R` tagged pubkey (38 bytes; extra = 33-byte pubkey field);
/// * per input: tag + amount varint + offset count + `ESTIMATE_RING_SIZE`
///   offsets at `ESTIMATE_OFFSET_BYTES` each + 32-byte key image (57 bytes);
/// * per output: amount varint + tagged key (tag + 32-byte key) + view tag
///   (35 bytes);
/// * rct base: type + 4-byte fee varint + 8-byte ecdh + 32-byte outPk per output;
/// * prunable: `nbp` varint + BP+ proof `6·32 + 2·rounds·32 + 2` with
///   `rounds = 6 + ceil_log2(n_outputs)` (192 + 64·rounds + 2), CLSAG
///   `32·(ring_size + 2)` per input, 32-byte pseudoOut per input;
/// * plus the BP+ clawback when `n_outputs > 2`.
///
/// Assumes a standard tx with only the main tx pubkey in `extra` (add
/// `32·n_outputs + 2` for a mixed/subaddress tx with additional pubkeys) and
/// ring offsets that fit in 2-byte varints. Deliberately a few bytes
/// conservative versus real CLSAG/BP+ sizes.
pub fn estimate_tx_weight(n_inputs: usize, n_outputs: usize) -> usize {
    let n_inputs = n_inputs.max(1);
    let n_outputs = n_outputs.max(1);
    let mut weight = 1 + 1 + 1 + 1 + 1 + 33;
    weight += n_inputs * (1 + 1 + 1 + ESTIMATE_RING_SIZE * ESTIMATE_OFFSET_BYTES + 32);
    weight += n_outputs * 35;
    weight += 1 + 4 + n_outputs * (8 + 32);
    let rounds = 6 + ceil_log2(n_outputs);
    weight += 1 + 6 * 32 + 2 * rounds * 32 + 2;
    weight += n_inputs * 32 * (ESTIMATE_RING_SIZE + 2);
    weight += n_inputs * 32;
    weight.saturating_add(bp_plus_clawback(next_pow2(n_outputs)))
}

// ── Input selection ────────────────────────────────────────────────────────

/// Deterministically select unspent outputs covering `target + fee_budget`.
///
/// Greedy oldest-first: outputs are ordered by lowest known `global_index`
/// first (outputs with no global index sort last), then by `txid` and
/// `output_index` so the result is reproducible. Spent outputs and zero-value
/// outputs are skipped, and duplicate `(txid, output_index)` entries are only
/// ever selected once. Returns `PluginError::Internal("insufficient funds:
/// …")` when the sum of eligible outputs is short.
pub fn select_inputs(
    outputs: &[OwnedOutput],
    target: u64,
    fee_budget: u64,
) -> Result<Vec<OwnedOutput>, PluginError> {
    let required = target.saturating_add(fee_budget);
    if required == 0 {
        return Err(PluginError::Internal(
            "input selection requires a non-zero target or fee budget".into(),
        ));
    }

    let mut eligible: Vec<&OwnedOutput> = outputs
        .iter()
        .filter(|o| !o.spent && o.amount > 0)
        .collect();
    eligible.sort_by_key(|o| (o.global_index.unwrap_or(u64::MAX), o.txid, o.output_index));

    let mut seen = HashSet::new();
    let mut selected = Vec::new();
    let mut total: u128 = 0;
    for output in eligible {
        if !seen.insert(output.outpoint()) {
            continue;
        }
        selected.push(output.clone());
        total = total.saturating_add(u128::from(output.amount));
        if total >= u128::from(required) {
            return Ok(selected);
        }
    }

    Err(PluginError::Internal(format!(
        "insufficient funds: {total} piconero available, {required} piconero required (target {target} + fee budget {fee_budget})"
    )))
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx_format::{ClsagSig, RctSignatures, TxIn, TxOut, TxOutTarget, encode_extra};
    use crypto_core::monero_bp::BulletproofPlus;
    use crypto_core::monero_tx::{
        additional_tx_pubkey, construct_output, derive_subaddress_view_pub, output_mask,
        subaddress_tx_pubkey, tx_pubkey,
    };
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

    const TX6_KAT_HEX: &str = include_str!("../tests/data/tx6_kat.hex");
    const CLSAG_TX_KAT_HEX: &str = include_str!("../tests/data/clsag_tx_kat.hex");

    fn scalar_from_hex(s: &str) -> Scalar {
        let v = hex::decode(s).expect("hex");
        let mut b = [0u8; 32];
        b.copy_from_slice(&v);
        Scalar::from_canonical_bytes(b)
            .into_option()
            .expect("scalar")
    }

    fn point_from_hex(s: &str) -> EdwardsPoint {
        let v = hex::decode(s).expect("hex");
        let mut b = [0u8; 32];
        b.copy_from_slice(&v);
        CompressedEdwardsY(b).decompress().expect("point")
    }

    fn kat_tx(hex_text: &str) -> Transaction {
        let raw = hex::decode(hex_text.trim()).expect("valid hex fixture");
        Transaction::deserialize(&raw).expect("fixture parses")
    }

    /// Wallet debug keys recorded for the monero-oxide clsag_tx vector.
    fn clsag_wallet_keys() -> (Scalar, EdwardsPoint, EdwardsPoint) {
        let a = scalar_from_hex("9df81dd2e369004d3737850e4f0abaf2111720f270b174acf8e08547e41afb0b");
        let b = scalar_from_hex("25f7339ce03a0206129c0bdd78396f80bf28183ccd16084d4ab1cbaf74f0c204");
        let spend_pub = ED25519_BASEPOINT_POINT * b;
        let view_pub = ED25519_BASEPOINT_POINT * a;
        (a, spend_pub, view_pub)
    }

    /// Build a minimal, layout-valid type-6 transaction (dummy CLSAG/BP+
    /// bodies: scanning never verifies signatures or proofs).
    fn synthetic_tx(
        vout: Vec<TxOut>,
        ecdh: Vec<[u8; 8]>,
        out_pk: Vec<[u8; 32]>,
        extra: Vec<u8>,
        unlock_time: u64,
    ) -> Transaction {
        let n_out = vout.len().max(1);
        let rounds = 6 + ceil_log2(n_out);
        let proof = BulletproofPlus {
            a: [0u8; 32],
            a1: [0u8; 32],
            b: [0u8; 32],
            r1: [0u8; 32],
            s1: [0u8; 32],
            d1: [0u8; 32],
            l: vec![[0u8; 32]; rounds],
            r: vec![[0u8; 32]; rounds],
        };
        let rct = RctSignatures {
            txn_fee: 1_000,
            ecdh_amounts: ecdh,
            out_pk,
            bulletproofs_plus: vec![proof],
            clsags: vec![ClsagSig {
                s: vec![[0u8; 32]; ESTIMATE_RING_SIZE],
                c1: [0u8; 32],
                d: [0u8; 32],
            }],
            pseudo_outs: vec![[0u8; 32]],
        };
        Transaction::new(
            unlock_time,
            vec![TxIn::new(vec![1u64; ESTIMATE_RING_SIZE], [0u8; 32])],
            vout,
            extra,
        )
        .with_rct_signatures(rct)
        .expect("synthetic transaction layout is valid")
    }

    fn out_from_keys(keys: &crypto_core::monero_tx::OutputKeys) -> TxOut {
        TxOut {
            amount: 0,
            target: TxOutTarget::TaggedKey {
                key: keys.key,
                view_tag: keys.view_tag,
            },
        }
    }

    fn owned(amount: u64, txid_byte: u8, index: u32, global: Option<u64>) -> OwnedOutput {
        OwnedOutput {
            txid: [txid_byte; 32],
            output_index: index,
            amount,
            amount_key: [0u8; 32],
            mask: [0u8; 32],
            one_time_key: [0u8; 32],
            tweak: [0u8; 32],
            subaddress_major: 0,
            subaddress_minor: 0,
            unlock_time: 0,
            global_index: global,
            commitment: [0u8; 32],
            spent: false,
        }
    }

    // ── Scanning ───────────────────────────────────────────────────────────

    #[test]
    fn scan_clsag_tx_kat_finds_only_output_zero() {
        let (a, spend_pub, view_pub) = clsag_wallet_keys();
        let tx = kat_tx(CLSAG_TX_KAT_HEX);
        let txid = tx.transaction_hash();
        let found = scan_transaction(&a, &spend_pub, &view_pub, &tx, txid, &[(0, 0)])
            .expect("scan succeeds on the KAT");
        assert_eq!(found.len(), 1, "exactly output 0 belongs to the wallet");
        let out = &found[0];
        assert_eq!(out.output_index, 0);
        assert_eq!(out.amount, 60_363_387_616_637);
        assert_eq!(out.txid, txid);
        assert_eq!(out.one_time_key, *tx.vout[0].target.key());
        assert_eq!(out.commitment, tx.rct.out_pk[0]);
        assert_eq!(out.subaddress(), (0, 0));
        assert_eq!(out.unlock_time, 0);
        assert_eq!(out.global_index, None);
        assert!(!out.spent);
        assert_eq!(out.tweak, out.amount_key);

        // The recorded derivation: 8·a·R, view tag 0xcf, mask from the scalar.
        let tx_pubkey =
            point_from_hex("a57c93fb0ca77ab96b7dfd7380c4842d1e58c055430e0d425cd1c76c578cca39");
        let der = generate_key_derivation(&tx_pubkey, &a);
        assert_eq!(derive_view_tag(&der, 0), 0xcf);
        assert_eq!(tx.vout[0].target.view_tag(), Some(0xcf));
        assert_eq!(out.amount_key, derivation_scalar(&der, 0).to_bytes());
        assert_eq!(out.tweak, derivation_scalar(&der, 0).to_bytes());
        assert_eq!(out.mask, output_mask(&der, 0).to_bytes());

        // Output 1 is the external recipient and must not appear.
        assert!(found.iter().all(|o| o.output_index != 1));

        // A wrong view secret finds nothing (view-tag prefilter or key check).
        let wrong = a + Scalar::from(1u64);
        let none = scan_transaction(&wrong, &spend_pub, &view_pub, &tx, txid, &[(0, 0)])
            .expect("scan succeeds with a foreign key");
        assert!(none.is_empty());
    }

    #[test]
    fn scan_tx6_kat_has_no_recorded_wallet_keys() {
        // The monero-oxide transactions.json vector carries only the raw tx,
        // not the wallet's view/spend secrets, so ownership of its 4 outputs
        // cannot be derived. Assert scanning with unrelated keys (the clsag_tx
        // wallet's) produces no false positives and does not error.
        let (a, spend_pub, view_pub) = clsag_wallet_keys();
        let tx = kat_tx(TX6_KAT_HEX);
        assert_eq!(tx.vout.len(), 4);
        let txid = tx.transaction_hash();
        let found = scan_transaction(&a, &spend_pub, &view_pub, &tx, txid, &[(0, 0)])
            .expect("scan succeeds on tx6");
        assert!(
            found.is_empty(),
            "no outputs of tx6 belong to the clsag wallet"
        );

        // The empty-subaddress list default (primary only) is equivalent.
        let found_default = scan_transaction(&a, &spend_pub, &view_pub, &tx, txid, &[])
            .expect("scan succeeds on tx6 with default subaddresses");
        assert!(found_default.is_empty());
    }

    #[tokio::test]
    async fn coinbase_scan_uses_placeholder_commitment() {
        use crypto_core::signer_handle::{KeyPath, LocalSigner, SignerHandle};

        // Synthetic regtest-style coinbase tx (RCT type 0, cleartext amount) mined
        // to the LocalSigner(seed = [0x42; 64]) index-0 account under the current
        // Monero derivation (view = sc_reduce32(keccak256(spend)), no 8^-1).
        const COINBASE_HEX: &str = "024601ff0a01bfa880d0fdff07037cfdedbabdcc1dd4fcaa291181fa618ce27c08374f3991ca66c9a2ea53025034b0210193c9449be4e3975f799a691f11d3bdab8ac6348ba2afbdfb9310fdb6b32ebdd700";
        let raw = hex::decode(COINBASE_HEX).expect("hex");
        let tx = Transaction::deserialize(&raw).expect("coinbase parses");
        let signer = LocalSigner::new(vec![0x42u8; 64]);
        let path = KeyPath::monero(0);
        let keys = signer.monero_keys(&path).await.expect("keys");
        let view = signer.monero_view_key(&path).await.expect("view key");
        let mut view_bytes = [0u8; 32];
        view_bytes.copy_from_slice(&view);
        let view_secret = Scalar::from_canonical_bytes(view_bytes)
            .into_option()
            .expect("view scalar");
        let spend_pub = CompressedEdwardsY(keys.spend)
            .decompress()
            .expect("spend point");
        let view_pub = CompressedEdwardsY(keys.view)
            .decompress()
            .expect("view point");
        let txid_hex = tx.txid();
        assert_eq!(
            txid_hex,
            "fc248a08afe8cff606b48be746ef9cc7af554f2945cf91bfbbf5bb7d95c7d8d6"
        );
        let txid_bytes = hex::decode(&txid_hex).expect("txid hex");
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&txid_bytes);
        let found = scan_transaction(&view_secret, &spend_pub, &view_pub, &tx, txid, &[])
            .expect("scan coinbase");
        assert_eq!(found.len(), 1);
        let out = &found[0];
        assert_eq!(out.amount, 35_183_734_559_807);
        // Cleartext coinbase outputs are given the fixed placeholder
        // commitment 1·G + amount·H (mask scalar 1) by Monero's DB.
        assert_eq!(out.mask, Scalar::from(1u8).to_bytes());
        let expected_commitment = Commitment::new(Scalar::from(1u8), out.amount)
            .calculate()
            .compress()
            .to_bytes();
        assert_eq!(out.commitment, expected_commitment);
    }

    #[test]
    fn scan_finds_standard_address_output_and_skips_foreign_one() {
        let a = Scalar::from(7u64);
        let b = Scalar::from(11u64);
        let r = Scalar::from(13u64);
        let spend_pub = ED25519_BASEPOINT_POINT * b;
        let view_pub = ED25519_BASEPOINT_POINT * a;

        let tx_pub = tx_pubkey(&r);
        let der = generate_key_derivation(&view_pub, &r);
        // Recipient derivation from R and a must agree with the sender's.
        assert_eq!(generate_key_derivation(&tx_pub, &a), der);

        let ours = construct_output(&der, 0, &spend_pub, 12_345);
        let foreign_spend = ED25519_BASEPOINT_POINT * Scalar::from(99u64);
        let theirs = construct_output(&der, 1, &foreign_spend, 999);

        let extra = encode_extra(&tx_pub.compress().to_bytes(), &[]);
        let tx = synthetic_tx(
            vec![out_from_keys(&ours), out_from_keys(&theirs)],
            vec![ours.ecdh_amount, theirs.ecdh_amount],
            vec![ours.amount_commitment, theirs.amount_commitment],
            extra,
            0,
        );
        let txid = tx.transaction_hash();
        let found = scan_transaction(&a, &spend_pub, &view_pub, &tx, txid, &[(0, 0)])
            .expect("scan succeeds");
        assert_eq!(found.len(), 1);
        let out = &found[0];
        assert_eq!(out.output_index, 0);
        assert_eq!(out.amount, 12_345);
        assert_eq!(out.amount_key, derivation_scalar(&der, 0).to_bytes());
        assert_eq!(out.tweak, derivation_scalar(&der, 0).to_bytes());
        assert_eq!(out.mask, ours.mask.to_bytes());
        assert_eq!(out.one_time_key, ours.key);
        assert_eq!(out.commitment, ours.amount_commitment);
        assert_eq!(out.subaddress(), (0, 0));
    }

    #[test]
    fn scan_finds_single_subaddress_output_using_subaddress_tx_pubkey() {
        let a = Scalar::from(7u64);
        let b = Scalar::from(11u64);
        let r = Scalar::from(17u64);
        let spend_pub = ED25519_BASEPOINT_POINT * b;
        let view_pub = ED25519_BASEPOINT_POINT * a;

        let sub_spend = derive_subaddress_spend_pub(&a, &spend_pub, 0, 1);
        let sub_view = derive_subaddress_view_pub(&a, &sub_spend);
        // Single-subaddress destination rule: R = r·B_sub.
        let tx_pub = subaddress_tx_pubkey(&r, &sub_spend);
        let der = generate_key_derivation(&sub_view, &r);
        assert_eq!(generate_key_derivation(&tx_pub, &a), der);

        let ours = construct_output(&der, 0, &sub_spend, 777);
        let extra = encode_extra(&tx_pub.compress().to_bytes(), &[]);
        let tx = synthetic_tx(
            vec![out_from_keys(&ours)],
            vec![ours.ecdh_amount],
            vec![ours.amount_commitment],
            extra,
            500,
        );
        let txid = tx.transaction_hash();

        let found = scan_transaction(&a, &spend_pub, &view_pub, &tx, txid, &[(0, 0), (0, 1)])
            .expect("scan succeeds");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].amount, 777);
        assert_eq!(found[0].subaddress(), (0, 1));
        assert_eq!(found[0].unlock_time, 500);

        // Without the (0, 1) candidate the output is not ours.
        let none = scan_transaction(&a, &spend_pub, &view_pub, &tx, txid, &[(0, 0)])
            .expect("scan succeeds");
        assert!(none.is_empty());
    }

    #[test]
    fn scan_finds_additional_pubkey_output_in_mixed_tx() {
        let a = Scalar::from(7u64);
        let b = Scalar::from(11u64);
        let r = Scalar::from(19u64);
        let s0 = Scalar::from(23u64);
        let s1 = Scalar::from(29u64);
        let spend_pub = ED25519_BASEPOINT_POINT * b;
        let view_pub = ED25519_BASEPOINT_POINT * a;
        let tx_pub = tx_pubkey(&r);

        // Output 0: our subaddress (0, 2) via additional pubkey D_0 = s_0·B_sub.
        let sub_spend = derive_subaddress_spend_pub(&a, &spend_pub, 0, 2);
        let sub_view = derive_subaddress_view_pub(&a, &sub_spend);
        let d0 = additional_tx_pubkey(&s0, &sub_spend, true);
        let der0 = generate_key_derivation(&sub_view, &s0);
        assert_eq!(generate_key_derivation(&d0, &a), der0);
        let ours = construct_output(&der0, 0, &sub_spend, 5_000);

        // Output 1: a foreign standard address via D_1 = s_1·G.
        let other_a = Scalar::from(37u64);
        let other_spend = ED25519_BASEPOINT_POINT * Scalar::from(31u64);
        let other_view = ED25519_BASEPOINT_POINT * other_a;
        let d1 = additional_tx_pubkey(&s1, &other_spend, false);
        let der1 = generate_key_derivation(&other_view, &s1);
        assert_eq!(generate_key_derivation(&d1, &other_a), der1);
        let theirs = construct_output(&der1, 1, &other_spend, 6_000);

        let extra = encode_extra(
            &tx_pub.compress().to_bytes(),
            &[d0.compress().to_bytes(), d1.compress().to_bytes()],
        );
        let tx = synthetic_tx(
            vec![out_from_keys(&ours), out_from_keys(&theirs)],
            vec![ours.ecdh_amount, theirs.ecdh_amount],
            vec![ours.amount_commitment, theirs.amount_commitment],
            extra,
            0,
        );
        let txid = tx.transaction_hash();

        let found = scan_transaction(
            &a,
            &spend_pub,
            &view_pub,
            &tx,
            txid,
            &[(0, 0), (0, 1), (0, 2)],
        )
        .expect("scan succeeds");
        assert_eq!(found.len(), 1);
        let out = &found[0];
        assert_eq!(out.output_index, 0);
        assert_eq!(out.amount, 5_000);
        assert_eq!(out.subaddress(), (0, 2));
        assert_eq!(out.amount_key, derivation_scalar(&der0, 0).to_bytes());
        assert_eq!(out.mask, output_mask(&der0, 0).to_bytes());
    }

    #[test]
    fn scan_finds_change_output_via_main_pubkey_in_mixed_tx() {
        let a = Scalar::from(7u64);
        let b = Scalar::from(11u64);
        let r = Scalar::from(41u64);
        let s1 = Scalar::from(43u64);
        let spend_pub = ED25519_BASEPOINT_POINT * b;
        let view_pub = ED25519_BASEPOINT_POINT * a;
        let tx_pub = tx_pubkey(&r);

        // Change back to our subaddress (0, 1) uses the main tx pubkey R:
        // der = 8·a·R, even though the mixed tx also carries D_i entries.
        let change_spend = derive_subaddress_spend_pub(&a, &spend_pub, 0, 1);
        let der_change = generate_key_derivation(&tx_pub, &a);
        let change = construct_output(&der_change, 0, &change_spend, 4_000);

        // Output 1: foreign standard address via D_1.
        let other_a = Scalar::from(47u64);
        let other_spend = ED25519_BASEPOINT_POINT * Scalar::from(53u64);
        let other_view = ED25519_BASEPOINT_POINT * other_a;
        let d1 = additional_tx_pubkey(&s1, &other_spend, false);
        let der1 = generate_key_derivation(&other_view, &s1);
        let theirs = construct_output(&der1, 1, &other_spend, 8_000);

        // The additional pubkey for output 0 exists in a mixed tx even though
        // the change output itself was derived from R.
        let d0 = additional_tx_pubkey(&Scalar::from(59u64), &change_spend, true);
        let extra = encode_extra(
            &tx_pub.compress().to_bytes(),
            &[d0.compress().to_bytes(), d1.compress().to_bytes()],
        );
        let tx = synthetic_tx(
            vec![out_from_keys(&change), out_from_keys(&theirs)],
            vec![change.ecdh_amount, theirs.ecdh_amount],
            vec![change.amount_commitment, theirs.amount_commitment],
            extra,
            0,
        );
        let txid = tx.transaction_hash();

        let found = scan_transaction(&a, &spend_pub, &view_pub, &tx, txid, &[(0, 0), (0, 1)])
            .expect("scan succeeds");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].output_index, 0);
        assert_eq!(found[0].amount, 4_000);
        assert_eq!(found[0].subaddress(), (0, 1));
    }

    #[test]
    fn scan_rejects_malformed_extra_and_counts() {
        let a = Scalar::from(7u64);
        let b = Scalar::from(11u64);
        let spend_pub = ED25519_BASEPOINT_POINT * b;
        let view_pub = ED25519_BASEPOINT_POINT * a;

        // No tx pubkey in extra → error.
        let empty_extra = synthetic_tx(
            vec![TxOut::tagged_key([0u8; 32], 0)],
            vec![[0u8; 8]],
            vec![[0u8; 32]],
            vec![],
            0,
        );
        let txid = empty_extra.transaction_hash();
        assert!(
            scan_transaction(&a, &spend_pub, &view_pub, &empty_extra, txid, &[(0, 0)]).is_err()
        );

        // Unknown extra tag → TxError mapped to PluginError.
        let mut bad_extra = vec![0x01u8];
        bad_extra.extend_from_slice(&[1u8; 32]);
        bad_extra.push(0x7f);
        let tx = synthetic_tx(
            vec![TxOut::tagged_key([0u8; 32], 0)],
            vec![[0u8; 8]],
            vec![[0u8; 32]],
            bad_extra,
            0,
        );
        let txid = tx.transaction_hash();
        assert!(scan_transaction(&a, &spend_pub, &view_pub, &tx, txid, &[(0, 0)]).is_err());

        // ecdh/outPk count mismatch is rejected.
        let r = Scalar::from(13u64);
        let extra = encode_extra(&tx_pubkey(&r).compress().to_bytes(), &[]);
        let mut tx = synthetic_tx(
            vec![TxOut::tagged_key([0u8; 32], 0)],
            vec![[0u8; 8]],
            vec![[0u8; 32]],
            extra,
            0,
        );
        tx.rct.out_pk.clear();
        let txid = tx.transaction_hash();
        assert!(scan_transaction(&a, &spend_pub, &view_pub, &tx, txid, &[(0, 0)]).is_err());
    }

    // ── Selection ──────────────────────────────────────────────────────────

    #[test]
    fn select_inputs_is_deterministic_oldest_first() {
        let outputs = vec![
            owned(100, 0xaa, 0, Some(9)),
            owned(200, 0xbb, 0, Some(2)),
            owned(300, 0xcc, 0, Some(5)),
        ];
        // Cheapest cover of 250 + 10 fee: global_index 2 (200) + 5 (300).
        let selected = select_inputs(&outputs, 250, 10).expect("covered");
        let globals: Vec<_> = selected.iter().map(|o| o.global_index).collect();
        assert_eq!(globals, vec![Some(2), Some(5)]);
        // Same call twice gives the same order.
        let again = select_inputs(&outputs, 250, 10).expect("covered");
        assert_eq!(selected, again);
    }

    #[test]
    fn select_inputs_skips_spent_and_duplicates() {
        let mut spent = owned(500, 0xdd, 0, Some(1));
        spent.spent = true;
        let dup = owned(100, 0xaa, 3, Some(4));
        let outputs = vec![spent, dup.clone(), dup, owned(70, 0xbb, 1, Some(6))];
        let selected = select_inputs(&outputs, 170, 0).expect("covered");
        assert_eq!(selected.len(), 2, "duplicate outpoint selected once");
        assert_eq!(selected[0].outpoint(), ([0xaa; 32], 3));
        assert_eq!(selected[1].outpoint(), ([0xbb; 32], 1));
        assert!(selected.iter().all(|o| !o.spent));
    }

    #[test]
    fn select_inputs_reports_insufficient_funds_shape() {
        let outputs = vec![owned(100, 0xaa, 0, Some(1)), owned(50, 0xbb, 0, Some(2))];
        let err = select_inputs(&outputs, 200, 10).expect_err("must be short");
        let msg = err.to_string();
        assert!(msg.contains("insufficient funds"), "msg: {msg}");
        assert!(msg.contains("150 piconero available"), "msg: {msg}");
        assert!(msg.contains("210 piconero required"), "msg: {msg}");
    }

    #[test]
    fn select_inputs_handles_zero_and_edge_cases() {
        let outputs: Vec<OwnedOutput> = vec![];
        assert!(select_inputs(&outputs, 0, 0).is_err());
        assert!(select_inputs(&outputs, 1, 0).is_err());

        let one = vec![owned(100, 0xaa, 0, None)];
        // target 0 with fee budget still selects an input to pay the fee.
        let sel = select_inputs(&one, 0, 50).expect("fee-only selection");
        assert_eq!(sel.len(), 1);
        // Unknown global index sorts last behind a known one.
        let mixed = vec![owned(100, 0xbb, 0, None), owned(100, 0xaa, 0, Some(7))];
        let sel = select_inputs(&mixed, 100, 0).expect("covered");
        assert_eq!(sel[0].global_index, Some(7));
    }

    // ── Weight / fee ───────────────────────────────────────────────────────

    #[test]
    fn kat_weights_match_upstream_get_transaction_weight() {
        // tx6 KAT: 4 outputs, BP+ proof has 8 rounds → n_padded_outputs = 4.
        let tx6 = kat_tx(TX6_KAT_HEX);
        let base6 = tx6.serialize_prefix().len() + tx6.serialize_rct_base().len();
        let prunable6 = tx6.serialize_rct_prunable().len();
        let blob6 = tx6.serialize().len();
        assert_eq!(tx_weight(base6, prunable6), blob6);
        assert_eq!(bp_plus_clawback(4), 460);
        assert_eq!(bp_plus_clawback(2), 0);
        assert_eq!(
            tx_weight_for_outputs(base6, prunable6, tx6.vout.len()),
            blob6 + 460
        );
        assert_eq!(tx6.rct.bulletproofs_plus[0].l.len(), 8);

        // clsag tx KAT: 2 outputs → no clawback, weight == blob size.
        let clsag = kat_tx(CLSAG_TX_KAT_HEX);
        let base_c = clsag.serialize_prefix().len() + clsag.serialize_rct_base().len();
        let prunable_c = clsag.serialize_rct_prunable().len();
        let blob_c = clsag.serialize().len();
        assert_eq!(clsag.vout.len(), 2);
        assert_eq!(tx_weight(base_c, prunable_c), blob_c);
        assert_eq!(tx_weight_for_outputs(base_c, prunable_c, 2), blob_c);
    }

    #[test]
    fn fee_from_weight_rounds_up_to_kb_and_clamps() {
        assert_eq!(fee_from_weight(0, 20_000_000), 0);
        assert_eq!(fee_from_weight(1, 20_000_000), 20_000_000);
        assert_eq!(fee_from_weight(1024, 20_000_000), 20_000_000);
        assert_eq!(fee_from_weight(1025, 20_000_000), 40_000_000);
        assert_eq!(fee_from_weight(1500, 20_480_000), 40_960_000);
        // Rate is clamped to upstream MAX_2021_FEES_PER_BYTE.back() * 1024.
        assert_eq!(fee_from_weight(1500, u64::MAX), 2 * (240_000_000u64 * 1024));
    }

    #[test]
    fn estimate_tx_weight_matches_documented_model() {
        // 1-in/2-out type-6 with a 16-member ring and a 7-round BP+ proof.
        assert_eq!(estimate_tx_weight(1, 2), 1511);
        assert_eq!(
            estimate_tx_weight(2, 2) - estimate_tx_weight(1, 2),
            675,
            "one extra 16-ring input costs 67 (prefix) + 576 (CLSAG) + 32 (pseudoOut)"
        );
        // Adding a third output adds 35 (output) + 8 + 32 (rct) + 64 (one BP+
        // round) + the 460-byte clawback.
        assert_eq!(estimate_tx_weight(1, 3), 1511 + 35 + 8 + 32 + 64 + 460);
        assert!(estimate_tx_weight(1, 2) > 1000);
    }

    // ── Daemon parsers ─────────────────────────────────────────────────────

    #[test]
    fn parse_fee_per_kb_handles_rpc_shapes() {
        assert_eq!(
            parse_fee_per_kb(&serde_json::json!({ "fee_per_kb": 20000, "status": "OK" }))
                .expect("explicit fee_per_kb"),
            20000
        );
        // Live monerod 0.18 get_fee_estimate shape: fee is piconero per byte.
        let live = serde_json::json!({
            "credits": 0,
            "fee": 20000,
            "fees": [20000, 80000, 320000, 4000000],
            "quantization_mask": 10000,
            "status": "OK",
            "untrusted": false
        });
        assert_eq!(parse_fee_per_kb(&live).expect("live shape"), 20000 * 1024);
        assert_eq!(
            parse_fee_per_kb(&serde_json::json!({ "fee_per_byte": 28 })).expect("per byte"),
            28 * 1024
        );
        assert!(parse_fee_per_kb(&serde_json::json!({})).is_err());
        assert!(parse_fee_per_kb(&serde_json::json!({ "fee": 1, "status": "BUSY" })).is_err());
    }

    #[test]
    fn parse_transaction_hex_handles_rpc_shapes() {
        let legacy = serde_json::json!({
            "credits": 0,
            "status": "OK",
            "txs": [{ "tx_hash": "aa", "as_hex": "0200deadbeef", "output_indices": [1, 2] }],
            "txs_as_hex": ["0200deadbeef"]
        });
        assert_eq!(
            parse_transaction_hex(&legacy).expect("legacy"),
            "0200deadbeef"
        );

        let old_compat = serde_json::json!({ "status": "OK", "txs_as_hex": ["0200cafe"] });
        assert_eq!(
            parse_transaction_hex(&old_compat).expect("compat"),
            "0200cafe"
        );

        let wrapped = serde_json::json!({
            "result": { "status": "OK", "txs": [{ "as_hex": "0200abcd" }] }
        });
        assert_eq!(
            parse_transaction_hex(&wrapped).expect("wrapped"),
            "0200abcd"
        );

        let missed = serde_json::json!({
            "status": "OK",
            "txs": [],
            "missed_tx": ["2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c"]
        });
        assert!(parse_transaction_hex(&missed).is_err());
        assert!(parse_transaction_hex(&serde_json::json!({ "status": "Failed" })).is_err());
        assert!(parse_transaction_hex(&serde_json::json!({ "status": "OK" })).is_err());
    }

    #[test]
    fn parse_canned_get_transactions_response_into_transaction() {
        let tx6_hex = TX6_KAT_HEX.trim();
        let response = serde_json::json!({
            "credits": 0,
            "status": "OK",
            "txs": [{
                "as_hex": tx6_hex,
                "output_indices": [71037241u64, 71037242, 71037243, 71037244],
                "tx_hash": "2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c"
            }],
            "txs_as_hex": [tx6_hex],
            "untrusted": false
        });
        let tx = transaction_from_daemon_response(&response).expect("response parses");
        assert_eq!(
            tx.txid(),
            "2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c"
        );
        assert_eq!(tx.vout.len(), 4);
        let indices = parse_output_indices(&response).expect("indices parse");
        assert_eq!(indices, vec![71037241, 71037242, 71037243, 71037244]);
    }

    #[test]
    fn parse_o_indexes_and_output_indices_shapes() {
        let result = serde_json::json!({ "status": "OK", "o_indexes": [10u64, 20, 30] });
        assert_eq!(
            parse_o_indexes_result(&result).expect("o_indexes"),
            vec![10, 20, 30]
        );
        assert!(parse_o_indexes_result(&serde_json::json!({ "status": "OK" })).is_err());
        assert!(
            parse_o_indexes_result(&serde_json::json!({ "status": "Failed", "o_indexes": [] }))
                .is_err()
        );
        assert!(parse_o_indexes_result(&serde_json::json!({ "o_indexes": ["x"] })).is_err());

        let response = serde_json::json!({
            "status": "OK",
            "txs": [{ "output_indices": [71037241u64, 71037242] }]
        });
        assert_eq!(
            parse_output_indices(&response).expect("output_indices"),
            vec![71037241, 71037242]
        );
        // Pool transactions omit output_indices entirely.
        let in_pool = serde_json::json!({
            "status": "OK",
            "txs": [{ "in_pool": true, "as_hex": "0200" }]
        });
        assert!(parse_output_indices(&in_pool).is_err());
        assert!(parse_output_indices(&serde_json::json!({ "status": "OK", "txs": [] })).is_err());
    }

    #[tokio::test]
    async fn daemon_helpers_error_without_endpoints() {
        let client = reqwest::Client::new();
        let txid = "2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c";

        let err = fetch_transaction(&client, &[], txid).await;
        assert!(matches!(err, Err(PluginError::NetworkError(_))));

        let err = output_global_indices(&client, &[], txid).await;
        assert!(matches!(err, Err(PluginError::NetworkError(_))));

        let err = fee_per_kb(&client, &[]).await;
        assert!(matches!(err, Err(PluginError::NetworkError(_))));

        // Invalid txid is rejected before any network I/O.
        let err = fetch_transaction(&client, &["http://127.0.0.1:1/json_rpc".into()], "zz").await;
        assert!(matches!(err, Err(PluginError::Internal(_))));
        let err = output_global_indices(&client, &[], "abcd").await;
        assert!(matches!(err, Err(PluginError::Internal(_))));
    }

    #[test]
    fn legacy_endpoint_rewrites_only_json_rpc_urls() {
        assert_eq!(
            legacy_endpoint("http://host:18089/json_rpc", "/get_transactions").as_deref(),
            Some("http://host:18089/get_transactions")
        );
        assert_eq!(
            legacy_endpoint("http://host:18089/json_rpc/", "/get_transactions").as_deref(),
            Some("http://host:18089/get_transactions")
        );
        assert!(legacy_endpoint("http://host:18089/other", "/get_transactions").is_none());
    }

    #[tokio::test]
    #[ignore = "requires network access to a public Monero daemon (node.monerodevs.org)"]
    async fn live_fetch_scan_helpers_against_public_daemon() {
        let urls = vec!["http://node.monerodevs.org:18089/json_rpc".to_string()];
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("client");
        let txid = "2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c";

        let tx = fetch_transaction(&client, &urls, txid)
            .await
            .expect("fetch tx6 from live daemon");
        assert_eq!(tx.txid(), txid);
        assert_eq!(tx.vout.len(), 4);

        let indices = output_global_indices(&client, &urls, txid)
            .await
            .expect("fetch output indices from live daemon");
        assert_eq!(indices, vec![71037241, 71037242, 71037243, 71037244]);

        let rate = fee_per_kb(&client, &urls)
            .await
            .expect("fetch fee estimate from live daemon");
        assert!(rate > 0, "fee per kB must be positive, got {rate}");

        // The clsag wallet does not own any tx6 output (no false positives).
        let (a, spend_pub, view_pub) = clsag_wallet_keys();
        let found = scan_transaction(
            &a,
            &spend_pub,
            &view_pub,
            &tx,
            tx.transaction_hash(),
            &[(0, 0)],
        )
        .expect("scan live tx6");
        assert!(found.is_empty());
    }
}
