//! Minimal Monero daemon client used by the LWS sync worker and proxy routes.
//!
//! * JSON-RPC (`get_info`, `get_block`) goes to `<daemon>/json_rpc`.
//! * Legacy URI endpoints (`/get_transactions`, `/get_outs`,
//!   `/send_raw_transaction`) are derived from the daemon URL without the
//!   `/json_rpc` suffix.
//!
//! Only public chain data and raw transactions are handled here; view keys
//! never reach this module.

use std::time::Duration;

use plugin_xmr::tx_format::Transaction;
use serde_json::{Value, json};

use crate::error::LwsError;

/// HTTP timeout for a single daemon call (seconds).
const DAEMON_TIMEOUT_SECS: u64 = 30;
/// Transport-level attempts per call (public nodes reset connections).
const DAEMON_ATTEMPTS: u32 = 2;

/// Parsed block summary: transaction hashes plus the block header timestamp.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockSummary {
    /// Block header timestamp (Unix seconds) when present in the response.
    pub timestamp: Option<u64>,
    /// Non-coinbase transaction hashes in block order.
    pub tx_hashes: Vec<[u8; 32]>,
}

/// Decode a 64-character hex hash into 32 raw bytes.
fn decode_hash32(text: &str, what: &str) -> Result<[u8; 32], LwsError> {
    let bytes = hex::decode(text.trim())
        .map_err(|e| LwsError::Daemon(format!("invalid {what} hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(LwsError::Daemon(format!(
            "{what} must be 32 bytes (64 hex characters), got {} bytes",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Parse a `get_block` result (or full envelope) into a [`BlockSummary`].
///
/// Accepts both shapes monerod produces: top-level `tx_hashes` /
/// `block_header.timestamp`, and the serialized block inside the `json`
/// string (`tx_hashes`, `block_header.timestamp`, `num_txes`). A coinbase-only
/// block (`num_txes == 0`) with no hash list yields an empty summary. Pure.
pub fn parse_block_result(value: &Value) -> Result<BlockSummary, LwsError> {
    let root = value.get("result").unwrap_or(value);
    if let Some(error) = root.get("error") {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown RPC error");
        return Err(LwsError::Daemon(format!(
            "daemon get_block error: {message}"
        )));
    }
    if let Some(status) = root.get("status").and_then(Value::as_str)
        && !status.eq_ignore_ascii_case("OK")
    {
        return Err(LwsError::Daemon(format!(
            "daemon get_block failed: {status}"
        )));
    }

    let parsed_block: Option<Value> = root
        .get("json")
        .and_then(Value::as_str)
        .and_then(|block_json| serde_json::from_str::<Value>(block_json).ok());

    let timestamp = root
        .get("block_header")
        .and_then(|header| header.get("timestamp"))
        .and_then(Value::as_u64)
        .or_else(|| {
            parsed_block
                .as_ref()
                .and_then(|block| block.get("block_header"))
                .and_then(|header| header.get("timestamp"))
                .and_then(Value::as_u64)
        });

    let hashes_array = root.get("tx_hashes").and_then(Value::as_array).or_else(|| {
        parsed_block
            .as_ref()
            .and_then(|block| block.get("tx_hashes"))
            .and_then(Value::as_array)
    });

    let mut tx_hashes = Vec::new();
    if let Some(entries) = hashes_array {
        for entry in entries {
            let text = entry.as_str().ok_or_else(|| {
                LwsError::Daemon("get_block tx_hashes entry is not a string".into())
            })?;
            tx_hashes.push(decode_hash32(text, "get_block tx hash")?);
        }
    } else {
        let num_txes = root.get("num_txes").and_then(Value::as_u64).or_else(|| {
            parsed_block
                .as_ref()
                .and_then(|block| block.get("num_txes"))
                .and_then(Value::as_u64)
        });
        if num_txes != Some(0) {
            return Err(LwsError::Daemon(
                "get_block response has neither 'tx_hashes' nor a 'json' block".into(),
            ));
        }
    }

    Ok(BlockSummary {
        timestamp,
        tx_hashes,
    })
}

/// Parse a legacy `/get_transactions` batch response into `(txid, Transaction)`
/// pairs. Every requested hash must be present (a missing transaction is an
/// error, not a silent partial result) and the txid is recomputed from the
/// deserialized transaction. Pure.
pub fn parse_get_transactions_batch(
    value: &Value,
    requested: &[[u8; 32]],
) -> Result<Vec<([u8; 32], Transaction)>, LwsError> {
    let root = value.get("result").unwrap_or(value);
    if let Some(error) = root.get("error") {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown RPC error");
        return Err(LwsError::Daemon(format!(
            "daemon get_transactions error: {message}"
        )));
    }
    if let Some(status) = root.get("status").and_then(Value::as_str)
        && !status.eq_ignore_ascii_case("OK")
    {
        return Err(LwsError::Daemon(format!(
            "daemon get_transactions failed: {status}"
        )));
    }
    if let Some(missed) = root.get("missed_tx").and_then(Value::as_array)
        && !missed.is_empty()
    {
        return Err(LwsError::Daemon(format!(
            "daemon does not know {} requested transaction(s)",
            missed.len()
        )));
    }
    let entries = root
        .get("txs")
        .and_then(Value::as_array)
        .ok_or_else(|| LwsError::Daemon("daemon response missing 'txs' array".into()))?;
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let hex_text = entry
            .get("as_hex")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| {
                LwsError::Daemon("daemon get_transactions entry missing 'as_hex'".into())
            })?;
        let raw = hex::decode(hex_text)
            .map_err(|e| LwsError::Daemon(format!("daemon returned invalid tx hex: {e}")))?;
        let tx = Transaction::deserialize(&raw)
            .map_err(|e| LwsError::Daemon(format!("daemon returned unparseable tx: {e}")))?;
        out.push((tx.transaction_hash(), tx));
    }
    for hash in requested {
        if !out.iter().any(|(txid, _)| txid == hash) {
            return Err(LwsError::Daemon(format!(
                "daemon response is missing requested transaction {}",
                hex::encode(hash)
            )));
        }
    }
    Ok(out)
}

/// HTTP/JSON daemon client bound to one daemon base URL.
#[derive(Clone, Debug)]
pub struct DaemonClient {
    http: reqwest::Client,
    base_url: String,
    rpc_url: String,
}

impl DaemonClient {
    /// Build a client for `daemon_url` (with or without the `/json_rpc`
    /// suffix; a trailing slash is ignored).
    pub fn new(daemon_url: &str) -> Result<Self, LwsError> {
        let trimmed = daemon_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(LwsError::BadRequest("daemon URL is empty".into()));
        }
        let (base_url, rpc_url) = if let Some(base) = trimmed.strip_suffix("/json_rpc") {
            let base = base.trim_end_matches('/').to_string();
            let rpc = format!("{base}/json_rpc");
            (base, rpc)
        } else {
            (trimmed.to_string(), format!("{trimmed}/json_rpc"))
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(DAEMON_TIMEOUT_SECS))
            .build()
            .map_err(|e| LwsError::Daemon(format!("failed to build daemon HTTP client: {e}")))?;
        Ok(Self {
            http,
            base_url,
            rpc_url,
        })
    }

    /// Base URL without `/json_rpc` (used to derive legacy endpoints).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// JSON-RPC endpoint URL.
    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    async fn rpc(&self, method: &str, params: Value) -> Result<Value, LwsError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": "0",
            "method": method,
            "params": params,
        });
        let mut last_error = String::from("no attempt made");
        for attempt in 0..DAEMON_ATTEMPTS {
            let response = match self.http.post(&self.rpc_url).json(&body).send().await {
                Ok(response) => response,
                Err(error) => {
                    last_error = format!("{method}: {error}");
                    if attempt + 1 < DAEMON_ATTEMPTS {
                        tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt + 1)))
                            .await;
                    }
                    continue;
                }
            };
            let http_status = response.status();
            let value: Value = match response.json().await {
                Ok(value) => value,
                Err(error) => {
                    last_error = format!("{method}: HTTP {http_status}: {error}");
                    if attempt + 1 < DAEMON_ATTEMPTS {
                        tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt + 1)))
                            .await;
                    }
                    continue;
                }
            };
            if let Some(error) = value.get("error") {
                let message = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown RPC error");
                return Err(LwsError::Daemon(format!("{method}: {message}")));
            }
            return Ok(value.get("result").cloned().unwrap_or(value));
        }
        Err(LwsError::Daemon(format!("{method} failed: {last_error}")))
    }

    async fn post_legacy(&self, path: &str, body: &Value) -> Result<Value, LwsError> {
        let endpoint = format!("{}{}", self.base_url, path);
        let mut last_error = String::from("no attempt made");
        for attempt in 0..DAEMON_ATTEMPTS {
            let response = match self.http.post(&endpoint).json(body).send().await {
                Ok(response) => response,
                Err(error) => {
                    last_error = format!("{endpoint}: {error}");
                    if attempt + 1 < DAEMON_ATTEMPTS {
                        tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt + 1)))
                            .await;
                    }
                    continue;
                }
            };
            let status = response.status();
            if !status.is_success() {
                last_error = format!("{endpoint}: HTTP {status}");
                if attempt + 1 < DAEMON_ATTEMPTS {
                    tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt + 1))).await;
                }
                continue;
            }
            match response.json::<Value>().await {
                Ok(value) => return Ok(value),
                Err(error) => {
                    last_error = format!("{endpoint}: bad JSON: {error}");
                    if attempt + 1 < DAEMON_ATTEMPTS {
                        tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt + 1)))
                            .await;
                    }
                }
            }
        }
        Err(LwsError::Daemon(format!("{path} failed: {last_error}")))
    }

    /// `get_info.height` (blockchain height in blocks = top block height + 1).
    pub async fn get_info_height(&self) -> Result<u64, LwsError> {
        let result = self.rpc("get_info", json!({})).await?;
        result
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| LwsError::Daemon("get_info response missing 'height'".into()))
    }

    /// Fetch a block's tx hashes and header timestamp via JSON-RPC `get_block`.
    pub async fn get_block(&self, height: u64) -> Result<BlockSummary, LwsError> {
        let result = self.rpc("get_block", json!({ "height": height })).await?;
        parse_block_result(&result)
    }

    /// Batch-fetch transactions through the legacy `/get_transactions` URI.
    pub async fn get_transactions(
        &self,
        hashes: &[[u8; 32]],
    ) -> Result<Vec<([u8; 32], Transaction)>, LwsError> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let txids: Vec<String> = hashes.iter().map(hex::encode).collect();
        let body = json!({
            "txs_hashes": txids,
            "decode_as_json": false,
        });
        let response = self.post_legacy("/get_transactions", &body).await?;
        parse_get_transactions_batch(&response, hashes)
    }

    /// Proxy `POST /get_outs` to the daemon and return the raw response value.
    pub async fn get_outs(&self, body: &Value) -> Result<Value, LwsError> {
        self.post_legacy("/get_outs", body).await
    }

    /// Proxy `POST /send_raw_transaction` to the daemon.
    pub async fn send_raw_transaction(&self, tx_as_hex: &str) -> Result<Value, LwsError> {
        let body = json!({ "tx_as_hex": tx_as_hex });
        self.post_legacy("/send_raw_transaction", &body).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_hex(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    #[test]
    fn parse_block_handles_json_string_and_top_level_shapes() {
        let block_json = json!({
            "major_version": 16,
            "num_txes": 2,
            "block_header": {"height": 10, "timestamp": 1_700_000_123u64},
            "tx_hashes": [hash_hex(0xaa), hash_hex(0xbb)],
        })
        .to_string();
        let result = json!({
            "status": "OK",
            "json": block_json,
            "num_txes": 2,
        });
        let summary = parse_block_result(&result).expect("json shape parses");
        assert_eq!(summary.timestamp, Some(1_700_000_123));
        assert_eq!(summary.tx_hashes, vec![[0xaau8; 32], [0xbbu8; 32]]);

        let wrapped = json!({
            "result": {
                "status": "OK",
                "block_header": {"timestamp": 1_700_000_456u64},
                "tx_hashes": [hash_hex(0xcc)],
            }
        });
        let summary = parse_block_result(&wrapped).expect("wrapped top-level parses");
        assert_eq!(summary.timestamp, Some(1_700_000_456));
        assert_eq!(summary.tx_hashes, vec![[0xccu8; 32]]);
    }

    #[test]
    fn parse_block_treats_coinbase_only_block_as_empty() {
        let coinbase_only = json!({"status": "OK", "num_txes": 0});
        let summary = parse_block_result(&coinbase_only).expect("coinbase-only is empty");
        assert!(summary.tx_hashes.is_empty());
        assert_eq!(summary.timestamp, None);

        let empty_hashes = json!({"status": "OK", "tx_hashes": []});
        assert!(
            parse_block_result(&empty_hashes)
                .expect("empty hash list")
                .tx_hashes
                .is_empty()
        );
    }

    #[test]
    fn parse_block_rejects_bad_shapes() {
        assert!(parse_block_result(&json!({"status": "BUSY", "tx_hashes": []})).is_err());
        assert!(parse_block_result(&json!({"error": {"message": "bad height"}})).is_err());
        assert!(parse_block_result(&json!({"status": "OK"})).is_err());
        assert!(parse_block_result(&json!({"tx_hashes": [123]})).is_err());
        assert!(parse_block_result(&json!({"tx_hashes": ["zz"]})).is_err());
        assert!(parse_block_result(&json!({"tx_hashes": ["aabb"]})).is_err());
    }

    #[test]
    fn parse_batch_rejects_missing_or_malformed_entries() {
        let requested = [[0x11u8; 32]];
        assert!(
            parse_get_transactions_batch(&json!({"status": "OK", "txs": []}), &requested).is_err()
        );
        assert!(
            parse_get_transactions_batch(
                &json!({"status": "OK", "txs": [], "missed_tx": ["aa"]}),
                &requested
            )
            .is_err()
        );
        assert!(parse_get_transactions_batch(&json!({"status": "Failed"}), &requested).is_err());
        assert!(
            parse_get_transactions_batch(&json!({"status": "OK", "txs": [{"as_hex": "zz"}]}), &[])
                .is_err()
        );
    }

    #[test]
    fn daemon_client_normalises_urls() {
        let bare = DaemonClient::new("http://127.0.0.1:18081/").expect("bare url");
        assert_eq!(bare.base_url(), "http://127.0.0.1:18081");
        assert_eq!(bare.rpc_url(), "http://127.0.0.1:18081/json_rpc");

        let rpc = DaemonClient::new("http://127.0.0.1:18081/json_rpc/").expect("rpc url");
        assert_eq!(rpc.base_url(), "http://127.0.0.1:18081");
        assert_eq!(rpc.rpc_url(), "http://127.0.0.1:18081/json_rpc");

        assert!(DaemonClient::new("   ").is_err());
    }
}
