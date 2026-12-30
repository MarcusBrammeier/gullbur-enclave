//! Shared integration-test helpers: deterministic address generation, a temp
//! data-dir guard, an LWS test server and a tiny mock Monero daemon.

#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use plugin_xmr::scan::OwnedOutput;
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};

use lws_server::AppState;
use lws_server::storage::StoredOutput;

/// KAT wallet secrets (from `crates/plugins/xmr/src/scan.rs` tests).
pub const KAT_VIEW_SECRET_HEX: &str =
    "9df81dd2e369004d3737850e4f0abaf2111720f270b174acf8e08547e41afb0b";
pub const KAT_SPEND_SECRET_HEX: &str =
    "25f7339ce03a0206129c0bdd78396f80bf28183ccd16084d4ab1cbaf74f0c204";

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Monero block-based base58 encoder (test-only mirror of the plugin's).
pub fn base58_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let leading_zeros = data.iter().take_while(|&&byte| byte == 0).count();
    let non_zero = &data[leading_zeros..];
    let mut result = String::new();
    for _ in 0..leading_zeros {
        result.push('1');
    }
    let full_blocks = non_zero.len() / 8;
    let remaining = non_zero.len() % 8;
    for block_index in 0..full_blocks {
        let block = &non_zero[block_index * 8..block_index * 8 + 8];
        let mut value = u64::from_be_bytes(block.try_into().expect("8-byte block"));
        let mut chars = Vec::with_capacity(11);
        for _ in 0..11 {
            chars.push(ALPHABET[(value % 58) as usize]);
            value /= 58;
        }
        for character in chars.into_iter().rev() {
            result.push(character as char);
        }
    }
    if remaining > 0 {
        let block = &non_zero[full_blocks * 8..];
        let mut value = 0u64;
        for &byte in block {
            value = (value << 8) | u64::from(byte);
        }
        let num_chars = match remaining {
            1 => 2,
            2 => 3,
            3 => 5,
            4 => 6,
            5 => 7,
            6 => 8,
            7 => 10,
            _ => 0,
        };
        let mut chars = Vec::with_capacity(num_chars);
        for _ in 0..num_chars {
            chars.push(ALPHABET[(value % 58) as usize]);
            value /= 58;
        }
        for character in chars.into_iter().rev() {
            result.push(character as char);
        }
    }
    result
}

fn decode_scalar_hex(text: &str) -> Scalar {
    let bytes = hex::decode(text.trim()).expect("scalar hex");
    let mut array = [0u8; 32];
    array.copy_from_slice(&bytes);
    Scalar::from_canonical_bytes(array)
        .into_option()
        .expect("canonical scalar")
}

/// Build a standard Monero address (`prefix || spend_pub || view_pub ||
/// checksum`) from raw 32-byte spend/view secret scalars plus the matching
/// view key hex.
pub fn address_from_secrets(
    prefix: u8,
    spend_secret_hex: &str,
    view_secret_hex: &str,
) -> (String, String) {
    let spend_scalar = decode_scalar_hex(spend_secret_hex);
    let view_scalar = decode_scalar_hex(view_secret_hex);
    let spend_pub = (ED25519_BASEPOINT_POINT * spend_scalar)
        .compress()
        .to_bytes();
    let view_pub = (ED25519_BASEPOINT_POINT * view_scalar)
        .compress()
        .to_bytes();
    let mut payload = vec![prefix];
    payload.extend_from_slice(&spend_pub);
    payload.extend_from_slice(&view_pub);
    let mut hasher = Keccak256::new();
    hasher.update(&payload);
    let digest = hasher.finalize();
    payload.extend_from_slice(&digest[..4]);
    (base58_encode(&payload), hex::encode(view_scalar.to_bytes()))
}

/// Convenience: address from small u64 scalars (unrelated test keys).
pub fn test_address(prefix: u8, spend_scalar: u64, view_scalar: u64) -> (String, String) {
    address_from_secrets(
        prefix,
        &hex::encode(Scalar::from(spend_scalar).to_bytes()),
        &hex::encode(Scalar::from(view_scalar).to_bytes()),
    )
}

/// The KAT wallet's mainnet address + matching view key hex.
pub fn kat_address() -> (String, String) {
    address_from_secrets(0x12, KAT_SPEND_SECRET_HEX, KAT_VIEW_SECRET_HEX)
}

/// RAII temp data directory.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gullbur-lws-it-{name}-{}-{counter}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A running LWS HTTP server on an ephemeral loopback port.
pub struct LwsServer {
    pub base_url: String,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for LwsServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn spawn_lws(state: AppState) -> LwsServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind lws test server");
    let addr = listener.local_addr().expect("lws local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, lws_server::app(state)).await;
    });
    LwsServer {
        base_url: format!("http://{addr}"),
        handle,
    }
}

/// One synthetic block in the mock daemon.
#[derive(Clone, Debug)]
pub struct MockBlock {
    pub height: u64,
    pub timestamp: u64,
    pub tx_hashes: Vec<String>,
}

impl MockBlock {
    pub fn empty(height: u64, timestamp: u64) -> Self {
        Self {
            height,
            timestamp,
            tx_hashes: Vec::new(),
        }
    }

    pub fn with_txs(height: u64, timestamp: u64, tx_hashes: Vec<String>) -> Self {
        Self {
            height,
            timestamp,
            tx_hashes,
        }
    }
}

#[derive(Clone)]
struct MockState {
    chain_height: u64,
    blocks: HashMap<u64, MockBlock>,
    txs: HashMap<String, String>,
    submit_ok: bool,
    requests: Arc<Mutex<Vec<(String, Value)>>>,
}

/// A tiny mock Monero daemon (JSON-RPC + legacy URI endpoints) on loopback.
pub struct MockDaemon {
    pub base_url: String,
    pub requests: Arc<Mutex<Vec<(String, Value)>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockDaemon {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockDaemon {
    /// Requests recorded for `path` (`/json_rpc`, `/get_transactions`,
    /// `/get_outs`, `/send_raw_transaction`).
    pub fn requests_for(&self, path: &str) -> Vec<Value> {
        self.requests
            .lock()
            .expect("requests lock")
            .iter()
            .filter(|(request_path, _)| request_path == path)
            .map(|(_, body)| body.clone())
            .collect()
    }

    /// JSON-RPC requests recorded for a method (`get_info`, `get_block`, ...).
    pub fn rpc_requests_for(&self, method: &str) -> Vec<Value> {
        self.requests_for("/json_rpc")
            .into_iter()
            .filter(|body| body.get("method").and_then(Value::as_str) == Some(method))
            .collect()
    }
}

pub async fn spawn_mock_daemon(
    chain_height: u64,
    blocks: Vec<MockBlock>,
    txs: HashMap<String, String>,
) -> MockDaemon {
    spawn_mock_daemon_with(chain_height, blocks, txs, true).await
}

pub async fn spawn_mock_daemon_with(
    chain_height: u64,
    blocks: Vec<MockBlock>,
    txs: HashMap<String, String>,
    submit_ok: bool,
) -> MockDaemon {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let state = MockState {
        chain_height,
        blocks: blocks
            .into_iter()
            .map(|block| (block.height, block))
            .collect(),
        txs,
        submit_ok,
        requests: Arc::clone(&requests),
    };
    let router = Router::new()
        .route("/json_rpc", post(rpc_handler))
        .route("/get_transactions", post(get_transactions_handler))
        .route("/get_outs", post(get_outs_handler))
        .route("/send_raw_transaction", post(send_raw_handler))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock daemon");
    let addr = listener.local_addr().expect("mock daemon addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    MockDaemon {
        base_url: format!("http://{addr}"),
        requests,
        handle,
    }
}

fn record_request(state: &MockState, path: &str, body: &Value) {
    if let Ok(mut requests) = state.requests.lock() {
        requests.push((path.to_string(), body.clone()));
    }
}

async fn rpc_handler(State(state): State<MockState>, Json(body): Json<Value>) -> Json<Value> {
    record_request(&state, "/json_rpc", &body);
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let params = body.get("params").cloned().unwrap_or(Value::Null);
    match method.as_str() {
        "get_info" => Json(json!({
            "jsonrpc": "2.0",
            "id": "0",
            "result": { "status": "OK", "height": state.chain_height },
        })),
        "get_block" => {
            let height = params.get("height").and_then(Value::as_u64).unwrap_or(0);
            match state.blocks.get(&height) {
                Some(block) => {
                    let block_json = json!({
                        "major_version": 16,
                        "num_txes": block.tx_hashes.len(),
                        "block_header": {
                            "height": block.height,
                            "timestamp": block.timestamp,
                        },
                        "tx_hashes": block.tx_hashes,
                    })
                    .to_string();
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": "0",
                        "result": {
                            "status": "OK",
                            "num_txes": block.tx_hashes.len(),
                            "json": block_json,
                            "block_header": {
                                "height": block.height,
                                "timestamp": block.timestamp,
                            },
                        },
                    }))
                }
                None => Json(json!({
                    "jsonrpc": "2.0",
                    "id": "0",
                    "error": { "code": -1, "message": "block not found" },
                })),
            }
        }
        _ => Json(json!({
            "jsonrpc": "2.0",
            "id": "0",
            "error": { "code": -32601, "message": "method not found" },
        })),
    }
}

async fn get_transactions_handler(
    State(state): State<MockState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    record_request(&state, "/get_transactions", &body);
    let hashes: Vec<String> = body
        .get("txs_hashes")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut txs = Vec::new();
    let mut missed = Vec::new();
    for hash in hashes {
        match state.txs.get(&hash) {
            Some(hex_text) => txs.push(json!({ "as_hex": hex_text, "tx_hash": hash })),
            None => missed.push(hash),
        }
    }
    if missed.is_empty() {
        Json(json!({ "status": "OK", "txs": txs }))
    } else {
        Json(json!({ "status": "OK", "txs": txs, "missed_tx": missed }))
    }
}

async fn get_outs_handler(State(state): State<MockState>, Json(body): Json<Value>) -> Json<Value> {
    record_request(&state, "/get_outs", &body);
    Json(json!({
        "status": "OK",
        "outs": [
            { "amount": 0, "global_index": 12345, "key": "aa" },
            { "amount": 0, "global_index": 67890, "key": "bb" },
        ],
        "request": body,
    }))
}

async fn send_raw_handler(State(state): State<MockState>, Json(body): Json<Value>) -> Json<Value> {
    record_request(&state, "/send_raw_transaction", &body);
    let tx_hex = body
        .get("tx_as_hex")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if state.submit_ok && !tx_hex.is_empty() {
        Json(json!({ "status": "OK", "tx_hash": "ab".repeat(32) }))
    } else {
        Json(json!({ "status": "Failed", "reason": "rejected by mock daemon" }))
    }
}

/// Build a `StoredOutput` from an arbitrary 32-byte hash byte and amount.
pub fn sample_stored_output(
    amount: u64,
    txid_byte: u8,
    output_index: u32,
    height: u64,
    unlock_time: u64,
) -> StoredOutput {
    let owned = OwnedOutput {
        txid: [txid_byte; 32],
        output_index,
        amount,
        amount_key: [0x01; 32],
        mask: [0x02; 32],
        one_time_key: [0x03; 32],
        tweak: [0x04; 32],
        subaddress_major: 0,
        subaddress_minor: 0,
        unlock_time,
        global_index: None,
        commitment: [0x05; 32],
        spent: false,
    };
    StoredOutput::from_owned(owned, height, Some(1_751_229_872))
}

/// Decode a compressed point helper used by tests that check key bytes.
pub fn decompress(bytes: &[u8; 32]) -> curve25519_dalek::edwards::EdwardsPoint {
    CompressedEdwardsY(*bytes)
        .decompress()
        .expect("valid Edwards point")
}

/// POST JSON to `url` and return `(status, body_json)`.
pub async fn post_json(client: &reqwest::Client, url: &str, body: &Value) -> (u16, Value) {
    let response = client.post(url).json(body).send().await.expect("http post");
    let status = response.status().as_u16();
    let value = response.json::<Value>().await.unwrap_or(Value::Null);
    (status, value)
}
