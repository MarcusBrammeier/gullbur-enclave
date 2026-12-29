//! Sync worker integration tests against a mock daemon serving a synthetic
//! block chain containing the CLSAG known-answer transaction. No external
//! network.

mod common;

use std::collections::HashMap;
use std::time::Duration;

use common::{
    KAT_SPEND_SECRET_HEX, KAT_VIEW_SECRET_HEX, MockBlock, TempDir, address_from_secrets, post_json,
    spawn_lws, spawn_mock_daemon, test_address,
};
use lws_server::state::AppState;
use lws_server::worker::{spawn_worker, sync_once};
use serde_json::json;

const KAT_TX_HEX: &str = include_str!("../../plugins/xmr/tests/data/clsag_tx_kat.hex");
const KAT_BLOCK_TIMESTAMP: u64 = 1_751_229_872;
const KAT_AMOUNT: u64 = 60_363_387_616_637;

fn kat_txid() -> String {
    let raw = hex::decode(KAT_TX_HEX.trim()).expect("kat hex");
    let tx = plugin_xmr::tx_format::Transaction::deserialize(&raw).expect("kat parses");
    hex::encode(tx.transaction_hash())
}

fn kat_chain() -> (String, Vec<MockBlock>, HashMap<String, String>) {
    let txid = kat_txid();
    let blocks = vec![
        MockBlock::empty(0, KAT_BLOCK_TIMESTAMP - 200),
        MockBlock::empty(1, KAT_BLOCK_TIMESTAMP - 100),
        MockBlock::with_txs(2, KAT_BLOCK_TIMESTAMP, vec![txid.clone()]),
    ];
    let mut txs = HashMap::new();
    txs.insert(txid.clone(), KAT_TX_HEX.trim().to_string());
    (txid, blocks, txs)
}

#[tokio::test]
async fn sync_once_scans_kat_chain_for_matching_account() {
    let dir = TempDir::new("sync-kat");
    let (txid, blocks, txs) = kat_chain();
    let daemon = spawn_mock_daemon(3, blocks, txs).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let (address, view_key) = address_from_secrets(0x12, KAT_SPEND_SECRET_HEX, KAT_VIEW_SECRET_HEX);
    let (_, new_address) = state
        .register_account(&address, &view_key, true, true, 0)
        .expect("register");
    assert!(new_address);

    let report = sync_once(&state).await;
    assert!(report.errors.is_empty(), "sync errors: {:?}", report.errors);
    assert_eq!(report.chain_height, 3);
    assert_eq!(report.blocks_scanned, 3);
    assert_eq!(report.outputs_found, 1);
    assert_eq!(state.chain_height(), 3);

    let record = state.account(&address).expect("account");
    assert_eq!(record.scanned_to, 3, "cursor advanced past the tip");

    let outputs = state.outputs(&address);
    assert_eq!(outputs.len(), 1);
    let output = &outputs[0];
    assert_eq!(output.txid, txid);
    assert_eq!(output.output_index, 0);
    assert_eq!(output.amount, KAT_AMOUNT);
    assert_eq!(output.height, 2);
    assert_eq!(output.timestamp, Some(KAT_BLOCK_TIMESTAMP));
    assert!(!output.spent);

    // The mock daemon saw the block fetch and a batch tx request for the KAT hash.
    let block_requests = daemon.rpc_requests_for("get_block");
    assert_eq!(block_requests.len(), 3);
    let tx_requests = daemon.requests_for("/get_transactions");
    assert_eq!(tx_requests.len(), 1);
    assert_eq!(tx_requests[0]["txs_hashes"], json!([txid]));

    // HTTP surface reflects the scanned output.
    let server = spawn_lws(state.clone()).await;
    let http = reqwest::Client::new();
    let (status, info) = post_json(
        &http,
        &format!("{}/get_address_info", server.base_url),
        &json!({ "address": address, "view_key": view_key }),
    )
    .await;
    assert_eq!(status, 200, "info body: {info}");
    assert_eq!(info["total_received"], json!(KAT_AMOUNT.to_string()));
    assert_eq!(info["total_sent"], json!("0"));
    assert_eq!(
        info["locked_funds"],
        json!(KAT_AMOUNT.to_string()),
        "a single confirmation is still locked"
    );
    assert_eq!(info["scanned_block_height"], json!(2));
    assert_eq!(info["blockchain_height"], json!(3));

    let (status, txs) = post_json(
        &http,
        &format!("{}/get_address_txs", server.base_url),
        &json!({ "address": address, "view_key": view_key, "receives": false }),
    )
    .await;
    assert_eq!(status, 200, "txs body: {txs}");
    assert_eq!(txs["total_received"], json!(KAT_AMOUNT.to_string()));
    let rows = txs["transactions"].as_array().expect("tx rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["hash"], json!(txid));
    assert_eq!(rows[0]["height"], json!(2));
    assert_eq!(rows[0]["total_received"], json!(KAT_AMOUNT.to_string()));
    assert_eq!(rows[0]["timestamp"], json!("2025-06-29T20:44:32Z"));

    let (status, unspent) = post_json(
        &http,
        &format!("{}/get_unspent_outs", server.base_url),
        &json!({ "address": address, "view_key": view_key, "amount": "0" }),
    )
    .await;
    assert_eq!(status, 200, "unspent body: {unspent}");
    let unspent_outputs = unspent["outputs"].as_array().expect("unspent outputs");
    assert_eq!(unspent_outputs.len(), 1);
    assert_eq!(unspent_outputs[0]["amount"], json!(KAT_AMOUNT.to_string()));
    assert_eq!(unspent_outputs[0]["txid"], json!(txid));
}

#[tokio::test]
async fn sync_once_unrelated_view_key_advances_heights_without_outputs() {
    let dir = TempDir::new("sync-unrelated");
    let (txid, blocks, txs) = kat_chain();
    let daemon = spawn_mock_daemon(3, blocks, txs).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    // Valid address + its matching view key, unrelated to the KAT wallet.
    let (address, view_key) = test_address(0x12, 11, 7);
    state
        .register_account(&address, &view_key, true, true, 0)
        .expect("register");

    let report = sync_once(&state).await;
    assert!(report.errors.is_empty(), "sync errors: {:?}", report.errors);
    assert_eq!(report.chain_height, 3);
    assert_eq!(report.blocks_scanned, 3);
    assert_eq!(report.outputs_found, 0);

    let record = state.account(&address).expect("account");
    assert_eq!(record.scanned_to, 3, "heights advance past the tip");
    assert!(
        state.outputs(&address).is_empty(),
        "no outputs for foreign keys"
    );
    assert_eq!(state.chain_height(), 3);

    // The KAT transaction was still fetched and scanned (no false positive).
    let tx_requests = daemon.requests_for("/get_transactions");
    assert_eq!(tx_requests.len(), 1);
    assert_eq!(tx_requests[0]["txs_hashes"], json!([txid]));

    let info = state.address_info(&address).expect("info");
    assert_eq!(info.total_received, 0);
    assert_eq!(info.locked_funds, 0);
    assert_eq!(info.blockchain_height, 3);
    assert_eq!(info.scanned_block_height, 2);
}

#[tokio::test]
async fn sync_once_honours_per_account_cursors() {
    let dir = TempDir::new("sync-cursors");
    let (_, blocks, txs) = kat_chain();
    let daemon = spawn_mock_daemon(3, blocks, txs).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let (older_address, older_key) = test_address(0x12, 11, 7);
    let (newer_address, newer_key) = test_address(0x12, 13, 17);
    state
        .register_account(&older_address, &older_key, true, true, 0)
        .expect("register older");
    state
        .register_account(&newer_address, &newer_key, true, true, 2)
        .expect("register newer");

    let report = sync_once(&state).await;
    assert!(report.errors.is_empty(), "sync errors: {:?}", report.errors);
    // Older account scans blocks 0..=2 (3 blocks), newer only block 2 (1).
    assert_eq!(report.blocks_scanned, 4);
    assert_eq!(state.account(&older_address).expect("older").scanned_to, 3);
    assert_eq!(state.account(&newer_address).expect("newer").scanned_to, 3);
    assert!(state.outputs(&older_address).is_empty());
    assert!(state.outputs(&newer_address).is_empty());

    // Second sync is a no-op: cursors are already at the tip.
    let report = sync_once(&state).await;
    assert_eq!(report.blocks_scanned, 0);
    assert_eq!(report.outputs_found, 0);
}

#[tokio::test]
async fn worker_scans_immediately_after_login_notification() {
    let dir = TempDir::new("sync-worker");
    let (_, blocks, txs) = kat_chain();
    let daemon = spawn_mock_daemon(3, blocks, txs).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    // Long poll interval: only the /login notify can trigger a scan quickly.
    let worker = spawn_worker(state.clone(), 3600);
    let server = spawn_lws(state.clone()).await;
    let http = reqwest::Client::new();
    let (address, view_key) = test_address(0x12, 11, 7);

    let (status, body) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({
            "address": address,
            "view_key": view_key,
            "create_account": true,
            "generated_locally": true,
            "start_height": 0,
        }),
    )
    .await;
    assert_eq!(status, 200, "login body: {body}");
    assert_eq!(body["new_address"], json!(true));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let record = state.account(&address).expect("account");
        if record.scanned_to == 3 && state.chain_height() == 3 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "worker did not scan after login notify; scanned_to={} chain_height={}",
            record.scanned_to,
            state.chain_height()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(state.outputs(&address).is_empty());
    worker.abort();
}

#[tokio::test]
async fn sync_once_keeps_cursor_when_daemon_is_unreachable() {
    let dir = TempDir::new("sync-down");
    let state = AppState::open(dir.path(), "http://127.0.0.1:1").expect("open state");
    let (address, view_key) = test_address(0x12, 11, 7);
    state
        .register_account(&address, &view_key, true, true, 0)
        .expect("register");

    let report = sync_once(&state).await;
    assert!(!report.errors.is_empty(), "daemon failure is reported");
    assert_eq!(report.chain_height, 0);
    assert_eq!(report.blocks_scanned, 0);
    assert_eq!(state.account(&address).expect("account").scanned_to, 0);
    assert_eq!(state.chain_height(), 0);
}

#[tokio::test]
async fn sync_once_reports_error_when_daemon_misses_requested_tx() {
    let dir = TempDir::new("sync-missing-tx");
    let txid = kat_txid();
    let blocks = vec![MockBlock::with_txs(0, KAT_BLOCK_TIMESTAMP, vec![txid])];
    // No tx bodies served -> daemon answers with missed_tx, sync must not advance.
    let daemon = spawn_mock_daemon(1, blocks, HashMap::new()).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let (address, view_key) = test_address(0x12, 11, 7);
    state
        .register_account(&address, &view_key, true, true, 0)
        .expect("register");

    let report = sync_once(&state).await;
    assert!(!report.errors.is_empty(), "missing tx is an error");
    assert_eq!(report.chain_height, 1);
    assert_eq!(report.blocks_scanned, 0);
    assert_eq!(state.account(&address).expect("account").scanned_to, 0);
    assert!(state.outputs(&address).is_empty());
}
