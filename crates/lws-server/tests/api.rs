//! HTTP router integration tests (loopback TcpListener + reqwest) against the
//! library `app(state)` and a mock daemon. No external network.

mod common;

use std::collections::HashMap;

use common::{
    TempDir, kat_address, post_json, sample_stored_output, spawn_lws, spawn_mock_daemon,
    spawn_mock_daemon_with, test_address,
};
use lws_server::AppState;
use lws_server::state::LwsLimits;
use serde_json::{Value, json};

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("http client")
}

#[tokio::test]
async fn login_registers_and_is_idempotent() {
    let dir = TempDir::new("login");
    let daemon = spawn_mock_daemon(5, vec![], HashMap::new()).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let server = spawn_lws(state.clone()).await;
    let http = client();
    let (address, view_key) = test_address(0x12, 11, 7);

    // New account with explicit start height.
    let (status, body) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({
            "address": address,
            "view_key": view_key,
            "create_account": true,
            "generated_locally": true,
            "start_height": 100,
        }),
    )
    .await;
    assert_eq!(status, 200, "login body: {body}");
    assert_eq!(body["new_address"], json!(true));
    assert_eq!(body["generated_locally"], json!(true));
    assert_eq!(body["start_height"], json!(100));
    assert_eq!(body["lookahead"]["maj_i"], json!(0));
    assert_eq!(body["lookahead"]["min_i"], json!(0));

    // Idempotent second login for the same credentials.
    let (status, body) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({
            "address": address,
            "view_key": view_key,
            "create_account": true,
            "generated_locally": true,
        }),
    )
    .await;
    assert_eq!(status, 200, "second login body: {body}");
    assert_eq!(body["new_address"], json!(false));
    assert_eq!(body["generated_locally"], json!(true));
    assert_eq!(body["start_height"], json!(100));

    // Wrong view key is forbidden.
    let (_, other_view_key) = test_address(0x12, 11, 8);
    let (status, _) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({
            "address": address,
            "view_key": other_view_key,
            "create_account": true,
            "generated_locally": true,
        }),
    )
    .await;
    assert_eq!(status, 403);

    // Unknown account without create_account is forbidden.
    let (other_address, other_key) = test_address(0x12, 13, 17);
    let (status, _) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({
            "address": other_address,
            "view_key": other_key,
            "create_account": false,
        }),
    )
    .await;
    assert_eq!(status, 403);

    // Invalid address and malformed JSON are bad requests.
    let (status, _) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({
            "address": "4not-a-valid-address",
            "view_key": view_key,
            "create_account": true,
        }),
    )
    .await;
    assert_eq!(status, 400);

    let response = http
        .post(format!("{}/login", server.base_url))
        .header("content-type", "application/json")
        .body("{not json")
        .send()
        .await
        .expect("malformed post");
    assert_eq!(response.status().as_u16(), 400);

    // Missing view_key is a bad request.
    let (status, _) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({ "address": address, "create_account": true }),
    )
    .await;
    assert_eq!(status, 400);

    // GET is rejected by the router (405).
    let response = http
        .get(format!("{}/login", server.base_url))
        .send()
        .await
        .expect("get login");
    assert_eq!(response.status().as_u16(), 405);

    // accounts.json exists on disk, mode 0600, and holds the account.
    let accounts_path = dir.path().join("accounts.json");
    assert!(accounts_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&accounts_path)
            .expect("accounts metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let stored: Value =
        serde_json::from_slice(&std::fs::read(&accounts_path).expect("read accounts"))
            .expect("accounts json");
    assert_eq!(
        stored["accounts"][&address]["view_key_hex"],
        json!(view_key)
    );
    assert_eq!(stored["accounts"][&address]["scanned_to"], json!(100));

    // The state agrees.
    let record = state.account(&address).expect("account registered");
    assert_eq!(record.start_height, 100);
    assert_eq!(record.generated_locally, true);
}

#[tokio::test]
async fn login_without_start_height_uses_daemon_tip() {
    let dir = TempDir::new("login-tip");
    let daemon = spawn_mock_daemon(42, vec![], HashMap::new()).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let server = spawn_lws(state).await;
    let http = client();
    let (address, view_key) = test_address(0x12, 11, 7);

    let (status, body) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({
            "address": address,
            "view_key": view_key,
            "create_account": true,
            "generated_locally": true,
        }),
    )
    .await;
    assert_eq!(status, 200, "login body: {body}");
    assert_eq!(body["new_address"], json!(true));
    // get_info.height = 42 blocks -> top block height 41.
    assert_eq!(body["start_height"], json!(41));
    assert!(!daemon.rpc_requests_for("get_info").is_empty());
}

#[tokio::test]
async fn address_info_unknown_and_seeded_outputs() {
    let dir = TempDir::new("info");
    let daemon = spawn_mock_daemon(3, vec![], HashMap::new()).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let server = spawn_lws(state.clone()).await;
    let http = client();
    let (address, view_key) = test_address(0x12, 11, 7);
    let (unknown_address, unknown_key) = test_address(0x12, 23, 29);

    let (status, _) = post_json(
        &http,
        &format!("{}/get_address_info", server.base_url),
        &json!({
            "address": unknown_address,
            "view_key": unknown_key,
        }),
    )
    .await;
    assert_eq!(status, 403, "unknown account must be forbidden");

    let (record, _) = state
        .register_account(&address, &view_key, true, true, 900)
        .expect("register");
    assert_eq!(record.scanned_to, 900);
    state.set_chain_height(1000);

    // Seed: one unlocked, one locked by confirmations, one locked by unlock
    // height, and one spent output (candidate spend / total_sent).
    state
        .record_scanned(
            &address,
            &[
                sample_stored_output(1000, 0x11, 0, 980, 0),
                sample_stored_output(500, 0x22, 0, 995, 0),
                sample_stored_output(300, 0x33, 0, 900, 1005),
                {
                    let mut spent = sample_stored_output(200, 0x44, 0, 970, 0);
                    spent.spent = true;
                    spent
                },
            ],
            990,
        )
        .expect("seed outputs");

    // Wrong view key is forbidden.
    let (status, _) = post_json(
        &http,
        &format!("{}/get_address_info", server.base_url),
        &json!({ "address": address, "view_key": unknown_key }),
    )
    .await;
    assert_eq!(status, 403);

    let (status, info) = post_json(
        &http,
        &format!("{}/get_address_info", server.base_url),
        &json!({ "address": address, "view_key": view_key }),
    )
    .await;
    assert_eq!(status, 200, "info body: {info}");
    assert_eq!(info["total_received"], json!("2000"));
    assert_eq!(info["total_sent"], json!("200"));
    assert_eq!(info["locked_funds"], json!("800"));
    assert_eq!(info["scanned_block_height"], json!(989));
    assert_eq!(info["scanned_height"], json!(989));
    assert_eq!(info["start_height"], json!(900));
    assert_eq!(info["transaction_height"], json!(989));
    assert_eq!(info["blockchain_height"], json!(1000));

    // History: one row per txid, newest first, lws.rs-compatible shapes.
    let (status, txs) = post_json(
        &http,
        &format!("{}/get_address_txs", server.base_url),
        &json!({ "address": address, "view_key": view_key, "receives": false }),
    )
    .await;
    assert_eq!(status, 200, "txs body: {txs}");
    assert_eq!(txs["total_received"], json!("2000"));
    assert_eq!(txs["blockchain_height"], json!(1000));
    let rows = txs["transactions"].as_array().expect("transactions array");
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0]["height"], json!(995));
    assert_eq!(rows[0]["hash"], json!(hex::encode([0x22u8; 32])));
    assert_eq!(rows[0]["total_received"], json!("500"));
    assert_eq!(rows[0]["total_sent"], json!("0"));
    assert_eq!(rows[0]["fee"], json!("0"));
    assert_eq!(rows[0]["unlock_time"], json!(0));
    assert_eq!(rows[0]["coinbase"], json!(false));
    assert_eq!(rows[0]["mempool"], json!(false));
    assert_eq!(rows[0]["mixin"], json!(0));
    assert_eq!(rows[0]["timestamp"], json!("2025-06-29T20:44:32Z"));
    assert_eq!(rows[0]["id"], json!(1));

    // Empty-history account omits `transactions` (monero-lws shape).
    let (empty_address, empty_key) = test_address(0x18, 31, 37);
    state
        .register_account(&empty_address, &empty_key, true, true, 950)
        .expect("register empty");
    let (status, empty_txs) = post_json(
        &http,
        &format!("{}/get_address_txs", server.base_url),
        &json!({ "address": empty_address, "view_key": empty_key }),
    )
    .await;
    assert_eq!(status, 200, "empty txs body: {empty_txs}");
    assert_eq!(empty_txs["total_received"], json!("0"));
    assert!(empty_txs.get("transactions").is_none());

    // Unspent outputs: three unspent (the spent one is filtered out) with
    // string amounts and the requested amount echoed.
    let (status, unspent) = post_json(
        &http,
        &format!("{}/get_unspent_outs", server.base_url),
        &json!({
            "address": address,
            "view_key": view_key,
            "amount": "100",
            "mixin": 15,
            "use_dust": false,
        }),
    )
    .await;
    assert_eq!(status, 200, "unspent body: {unspent}");
    assert_eq!(unspent["amount"], json!("100"));
    assert_eq!(unspent["per_byte_fee"], json!(20_000));
    assert_eq!(unspent["fee_mask"], json!(10_000));
    assert_eq!(unspent["fees"], json!([]));
    let outputs = unspent["outputs"].as_array().expect("outputs array");
    assert_eq!(outputs.len(), 3);
    assert!(outputs.iter().all(|output| output["amount"].is_string()));
    assert!(
        outputs
            .iter()
            .any(|output| output["amount"] == json!("1000")
                && output["txid"] == json!(hex::encode([0x11u8; 32]))
                && output["index"] == json!(0)
                && output["public_key"] == json!(hex::encode([0x03u8; 32])))
    );

    // Unspent outputs for an unknown account is forbidden.
    let (status, _) = post_json(
        &http,
        &format!("{}/get_unspent_outs", server.base_url),
        &json!({ "address": unknown_address, "view_key": unknown_key }),
    )
    .await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn state_survives_reopen_and_credentials_persist() {
    let dir = TempDir::new("reopen");
    let daemon = spawn_mock_daemon(3, vec![], HashMap::new()).await;
    let (address, view_key) = test_address(0x12, 11, 7);

    {
        let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
        state
            .register_account(&address, &view_key, true, true, 900)
            .expect("register");
        state.set_chain_height(1000);
        state
            .record_scanned(&address, &[sample_stored_output(777, 0x55, 1, 950, 0)], 990)
            .expect("seed");
    }

    let reopened = AppState::open(dir.path(), &daemon.base_url).expect("reopen state");
    let record = reopened.account(&address).expect("account persisted");
    assert_eq!(record.view_key_hex, view_key);
    assert_eq!(record.scanned_to, 990);
    let outputs = reopened.outputs(&address);
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].amount, 777);
    assert_eq!(outputs[0].output_index, 1);
    assert_eq!(outputs[0].height, 950);
    // chain height is in-memory only; chain-derived fields refresh on sync.
    assert_eq!(reopened.chain_height(), 0);
}

#[tokio::test]
async fn random_outs_and_submit_tx_proxy_to_mock_daemon() {
    let dir = TempDir::new("proxy");
    let daemon = spawn_mock_daemon(3, vec![], HashMap::new()).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let server = spawn_lws(state).await;
    let http = client();

    let request_body = json!({
        "amounts": [0, 100],
        "count": 2,
    });
    let (status, body) = post_json(
        &http,
        &format!("{}/get_random_outs", server.base_url),
        &request_body,
    )
    .await;
    assert_eq!(status, 200, "get_random_outs body: {body}");
    assert_eq!(body["status"], json!("OK"));
    assert_eq!(body["request"], request_body);
    let forwarded = daemon.requests_for("/get_outs");
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0], request_body);

    // Only whitelisted fields are accepted and forwarded; extra params (e.g. a
    // daemon URL or address hint) are rejected before touching the daemon.
    for bad in [
        json!({"amounts": [0], "count": 1, "address": "4ignored"}),
        json!({"amounts": [0], "count": 1, "daemon_url": "http://evil"}),
        json!({"amounts": [], "count": 1}),
        json!({"amounts": [0], "count": 0}),
        json!({"amounts": [0], "count": 65}),
        json!({"amounts": "0", "count": 1}),
        json!({"amounts": ["0"], "count": 1}),
        json!({"amounts": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]}),
    ] {
        let (status, body) =
            post_json(&http, &format!("{}/get_random_outs", server.base_url), &bad).await;
        assert_eq!(status, 400, "bad get_random_outs {bad}: {body}");
    }
    assert_eq!(
        daemon.requests_for("/get_outs").len(),
        1,
        "rejected requests must not reach the daemon"
    );

    let (status, body) = post_json(
        &http,
        &format!("{}/submit_tx", server.base_url),
        &json!({ "tx_as_hex": "0200deadbeef" }),
    )
    .await;
    assert_eq!(status, 200, "submit_tx body: {body}");
    assert_eq!(body["status"], json!("Accepted"));
    assert_eq!(body["tx_hash"], json!("ab".repeat(32)));
    let forwarded = daemon.requests_for("/send_raw_transaction");
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0]["tx_as_hex"], json!("0200deadbeef"));

    // Missing/invalid tx_as_hex is a bad request and never reaches the daemon.
    let (status, _) = post_json(&http, &format!("{}/submit_tx", server.base_url), &json!({})).await;
    assert_eq!(status, 400);
    for bad in [
        json!({"tx_as_hex": ""}),
        json!({"tx_as_hex": "zz"}),
        json!({"tx_as_hex": "abc"}),
        json!({"tx_as_hex": "0200", "daemon": "http://evil"}),
    ] {
        let (status, body) =
            post_json(&http, &format!("{}/submit_tx", server.base_url), &bad).await;
        assert_eq!(status, 400, "bad submit_tx {bad}: {body}");
    }
    assert_eq!(
        daemon.requests_for("/send_raw_transaction").len(),
        1,
        "rejected submit_tx must not reach the daemon"
    );
    // Malformed JSON on /get_random_outs is a bad request.
    let response = http
        .post(format!("{}/get_random_outs", server.base_url))
        .header("content-type", "application/json")
        .body("{oops")
        .send()
        .await
        .expect("malformed get_random_outs");
    assert_eq!(response.status().as_u16(), 400);
    // Non-object body is a bad request.
    let (status, _) = post_json(
        &http,
        &format!("{}/get_random_outs", server.base_url),
        &json!([1, 2, 3]),
    )
    .await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn submit_tx_maps_daemon_failure_to_rejected() {
    let dir = TempDir::new("reject");
    let daemon = spawn_mock_daemon_with(3, vec![], HashMap::new(), false).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let server = spawn_lws(state).await;
    let http = client();

    let (status, body) = post_json(
        &http,
        &format!("{}/submit_tx", server.base_url),
        &json!({ "tx_as_hex": "0200deadbeef" }),
    )
    .await;
    assert_eq!(status, 200, "submit_tx body: {body}");
    assert_eq!(body["status"], json!("Rejected"));
    assert_eq!(body["reason"], json!("rejected by mock daemon"));
}

#[tokio::test]
async fn proxy_routes_report_503_when_daemon_is_unreachable() {
    let dir = TempDir::new("down");
    // Nothing listens on loopback port 1.
    let state = AppState::open(dir.path(), "http://127.0.0.1:1").expect("open state");
    let server = spawn_lws(state).await;
    let http = client();

    let (status, body) = post_json(
        &http,
        &format!("{}/get_random_outs", server.base_url),
        &json!({ "amounts": [0], "count": 1 }),
    )
    .await;
    assert_eq!(status, 503, "get_random_outs body: {body}");

    let (status, body) = post_json(
        &http,
        &format!("{}/submit_tx", server.base_url),
        &json!({ "tx_as_hex": "0200" }),
    )
    .await;
    assert_eq!(status, 503, "submit_tx body: {body}");
}

#[tokio::test]
async fn get_address_txs_accepts_missing_credentials_fields() {
    let dir = TempDir::new("badfields");
    let daemon = spawn_mock_daemon(3, vec![], HashMap::new()).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let server = spawn_lws(state).await;
    let http = client();
    let (address, view_key) = test_address(0x12, 11, 7);
    let _ = post_json(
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

    let (status, _) = post_json(
        &http,
        &format!("{}/get_address_txs", server.base_url),
        &json!({ "address": address }),
    )
    .await;
    assert_eq!(status, 400);

    let (status, _) = post_json(
        &http,
        &format!("{}/get_address_txs", server.base_url),
        &json!({ "address": address, "view_key": view_key, "receives": "yes" }),
    )
    .await;
    assert_eq!(status, 400);

    // Non-object body.
    let (status, _) = post_json(
        &http,
        &format!("{}/get_address_info", server.base_url),
        &json!("just a string"),
    )
    .await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn lws_client_parses_server_responses() {
    let dir = TempDir::new("client");
    let daemon = spawn_mock_daemon(3, vec![], HashMap::new()).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let server = spawn_lws(state.clone()).await;
    let (address, view_key) = test_address(0x12, 11, 7);
    let (other_address, other_key) = test_address(0x12, 13, 17);
    let client =
        plugin_xmr::lws::LwsClient::new(server.base_url.clone(), None).expect("lws client");

    let account = client
        .add_account(&address, &view_key)
        .await
        .expect("add_account");
    assert!(account.new_address);
    assert!(account.generated_locally);
    // No start_height was sent: the server used mock get_info.height = 3 -> 2.
    assert_eq!(account.start_height, Some(2));

    state.set_chain_height(1000);
    state
        .record_scanned(
            &address,
            &[sample_stored_output(1234, 0x77, 0, 980, 0)],
            990,
        )
        .expect("seed output");

    let info = client
        .address_info(&address, &view_key)
        .await
        .expect("address_info");
    assert_eq!(info.total_received, 1234);
    assert_eq!(info.total_sent, 0);
    assert_eq!(info.locked_funds, 0);
    assert_eq!(info.scanned_block_height, 989);
    assert_eq!(info.start_height, 2);
    assert_eq!(info.blockchain_height, 1000);

    let state_txs = client
        .address_txs_state(&address, &view_key)
        .await
        .expect("address_txs");
    assert_eq!(state_txs.total_received, 1234);
    assert_eq!(state_txs.transactions.len(), 1);
    let tx = &state_txs.transactions[0];
    assert_eq!(tx.hash, hex::encode([0x77u8; 32]));
    assert_eq!(tx.total_received, 1234);
    assert_eq!(tx.total_sent, 0);
    assert_eq!(tx.fee, Some(0));
    assert_eq!(tx.height, Some(980));
    assert_eq!(tx.timestamp.as_deref(), Some("2025-06-29T20:44:32Z"));
    assert!(!tx.mempool);
    assert!(!tx.coinbase);

    // Re-login through the client is idempotent.
    let again = client
        .add_account(&address, &view_key)
        .await
        .expect("second add_account");
    assert!(!again.new_address);

    // Unknown account surfaces as a client error (HTTP 403).
    assert!(
        client
            .address_info(&other_address, &other_key)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn kat_address_is_accepted_on_all_supported_prefixes() {
    // Prefix coverage: mainnet 0x12 (kat), stagenet 0x18, testnet 0x35.
    let dir = TempDir::new("prefixes");
    let daemon = spawn_mock_daemon(3, vec![], HashMap::new()).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let server = spawn_lws(state).await;
    let http = client();

    let (main_address, main_key) = kat_address();
    let (stage_address, stage_key) = test_address(0x18, 41, 43);
    let (test_address_hex, test_key) = test_address(0x35, 47, 53);
    let mut accepted = 0usize;
    for (address, key) in [
        (main_address, main_key.clone()),
        (stage_address, stage_key),
        (test_address_hex, test_key),
    ] {
        let (status, body) = post_json(
            &http,
            &format!("{}/login", server.base_url),
            &json!({
                "address": address,
                "view_key": key,
                "create_account": true,
                "generated_locally": true,
                "start_height": 0,
            }),
        )
        .await;
        assert_eq!(status, 200, "login body for {address}: {body}");
        assert_eq!(body["new_address"], json!(true));
        accepted += 1;
    }
    assert_eq!(accepted, 3);

    // Wrong-network prefix combination is still invalid (bad checksum).
    let (status, _) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({
            "address": "4invalid",
            "view_key": main_key,
            "create_account": true,
        }),
    )
    .await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn bogus_view_key_cannot_register_victim_address() {
    let dir = TempDir::new("viewkey-mismatch");
    let daemon = spawn_mock_daemon(5, vec![], HashMap::new()).await;
    let state = AppState::open(dir.path(), &daemon.base_url).expect("open state");
    let server = spawn_lws(state.clone()).await;
    let http = client();
    let (address, real_view_key) = test_address(0x12, 11, 7);
    let (_, bogus_view_key) = test_address(0x12, 11, 8);

    // Registering someone else's address with an unrelated view key must fail.
    let (status, body) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({
            "address": address,
            "view_key": bogus_view_key,
            "create_account": true,
            "generated_locally": true,
            "start_height": 0,
        }),
    )
    .await;
    assert_eq!(status, 400, "bogus view key body: {body}");
    assert!(
        state.account(&address).is_none(),
        "victim address must not be registered with a bogus key"
    );
    assert!(
        state
            .register_account(&address, &bogus_view_key, true, true, 0)
            .is_err(),
        "register_account must verify view_key*G == address view pubkey"
    );

    // The real owner can still register afterwards (no lockout).
    let (status, body) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({
            "address": address,
            "view_key": real_view_key,
            "create_account": true,
            "generated_locally": true,
            "start_height": 0,
        }),
    )
    .await;
    assert_eq!(status, 200, "real owner login body: {body}");
    assert_eq!(body["new_address"], json!(true));
}

#[tokio::test]
async fn login_start_height_below_scan_window_floor_is_clamped() {
    let dir = TempDir::new("start-floor");
    let daemon = spawn_mock_daemon(100, vec![], HashMap::new()).await;
    let mut limits = LwsLimits::default();
    limits.max_scan_window = 4;
    let state =
        AppState::open_with_limits(dir.path(), &daemon.base_url, limits).expect("open state");
    let server = spawn_lws(state.clone()).await;
    let http = client();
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
    // chain_height=100 blocks (top block 99); floor = 99 - 4 = 95.
    assert_eq!(body["start_height"], json!(95));
    let record = state.account(&address).expect("account");
    assert_eq!(record.start_height, 95);
    assert_eq!(record.scanned_to, 95);

    // No explicit start_height still defaults to the tip.
    let (other_address, other_key) = test_address(0x12, 13, 17);
    let (status, body) = post_json(
        &http,
        &format!("{}/login", server.base_url),
        &json!({
            "address": other_address,
            "view_key": other_key,
            "create_account": true,
            "generated_locally": true,
        }),
    )
    .await;
    assert_eq!(status, 200, "login body: {body}");
    assert_eq!(body["start_height"], json!(99));
}

#[tokio::test]
async fn login_rate_limit_rejects_bursts() {
    let dir = TempDir::new("login-rate");
    let daemon = spawn_mock_daemon(5, vec![], HashMap::new()).await;
    let mut limits = LwsLimits::default();
    limits.login_requests_per_minute = 2;
    let state =
        AppState::open_with_limits(dir.path(), &daemon.base_url, limits).expect("open state");
    let server = spawn_lws(state).await;
    let http = client();
    let (address, view_key) = test_address(0x12, 11, 7);
    let body = json!({
        "address": address,
        "view_key": view_key,
        "create_account": true,
        "generated_locally": true,
        "start_height": 0,
    });
    let (status, _) = post_json(&http, &format!("{}/login", server.base_url), &body).await;
    assert_eq!(status, 200);
    let (status, _) = post_json(&http, &format!("{}/login", server.base_url), &body).await;
    assert_eq!(status, 200, "idempotent re-login within limit");
    let (status, body) = post_json(&http, &format!("{}/login", server.base_url), &body).await;
    assert_eq!(
        status, 429,
        "third login in the window must be rate limited: {body}"
    );
}

#[tokio::test]
async fn proxy_body_and_tx_size_limits_are_enforced() {
    let dir = TempDir::new("proxy-limits");
    let daemon = spawn_mock_daemon(5, vec![], HashMap::new()).await;
    let mut limits = LwsLimits::default();
    limits.max_request_bytes = 1024;
    limits.max_random_outs_request_bytes = 128;
    limits.max_tx_hex_bytes = 8;
    let state =
        AppState::open_with_limits(dir.path(), &daemon.base_url, limits).expect("open state");
    let server = spawn_lws(state).await;
    let http = client();

    // Oversized request body is rejected by the axum body limit (413).
    let big = json!({ "amounts": [0], "count": 1, "padding": "x".repeat(2000) });
    let (status, _) = post_json(&http, &format!("{}/get_random_outs", server.base_url), &big).await;
    assert_eq!(status, 413);

    // Over the endpoint's own body cap (128 bytes) but under the global cap.
    let medium = json!({ "amounts": [0], "padding": "x".repeat(150) });
    let (status, _) = post_json(
        &http,
        &format!("{}/get_random_outs", server.base_url),
        &medium,
    )
    .await;
    assert_eq!(status, 400);

    // tx_as_hex over the configured limit is a 400 before reaching the daemon.
    let (status, body) = post_json(
        &http,
        &format!("{}/submit_tx", server.base_url),
        &json!({ "tx_as_hex": "aabbccddeeff0011" }),
    )
    .await;
    assert_eq!(status, 400, "tx size body: {body}");
    assert!(daemon.requests_for("/send_raw_transaction").is_empty());
}

#[tokio::test]
async fn proxy_rate_limit_and_concurrency_cap_are_enforced() {
    let dir = TempDir::new("proxy-rate");
    let daemon = spawn_mock_daemon(5, vec![], HashMap::new()).await;
    let mut limits = LwsLimits::default();
    limits.proxy_requests_per_minute = 1;
    let state =
        AppState::open_with_limits(dir.path(), &daemon.base_url, limits).expect("open state");
    let server = spawn_lws(state).await;
    let http = client();
    let body = json!({ "amounts": [0], "count": 1 });
    let (status, _) = post_json(
        &http,
        &format!("{}/get_random_outs", server.base_url),
        &body,
    )
    .await;
    assert_eq!(status, 200);
    let (status, body) = post_json(
        &http,
        &format!("{}/get_random_outs", server.base_url),
        &body,
    )
    .await;
    assert_eq!(
        status, 429,
        "second proxy request must be rate limited: {body}"
    );
}

#[tokio::test]
async fn proxy_concurrency_cap_rejects_overlap() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::routing::post;

    let dir = TempDir::new("proxy-concurrency");
    let in_flight = Arc::new(AtomicUsize::new(0));
    let in_flight_handler = Arc::clone(&in_flight);
    let router = axum::Router::new().route(
        "/get_outs",
        post(move || {
            let in_flight = Arc::clone(&in_flight_handler);
            async move {
                in_flight.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                axum::Json(json!({ "status": "OK", "outs": [] }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let mut limits = LwsLimits::default();
    limits.max_concurrent_proxy = 1;
    let state = AppState::open_with_limits(dir.path(), &format!("http://{addr}"), limits)
        .expect("open state");
    let server = spawn_lws(state).await;
    let http = client();
    let body = json!({ "amounts": [0], "count": 1 });
    let url = format!("{}/get_random_outs", server.base_url);
    let (first, second) = tokio::join!(post_json(&http, &url, &body), async {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        post_json(&http, &url, &body).await
    });
    let mut statuses = [first.0, second.0];
    statuses.sort_unstable();
    assert_eq!(
        statuses,
        [200, 503],
        "one overlapping proxy call must be rejected"
    );
}
