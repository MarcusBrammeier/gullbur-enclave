//! XMR regtest devnet end-to-end send test.
//!
//! Runs against a locally started `monerod --regtest` node. Ignored by
//! default; see `docs/TESTING.md`.
//!
//! Quirk: monerod's fakechain (`--regtest`) uses the **mainnet** address
//! format, so the wallet's `monero-regtest` addresses are 4… standard
//! addresses (prefix 18). Mining controls are legacy HTTP endpoints
//! (`/start_mining` with `miner_address`, `/stop_mining`), not JSON-RPC
//! methods, on monerod 0.18.5.5.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use crypto_core::signer_handle::LocalSigner;
use plugin_xmr::XmrPlugin;
use serde_json::{Value, json};
use wallet_plugin::{TxRequest, WalletPlugin};

const SEED: [u8; 64] = [0x42; 64];

fn rpc_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("build RPC client")
}

async fn rpc_json(port: u16, method: &str, params: Value) -> Value {
    let resp = rpc_client()
        .post(format!("http://127.0.0.1:{port}/json_rpc"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": "0",
            "method": method,
            "params": params,
        }))
        .send()
        .await
        .unwrap_or_else(|e| panic!("{method} HTTP request failed: {e}"));
    let body: Value = resp
        .json()
        .await
        .unwrap_or_else(|e| panic!("{method} response was not JSON: {e}"));
    if let Some(error) = body.get("error").filter(|e| !e.is_null()) {
        panic!("{method} RPC error: {error}");
    }
    body.get("result")
        .cloned()
        .unwrap_or_else(|| panic!("{method} response missing result: {body}"))
}

async fn rpc_legacy(port: u16, path: &str, body: Value) -> Value {
    let resp = rpc_client()
        .post(format!("http://127.0.0.1:{port}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap_or_else(|e| panic!("{path} HTTP request failed: {e}"));
    let value: Value = resp
        .json()
        .await
        .unwrap_or_else(|e| panic!("{path} response was not JSON: {e}"));
    if let Some(error) = value.get("error").filter(|e| !e.is_null()) {
        panic!("{path} RPC error: {error}");
    }
    if let Some(status) = value.get("status").and_then(Value::as_str)
        && !status.eq_ignore_ascii_case("OK")
    {
        panic!("{path} failed: status={status} body={value}");
    }
    value
}

async fn height(port: u16) -> u64 {
    let info = rpc_json(port, "get_info", json!({})).await;
    info.get("height")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("get_info missing height: {info}"))
}

async fn mine_at_least(port: u16, address: &str, blocks: u64) -> (u64, u64) {
    let start = height(port).await;
    rpc_legacy(
        port,
        "/start_mining",
        json!({
            "miner_address": address,
            "threads_count": 1,
            "background_mining": false,
            "ignore_battery": true,
        }),
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(120);
    let end = loop {
        let current = height(port).await;
        if current >= start + blocks {
            break current;
        }
        if Instant::now() >= deadline {
            let _ = rpc_legacy(port, "/stop_mining", json!({})).await;
            panic!("timed out waiting for {blocks} blocks (height {start} -> {current})");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    rpc_legacy(port, "/stop_mining", json!({})).await;
    (start, end)
}

#[tokio::test]
#[ignore = "requires local regtest nodes; start them and export the endpoint overrides"]
async fn xmr_regtest_send_flow() {
    let data_dir = std::env::var("GULLBUR_DEVNET_DATA_DIR")
        .expect("GULLBUR_DEVNET_DATA_DIR must be set to the local regtest data directory");
    let state_path = Path::new(&data_dir).join("state.json");
    let state_text = fs::read_to_string(&state_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", state_path.display()));
    let state: Value = serde_json::from_str(&state_text).expect("state.json must be valid JSON");
    let xmr_port = state["ports"]["xmr_rpc"]
        .as_u64()
        .expect("state.json ports.xmr_rpc must be present (start a local regtest node)")
        as u16;
    let override_url = std::env::var("GULLBUR_XMR_DAEMON_OVERRIDE")
        .expect("GULLBUR_XMR_DAEMON_OVERRIDE must be set (source the devnet env file)");
    let expected_url = format!("http://127.0.0.1:{xmr_port}/json_rpc");
    assert_eq!(
        override_url.trim().trim_end_matches('/'),
        expected_url,
        "GULLBUR_XMR_DAEMON_OVERRIDE={override_url} does not match monerod at {expected_url}"
    );

    let plugin = XmrPlugin::new();
    let seed = SEED.to_vec();
    let signer = LocalSigner::new(seed.clone());
    let account0 = plugin
        .create_account_with(&signer, 0, "monero-regtest")
        .await
        .expect("derive regtest account 0");
    assert_eq!(account0.network, "monero-regtest");
    assert!(
        plugin
            .validate_address(&account0.address, "monero-regtest")
            .await
            .expect("validate regtest address"),
        "regtest address must validate on monero-regtest: {}",
        account0.address
    );
    assert!(
        !plugin
            .validate_address(&account0.address, "monero-stagenet")
            .await
            .expect("validate stagenet address"),
        "regtest address must be rejected on monero-stagenet"
    );
    eprintln!("XMR_REGTEST_ADDRESS0={}", account0.address);

    let account1 = plugin
        .create_account_with(&signer, 1, "monero-regtest")
        .await
        .expect("derive regtest account 1");
    eprintln!("XMR_REGTEST_ADDRESS1={}", account1.address);

    // Fund account0 via monerod's regtest miner (start_mining pays coinbases
    // directly to the address). 80 blocks leaves 20 mature outputs at the
    // 60-block unlock window and enough coins for ring-size-16 decoys.
    let (start_height, end_height) = mine_at_least(xmr_port, &account0.address, 80).await;
    eprintln!(
        "XMR_REGTEST_MINING start_height={start_height} end_height={end_height} delta={}",
        end_height - start_height
    );

    let balance = plugin
        .get_balance(&account0, "monero-regtest")
        .await
        .expect("get_balance account0");
    eprintln!(
        "XMR_REGTEST_BALANCE confirmed={} unlocked={} unit={}",
        balance.confirmed, balance.unconfirmed, balance.unit
    );
    let confirmed: u64 = balance
        .confirmed
        .parse()
        .expect("confirmed balance must be piconero integer");
    let unlocked: u64 = balance
        .unconfirmed
        .parse()
        .expect("unlocked balance must be piconero integer");
    assert!(
        confirmed > 0,
        "expected funded confirmed balance, got {balance:?}"
    );
    assert!(unlocked > 0, "expected unlocked balance, got {balance:?}");

    let fee = plugin
        .estimate_fee(&[], "monero-regtest")
        .await
        .expect("estimate_fee");
    eprintln!(
        "XMR_REGTEST_FEE fast={} medium={} slow={} unit={}",
        fee.fast, fee.medium, fee.slow, fee.unit
    );

    let amount: u64 = 1_000_000_000_000u64.min(unlocked / 2);
    assert!(amount > 0, "unlocked balance too small to send: {unlocked}");

    let request = TxRequest {
        from: account0.address.clone(),
        to: account1.address.clone(),
        amount: u128::from(amount),
        fee_rate: None,
        fee_level: Some("normal".into()),
    };
    let unsigned = plugin
        .build_transaction(&request, "monero-regtest")
        .await
        .expect("build_transaction");
    let signed = plugin
        .sign_transaction_with(
            &unsigned,
            &LocalSigner::new(seed.clone()),
            0,
            "monero-regtest",
        )
        .await
        .expect("sign_transaction_with");
    let raw = plugin
        .finalize_transaction(&signed, "monero-regtest")
        .await
        .expect("finalize_transaction");
    let txid = plugin
        .broadcast_transaction(&raw, "monero-regtest")
        .await
        .expect("broadcast_transaction");
    assert_eq!(txid.len(), 64, "txid must be 64 hex chars: {txid}");
    assert!(txid.chars().all(|c| c.is_ascii_hexdigit()));
    eprintln!("XMR_REGTEST_TXID={txid} amount={amount}");

    // Mine two blocks so the tx is included and has confirmations.
    let (tx_start, tx_end) = mine_at_least(xmr_port, &account0.address, 2).await;
    eprintln!("XMR_REGTEST_CONFIRM_MINING start_height={tx_start} end_height={tx_end}");

    let deadline = Instant::now() + Duration::from_secs(30);
    let confirmations = loop {
        let txs = rpc_legacy(
            xmr_port,
            "/get_transactions",
            json!({ "txs_hashes": [txid], "decode_as_json": false }),
        )
        .await;
        let entry = txs
            .get("txs")
            .and_then(Value::as_array)
            .and_then(|txs| txs.first());
        if let Some(conf) = entry
            .and_then(|entry| entry.get("confirmations"))
            .and_then(Value::as_u64)
            && conf > 0
        {
            break conf;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for {txid} to confirm; get_transactions={txs}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    eprintln!("XMR_REGTEST_CONFIRMED txid={txid} confirmations={confirmations}");

    // Re-scan account1 from scratch and assert it received exactly `amount`.
    let dest_balance = plugin
        .get_balance(&account1, "monero-regtest")
        .await
        .expect("get_balance account1");
    eprintln!(
        "XMR_REGTEST_DEST_BALANCE confirmed={} unlocked={} unit={}",
        dest_balance.confirmed, dest_balance.unconfirmed, dest_balance.unit
    );
    let dest_confirmed: u64 = dest_balance
        .confirmed
        .parse()
        .expect("destination confirmed balance must be piconero integer");
    assert_eq!(
        dest_confirmed, amount,
        "destination account should have received exactly {amount} piconero, got {dest_balance:?}"
    );
}
