//! LTC regtest devnet end-to-end send test.
//!
//! Runs against locally started regtest nodes (litecoind -regtest + Esplora
//! shim). Ignored by default; see `docs/TESTING.md`.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use crypto_core::signer_handle::LocalSigner;
use plugin_ltc::LtcPlugin;
use serde_json::{Value, json};
use wallet_plugin::{TxRequest, WalletPlugin};

const SEED: [u8; 64] = [0x42; 64];

async fn node_rpc(port: u16, method: &str, params: Value) -> Value {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("build RPC client");
    let resp = client
        .post(format!("http://127.0.0.1:{port}/"))
        .basic_auth("gullbur", Some("gullbur"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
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

#[tokio::test]
#[ignore = "requires local regtest nodes; start them and export the endpoint overrides"]
async fn ltc_regtest_send_flow() {
    let data_dir = std::env::var("GULLBUR_DEVNET_DATA_DIR").expect(
        "GULLBUR_DEVNET_DATA_DIR must be set to the local regtest data directory",
    );
    let state_path = Path::new(&data_dir).join("state.json");
    let state_text = fs::read_to_string(&state_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", state_path.display()));
    let state: Value = serde_json::from_str(&state_text).expect("state.json must be valid JSON");
    let rpc_port = state["ports"]["ltc_rpc"]
        .as_u64()
        .expect("state.json ports.ltc_rpc must be present (start a local regtest node)")
        as u16;
    let shim_base = std::env::var("GULLBUR_LTC_ESPLORA_OVERRIDE")
        .expect("GULLBUR_LTC_ESPLORA_OVERRIDE must be set (source the devnet env file)")
        .trim_end_matches('/')
        .to_string();

    let plugin = LtcPlugin::new();
    let seed = SEED.to_vec();
    let signer = LocalSigner::new(seed.clone());
    let account = plugin
        .create_account_with(&signer, 0, "litecoin-testnet")
        .await
        .expect("derive regtest account");
    assert!(
        account.address.starts_with('m') || account.address.starts_with('n'),
        "expected legacy m/n P2PKH address, got {}",
        account.address
    );
    eprintln!("LTC_REGTEST_ADDRESS={}", account.address);

    // Fund the account with 101 coinbase blocks so the first output is mature.
    let _ = node_rpc(rpc_port, "generatetoaddress", json!([101, account.address])).await;

    let balance = plugin
        .get_balance(&account, "litecoin-testnet")
        .await
        .expect("get_balance");
    eprintln!(
        "LTC_REGTEST_BALANCE confirmed={} unconfirmed={} unit={}",
        balance.confirmed, balance.unconfirmed, balance.unit
    );
    let confirmed: f64 = balance
        .confirmed
        .parse()
        .expect("confirmed balance must be a number");
    assert!(confirmed > 0.0, "expected funded balance, got {balance:?}");

    let fee = plugin
        .estimate_fee(&[], "litecoin-testnet")
        .await
        .expect("estimate_fee");
    eprintln!(
        "LTC_REGTEST_FEE fast={} medium={} slow={} unit={}",
        fee.fast, fee.medium, fee.slow, fee.unit
    );

    let dest = plugin
        .create_account_with(&signer, 1, "litecoin-testnet")
        .await
        .expect("derive destination account");
    assert!(dest.address.starts_with('m') || dest.address.starts_with('n'));

    let request = TxRequest {
        from: account.address.clone(),
        to: dest.address.clone(),
        amount: 50_000,
        fee_rate: None,
        fee_level: Some("normal".into()),
    };
    let unsigned = plugin
        .build_transaction(&request, "litecoin-testnet")
        .await
        .expect("build_transaction");
    let signed = plugin
        .sign_transaction_with(
            &unsigned,
            &LocalSigner::new(seed.clone()),
            0,
            "litecoin-testnet",
        )
        .await
        .expect("sign_transaction_with");
    let raw = plugin
        .finalize_transaction(&signed, "litecoin-testnet")
        .await
        .expect("finalize_transaction");
    let txid = plugin
        .broadcast_transaction(&raw, "litecoin-testnet")
        .await
        .expect("broadcast_transaction");
    assert_eq!(txid.len(), 64, "txid must be 64 hex chars: {txid}");
    assert!(txid.chars().all(|c| c.is_ascii_hexdigit()));
    eprintln!("LTC_REGTEST_TXID={txid}");

    // Mine one block and poll the Esplora shim until the tx is confirmed.
    let _ = node_rpc(rpc_port, "generatetoaddress", json!([1, account.address])).await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build status client");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let status_url = format!("{shim_base}/tx/{txid}/status");
        if let Ok(resp) = client.get(&status_url).send().await
            && resp.status().is_success()
            && let Ok(status) = resp.json::<Value>().await
            && status["confirmed"].as_bool() == Some(true)
        {
            let height = status["block_height"].as_u64().unwrap_or(0);
            assert!(
                height > 0,
                "confirmed tx must report block_height: {status}"
            );
            eprintln!("LTC_REGTEST_CONFIRMED block_height={height}");
            return;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for {txid} to confirm via {shim_base}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
