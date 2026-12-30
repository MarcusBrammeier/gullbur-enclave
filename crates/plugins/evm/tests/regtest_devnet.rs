//! EVM regtest devnet end-to-end send test.
//!
//! Runs against a locally started anvil node (chain-id 11155111). The plugin
//! is pointed at it through GULLBUR_EVM_RPC_OVERRIDE while using the
//! `sepolia` network semantics. Ignored by default; see `docs/TESTING.md`.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use crypto_core::signer_handle::LocalSigner;
use plugin_evm::EvmPlugin;
use serde_json::{Value, json};
use wallet_plugin::{TxRequest, WalletPlugin};

const SEED: [u8; 64] = [0x42; 64];

async fn rpc(endpoint: &str, method: &str, params: Value) -> Value {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("build RPC client");
    let resp = client
        .post(endpoint)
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

async fn wait_for_receipt(endpoint: &str, tx_hash: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let receipt = rpc(endpoint, "eth_getTransactionReceipt", json!([tx_hash])).await;
        if !receipt.is_null() && receipt["status"].as_str() == Some("0x1") {
            return receipt;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for receipt of {tx_hash}; last receipt: {receipt}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test]
#[ignore = "requires local regtest nodes; start them and export the endpoint overrides"]
async fn evm_regtest_send_flow() {
    let data_dir = std::env::var("GULLBUR_DEVNET_DATA_DIR").expect(
        "GULLBUR_DEVNET_DATA_DIR must be set to the local regtest data directory",
    );
    let state_path = Path::new(&data_dir).join("state.json");
    let state_text = fs::read_to_string(&state_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", state_path.display()));
    let state: Value = serde_json::from_str(&state_text).expect("state.json must be valid JSON");
    let anvil_port = state["ports"]["anvil_rpc"]
        .as_u64()
        .expect("state.json ports.anvil_rpc must be present (start a local regtest node)")
        as u16;
    let endpoint = format!("http://127.0.0.1:{anvil_port}");
    let override_url = std::env::var("GULLBUR_EVM_RPC_OVERRIDE")
        .expect("GULLBUR_EVM_RPC_OVERRIDE must be set (source the devnet env file)");
    assert!(
        override_url.trim_end_matches('/') == endpoint,
        "GULLBUR_EVM_RPC_OVERRIDE={override_url} does not match anvil at {endpoint}"
    );

    let plugin = EvmPlugin::new();
    let seed = SEED.to_vec();
    let signer = LocalSigner::new(seed.clone());
    let account = plugin
        .create_account_with(&signer, 0, "sepolia")
        .await
        .expect("derive sepolia account");
    assert!(
        account.address.starts_with("0x") && account.address.len() == 42,
        "expected 0x-prefixed EVM address, got {}",
        account.address
    );
    eprintln!("EVM_REGTEST_ADDRESS={}", account.address);

    // Fund from anvil's unlocked account 0 with 1 ETH.
    let accounts = rpc(&endpoint, "eth_accounts", json!([])).await;
    let funder = accounts
        .as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .expect("anvil eth_accounts must return at least one account");
    let funding_tx = rpc(
        &endpoint,
        "eth_sendTransaction",
        json!([{
            "from": funder,
            "to": account.address,
            "value": "0xde0b6b3a7640000",
        }]),
    )
    .await;
    let funding_hash = funding_tx
        .as_str()
        .expect("eth_sendTransaction must return a tx hash");
    let funding_receipt = wait_for_receipt(&endpoint, funding_hash).await;
    eprintln!(
        "EVM_REGTEST_FUNDING funding_tx={funding_hash} status={}",
        funding_receipt["status"].as_str().unwrap_or("?")
    );

    let balance = plugin
        .get_balance(&account, "sepolia")
        .await
        .expect("get_balance");
    eprintln!(
        "EVM_REGTEST_BALANCE confirmed={} unconfirmed={} unit={}",
        balance.confirmed, balance.unconfirmed, balance.unit
    );
    let confirmed: f64 = balance
        .confirmed
        .parse()
        .expect("confirmed balance must be a number");
    assert!(confirmed > 0.0, "expected funded balance, got {balance:?}");

    let fee = plugin
        .estimate_fee(&[], "sepolia")
        .await
        .expect("estimate_fee");
    eprintln!(
        "EVM_REGTEST_FEE fast={} medium={} slow={} unit={}",
        fee.fast, fee.medium, fee.slow, fee.unit
    );

    let dest = plugin
        .create_account_with(&signer, 1, "sepolia")
        .await
        .expect("derive destination account");
    assert!(dest.address.starts_with("0x") && dest.address.len() == 42);

    let request = TxRequest {
        from: account.address.clone(),
        to: dest.address.clone(),
        amount: 1_000_000_000_000_000, // 0.001 ETH in wei
        fee_rate: None,
        fee_level: Some("normal".into()),
    };
    let unsigned = plugin
        .build_transaction(&request, "sepolia")
        .await
        .expect("build_transaction");
    let signed = plugin
        .sign_transaction_with(&unsigned, &LocalSigner::new(seed.clone()), 0, "sepolia")
        .await
        .expect("sign_transaction_with");
    let raw = plugin
        .finalize_transaction(&signed, "sepolia")
        .await
        .expect("finalize_transaction");
    let tx_hash = plugin
        .broadcast_transaction(&raw, "sepolia")
        .await
        .expect("broadcast_transaction");
    let hex = tx_hash.strip_prefix("0x").unwrap_or(&tx_hash);
    assert_eq!(hex.len(), 64, "tx hash must be 32 bytes hex: {tx_hash}");
    assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
    eprintln!("EVM_REGTEST_TXHASH={tx_hash}");

    let receipt = wait_for_receipt(&endpoint, &tx_hash).await;
    assert_eq!(receipt["status"].as_str(), Some("0x1"));
    eprintln!(
        "EVM_REGTEST_RECEIPT status={} blockNumber={}",
        receipt["status"].as_str().unwrap_or("?"),
        receipt["blockNumber"].as_str().unwrap_or("?")
    );
}
