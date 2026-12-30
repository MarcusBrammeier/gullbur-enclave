//! BTC regtest devnet end-to-end send test.
//!
//! Runs against locally started regtest nodes (bitcoind -regtest + Esplora
//! shim). Ignored by default; see `docs/TESTING.md`.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use crypto_core::signer_handle::LocalSigner;
use plugin_btc::BtcPlugin;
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
async fn btc_regtest_send_flow() {
    let data_dir = std::env::var("GULLBUR_DEVNET_DATA_DIR").expect(
        "GULLBUR_DEVNET_DATA_DIR must be set to the local regtest data directory",
    );
    let state_path = Path::new(&data_dir).join("state.json");
    let state_text = fs::read_to_string(&state_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", state_path.display()));
    let state: Value = serde_json::from_str(&state_text).expect("state.json must be valid JSON");
    let rpc_port = state["ports"]["btc_rpc"]
        .as_u64()
        .expect("state.json ports.btc_rpc must be present (start a local regtest node)")
        as u16;
    let shim_base = std::env::var("GULLBUR_BTC_ESPLORA_OVERRIDE")
        .expect("GULLBUR_BTC_ESPLORA_OVERRIDE must be set (source the devnet env file)")
        .trim_end_matches('/')
        .to_string();

    let plugin = BtcPlugin::new(None);
    let seed = SEED.to_vec();
    let signer = LocalSigner::new(seed.clone());
    let account = plugin
        .create_account_with(&signer, 0, "bitcoin-regtest")
        .await
        .expect("derive regtest account");
    assert!(
        account.address.starts_with("bcrt1"),
        "expected bcrt1 regtest address, got {}",
        account.address
    );
    eprintln!("BTC_REGTEST_ADDRESS={}", account.address);

    // Fund the account with 101 coinbase blocks so the first output is mature.
    let _ = node_rpc(rpc_port, "generatetoaddress", json!([101, account.address])).await;

    let balance = plugin
        .get_balance(&account, "bitcoin-regtest")
        .await
        .expect("get_balance");
    eprintln!(
        "BTC_REGTEST_BALANCE confirmed={} unconfirmed={} unit={}",
        balance.confirmed, balance.unconfirmed, balance.unit
    );
    let confirmed: f64 = balance
        .confirmed
        .parse()
        .expect("confirmed balance must be a number");
    assert!(confirmed > 0.0, "expected funded balance, got {balance:?}");

    let fee = plugin
        .estimate_fee(&[], "bitcoin-regtest")
        .await
        .expect("estimate_fee");
    eprintln!(
        "BTC_REGTEST_FEE fast={} medium={} slow={} unit={}",
        fee.fast, fee.medium, fee.slow, fee.unit
    );

    let dest = plugin
        .create_account_with(&signer, 1, "bitcoin-regtest")
        .await
        .expect("derive destination account");
    assert!(dest.address.starts_with("bcrt1"));

    let request = TxRequest {
        from: account.address.clone(),
        to: dest.address.clone(),
        amount: 50_000,
        fee_rate: None,
        fee_level: Some("normal".into()),
    };
    let unsigned = plugin
        .build_transaction(&request, "bitcoin-regtest")
        .await
        .expect("build_transaction");
    let signed = plugin
        .sign_transaction_with(
            &unsigned,
            &LocalSigner::new(seed.clone()),
            0,
            "bitcoin-regtest",
        )
        .await
        .expect("sign_transaction_with");
    let raw = plugin
        .finalize_transaction(&signed, "bitcoin-regtest")
        .await
        .expect("finalize_transaction");
    let txid = plugin
        .broadcast_transaction(&raw, "bitcoin-regtest")
        .await
        .expect("broadcast_transaction");
    assert_eq!(txid.len(), 64, "txid must be 64 hex chars: {txid}");
    assert!(txid.chars().all(|c| c.is_ascii_hexdigit()));
    eprintln!("BTC_REGTEST_TXID={txid}");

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
            eprintln!("BTC_REGTEST_CONFIRMED block_height={height}");
            return;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for {txid} to confirm via {shim_base}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// RBF fee bump end to end: broadcast an opt-in-RBF tx, replace it before it is
/// mined, assert the node evicted the original from its mempool and the mined
/// block contains only the replacement.
#[tokio::test]
#[ignore = "requires local regtest nodes; start them and export the endpoint overrides"]
async fn btc_regtest_rbf_flow() {
    let data_dir = std::env::var("GULLBUR_DEVNET_DATA_DIR").expect(
        "GULLBUR_DEVNET_DATA_DIR must be set to the local regtest data directory",
    );
    let state_path = Path::new(&data_dir).join("state.json");
    let state_text = fs::read_to_string(&state_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", state_path.display()));
    let state: Value = serde_json::from_str(&state_text).expect("state.json must be valid JSON");
    let rpc_port = state["ports"]["btc_rpc"]
        .as_u64()
        .expect("state.json ports.btc_rpc must be present (start a local regtest node)")
        as u16;
    let shim_base = std::env::var("GULLBUR_BTC_ESPLORA_OVERRIDE")
        .expect("GULLBUR_BTC_ESPLORA_OVERRIDE must be set (source the devnet env file)")
        .trim_end_matches('/')
        .to_string();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build HTTP client");
    let plugin = BtcPlugin::new(None);
    let seed = SEED.to_vec();
    let signer = LocalSigner::new(seed.clone());
    let account = plugin
        .create_account_with(&signer, 0, "bitcoin-regtest")
        .await
        .expect("derive regtest account");
    eprintln!("BTC_REGTEST_RBF_ADDRESS={}", account.address);

    // Fund the account with 101 coinbase blocks so the first output is mature.
    let _ = node_rpc(rpc_port, "generatetoaddress", json!([101, account.address])).await;

    let dest = plugin
        .create_account_with(&signer, 1, "bitcoin-regtest")
        .await
        .expect("derive destination account");

    let request = TxRequest {
        from: account.address.clone(),
        to: dest.address.clone(),
        amount: 50_000,
        fee_rate: Some(1.0),
        fee_level: None,
    };
    let unsigned = plugin
        .build_transaction(&request, "bitcoin-regtest")
        .await
        .expect("build_transaction");
    let signed = plugin
        .sign_transaction_with(&unsigned, &signer, 0, "bitcoin-regtest")
        .await
        .expect("sign_transaction_with");
    let raw = plugin
        .finalize_transaction(&signed, "bitcoin-regtest")
        .await
        .expect("finalize_transaction");
    let original: gullbur_bitcoin::Transaction =
        gullbur_bitcoin::consensus::deserialize(&raw).expect("decode original tx");
    assert_eq!(
        original.input[0].sequence,
        gullbur_bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
        "built regtest tx must signal opt-in RBF"
    );
    let original_txid = original.txid().to_string();
    let broadcast_txid = plugin
        .broadcast_transaction(&raw, "bitcoin-regtest")
        .await
        .expect("broadcast original");
    assert_eq!(broadcast_txid, original_txid);
    eprintln!("BTC_REGTEST_RBF_ORIGINAL_TXID={original_txid}");

    // Fetch the spent prevout value from the shim's Esplora tx JSON.
    let prevout = &original.input[0].previous_output;
    let prev_url = format!("{shim_base}/tx/{}", prevout.txid);
    let prev_json: Value = client
        .get(&prev_url)
        .send()
        .await
        .expect("GET prevout")
        .json()
        .await
        .expect("prevout JSON");
    let input_value = prev_json["vout"][prevout.vout as usize]["value"]
        .as_u64()
        .expect("prevout value");
    let original_out: u64 = original.output.iter().map(|o| o.value.to_sat()).sum();
    let original_fee = input_value - original_out;
    let original_change = original.output[1].value.to_sat();
    eprintln!(
        "BTC_REGTEST_RBF_ORIGINAL fee={original_fee} change={original_change} vsize={}",
        original.vsize()
    );

    // Wait until the original is in the node's mempool.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let mempool = node_rpc(rpc_port, "getrawmempool", json!([])).await;
        let in_mempool = mempool.as_array().is_some_and(|txs| {
            txs.iter()
                .any(|tx| tx.as_str() == Some(original_txid.as_str()))
        });
        if in_mempool {
            break;
        }
        if Instant::now() >= deadline {
            panic!("original tx {original_txid} never entered the mempool: {mempool}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // Replace it at 3 sat/vB without mining.
    let bumped = plugin
        .bump_fee(&raw, &signer, 0, "bitcoin-regtest", Some(3.0))
        .await
        .expect("bump_fee");
    let replacement: gullbur_bitcoin::Transaction =
        gullbur_bitcoin::consensus::deserialize(&bumped).expect("decode replacement tx");
    let replacement_txid = replacement.txid().to_string();
    assert_ne!(
        replacement_txid, original_txid,
        "replacement must have a new txid"
    );
    assert_eq!(
        replacement.input[0].sequence,
        gullbur_bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME
    );
    assert_eq!(replacement.input[0].previous_output, prevout.clone());
    assert_eq!(
        replacement.output[0], original.output[0],
        "payment output unchanged"
    );
    let replacement_out: u64 = replacement.output.iter().map(|o| o.value.to_sat()).sum();
    let replacement_fee = input_value - replacement_out;
    let expected_fee = (3.0 * original.vsize() as f64).ceil() as u64;
    assert_eq!(
        replacement_fee, expected_fee,
        "replacement fee = 3 sat/vB x original vsize"
    );
    assert!(replacement_fee > original_fee);
    let replacement_change = replacement.output[1].value.to_sat();
    assert_eq!(
        original_change - replacement_change,
        replacement_fee - original_fee,
        "fee delta comes out of change"
    );
    eprintln!(
        "BTC_REGTEST_RBF_REPLACEMENT fee={replacement_fee} change={replacement_change} txid={replacement_txid}"
    );

    let replaced_txid = plugin
        .broadcast_transaction(&bumped, "bitcoin-regtest")
        .await
        .expect("broadcast replacement");
    assert_eq!(replaced_txid, replacement_txid);

    // The node must evict the original from its mempool in favour of the replacement.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let mempool = node_rpc(rpc_port, "getrawmempool", json!([])).await;
        let entries: Vec<&str> = mempool
            .as_array()
            .map(|txs| txs.iter().filter_map(|t| t.as_str()).collect())
            .unwrap_or_default();
        if entries.contains(&replacement_txid.as_str())
            && !entries.contains(&original_txid.as_str())
        {
            eprintln!("BTC_REGTEST_RBF_MEMPOOL replaced=true entries={entries:?}");
            break;
        }
        if Instant::now() >= deadline {
            panic!("mempool did not replace {original_txid} with {replacement_txid}: {entries:?}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // Mine one block and assert only the replacement is in it.
    let _ = node_rpc(rpc_port, "generatetoaddress", json!([1, account.address])).await;
    let block_hash = node_rpc(rpc_port, "getbestblockhash", json!([]))
        .await
        .as_str()
        .expect("best block hash")
        .to_string();
    let block = node_rpc(rpc_port, "getblock", json!([block_hash, 1])).await;
    let txids: Vec<&str> = block["tx"]
        .as_array()
        .map(|txs| txs.iter().filter_map(|t| t.as_str()).collect())
        .unwrap_or_default();
    assert!(
        txids.contains(&replacement_txid.as_str()),
        "mined block must contain the replacement tx: {txids:?}"
    );
    assert!(
        !txids.contains(&original_txid.as_str()),
        "mined block must not contain the replaced original: {txids:?}"
    );
    eprintln!("BTC_REGTEST_RBF_CONFIRMED_BLOCK={block_hash}");
    eprintln!("BTC_REGTEST_RBF_OK original={original_txid} replacement={replacement_txid}");
}
