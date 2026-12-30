//! LIVE BTC P2WSH 2-of-2 multisig flow against local regtest nodes.
//!
//! Ignored by default; start local regtest nodes and export the endpoint
//! overrides (see `docs/TESTING.md`).

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use crypto_core::signer_handle::{KeyPath, LocalSigner, SignerHandle};
use gullbur_bitcoin::psbt::Psbt;
use gullbur_bitcoin::sighash::{EcdsaSighashType, SighashCache};
use gullbur_bitcoin::{ScriptBuf, Transaction};
use plugin_btc::BtcPlugin;
use serde_json::{Value, json};
use wallet_plugin::WalletPlugin;

const SEED: [u8; 64] = [0x42; 64];
const NETWORK: &str = "bitcoin-regtest";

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
async fn btc_multisig_regtest_flow() {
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
    let signer = LocalSigner::new(SEED.to_vec());

    // Two distinct keys from the same seed at account indices 0 and 1.
    let pk0 = signer
        .derive_public(&KeyPath::bip84(1, 0))
        .await
        .expect("derive regtest key 0");
    let pk1 = signer
        .derive_public(&KeyPath::bip84(1, 1))
        .await
        .expect("derive regtest key 1");
    assert_eq!(pk0.len(), 33);
    assert_eq!(pk1.len(), 33);
    assert_ne!(pk0, pk1);

    let spec = plugin
        .create_multisig(NETWORK, 2, vec![pk1.clone(), pk0.clone()])
        .await
        .expect("create 2-of-2 P2WSH multisig");
    assert_eq!(spec.m, 2);
    assert_eq!(spec.n, 2);
    assert!(
        spec.address.starts_with("bcrt1q"),
        "expected bcrt1 P2WSH address, got {}",
        spec.address
    );
    assert_eq!(spec.address.len(), 64);
    assert!(
        plugin
            .validate_address(&spec.address, NETWORK)
            .await
            .expect("validate multisig address")
    );
    eprintln!("BTC_MULTISIG_ADDRESS={}", spec.address);
    eprintln!("BTC_MULTISIG_SCRIPT={}", hex::encode(&spec.witness_script));

    // Fund the multisig address with 101 coinbase blocks so the outputs mature.
    let _ = node_rpc(rpc_port, "generatetoaddress", json!([101, spec.address])).await;

    // Wait until the Esplora shim reports the mature coinbase UTXO.
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build esplora client");
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut funded_sats: u64 = 0;
    loop {
        let url = format!("{shim_base}/address/{}/utxo", spec.address);
        if let Ok(resp) = client.get(&url).send().await
            && resp.status().is_success()
            && let Ok(entries) = resp.json::<Value>().await
            && let Some(list) = entries.as_array()
        {
            funded_sats = list.iter().filter_map(|e| e["value"].as_u64()).sum::<u64>();
            if funded_sats >= 50_000_000 {
                break;
            }
        }
        if Instant::now() >= deadline {
            panic!(
                "timed out waiting for mature multisig coinbase UTXOs at {shim_base} (saw {funded_sats} sats)"
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    eprintln!("BTC_MULTISIG_FUNDED_SATS={funded_sats}");

    // Destination is a normal P2WPKH account at index 2.
    let dest = plugin
        .create_account_with(&signer, 2, NETWORK)
        .await
        .expect("derive destination account");
    assert!(dest.address.starts_with("bcrt1q"));
    eprintln!("BTC_MULTISIG_DEST={}", dest.address);

    let amount = 50_000u64;
    let fee = 500u64;
    let unsigned = plugin
        .build_multisig_spend(&spec, &dest.address, amount, fee, NETWORK)
        .await
        .expect("build_multisig_spend");
    let psbt = Psbt::deserialize(&unsigned).expect("unsigned multisig PSBT parses");
    assert!(!psbt.inputs.is_empty());
    assert_eq!(psbt.unsigned_tx.output[0].value.to_sat(), amount);
    for input in &psbt.inputs {
        assert!(input.witness_utxo.is_some(), "witness_utxo required");
        assert!(input.witness_script.is_some(), "witness_script required");
        assert_eq!(
            input.witness_script.as_ref().map(ScriptBuf::as_bytes),
            Some(spec.witness_script.as_slice())
        );
        assert!(input.partial_sigs.is_empty());
    }

    // Precompute the BIP-143 digest per input for signature verification after finalize.
    let witness_script = ScriptBuf::from_bytes(spec.witness_script.clone());
    let mut digests: Vec<([u8; 32], u64)> = Vec::new();
    for (i, input) in psbt.inputs.iter().enumerate() {
        let utxo = input.witness_utxo.as_ref().expect("witness_utxo");
        let digest = {
            let mut cache = SighashCache::new(&psbt.unsigned_tx);
            let hash = cache
                .segwit_signature_hash(i, &witness_script, utxo.value, EcdsaSighashType::All)
                .expect("p2wsh sighash");
            let d: [u8; 32] = *hash.as_ref();
            d
        };
        digests.push((digest, utxo.value.to_sat()));
    }

    // Sign with key 0 then key 1, sequentially.
    let signed0 = plugin
        .sign_multisig_psbt(&unsigned, &signer, 0, NETWORK)
        .await
        .expect("sign multisig PSBT with key 0");
    let psbt0 = Psbt::deserialize(&signed0).expect("once-signed PSBT parses");
    assert_eq!(psbt0.inputs[0].partial_sigs.len(), 1);
    let signed1 = plugin
        .sign_multisig_psbt(&signed0, &signer, 1, NETWORK)
        .await
        .expect("sign multisig PSBT with key 1");
    let psbt1 = Psbt::deserialize(&signed1).expect("twice-signed PSBT parses");
    assert_eq!(psbt1.inputs[0].partial_sigs.len(), 2);

    let raw = plugin
        .finalize_multisig_psbt(&signed1)
        .await
        .expect("finalize multisig PSBT");
    let tx: Transaction = gullbur_bitcoin::consensus::deserialize(&raw).expect("final tx decodes");
    assert_eq!(tx.input.len(), psbt.inputs.len());
    let out_sum: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    assert_eq!(tx.output[0].value.to_sat(), amount);
    assert_eq!(
        tx.output[0].script_pubkey,
        dest.address
            .parse::<gullbur_bitcoin::Address<gullbur_bitcoin::address::NetworkUnchecked>>()
            .expect("dest address parses")
            .require_network(gullbur_bitcoin::Network::Regtest)
            .expect("dest address is regtest")
            .script_pubkey()
    );
    let in_sum: u64 = digests.iter().map(|(_, value)| *value).sum();
    let paid_fee = in_sum - out_sum;
    assert!(
        paid_fee >= fee,
        "fee must be at least the requested {fee}, got {paid_fee}"
    );

    for (i, txin) in tx.input.iter().enumerate() {
        let witness = txin.witness.to_vec();
        assert_eq!(
            witness.len(),
            4,
            "input {i}: [dummy, sig0, sig1, witness_script]"
        );
        assert!(
            witness[0].is_empty(),
            "input {i}: empty CHECKMULTISIG dummy"
        );
        assert_eq!(witness[3], spec.witness_script, "input {i}: witness script");
        for (idx, pk) in spec.pubkeys.iter().enumerate() {
            let sig = &witness[1 + idx];
            assert_eq!(*sig.last().expect("sighash byte"), 0x01);
            assert!(
                gullbur_bitcoin::ecdsa::verify_digest_sec1(
                    pk,
                    &digests[i].0,
                    &sig[..sig.len() - 1]
                ),
                "input {i} signature {idx} must verify under sorted pubkey {idx}"
            );
        }
    }

    let expected_txid = tx.txid().to_string();
    let txid = plugin
        .broadcast_transaction(&raw, NETWORK)
        .await
        .expect("broadcast multisig spend");
    assert_eq!(txid, expected_txid);
    assert_eq!(txid.len(), 64);
    assert!(txid.chars().all(|c| c.is_ascii_hexdigit()));
    eprintln!("BTC_MULTISIG_TXID={txid}");

    // Mine one block (to the multisig address, not the destination, so the
    // destination balance reflects only the spend).
    let _ = node_rpc(rpc_port, "generatetoaddress", json!([1, spec.address])).await;
    let deadline = Instant::now() + Duration::from_secs(20);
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
            eprintln!("BTC_MULTISIG_CONFIRMED block_height={height}");
            break;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for {txid} to confirm via {shim_base}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // Destination receives exactly 50_000 sats and the multisig change returns to spec.address.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let url = format!("{shim_base}/address/{}/utxo", dest.address);
        let dest_utxos: Value = client
            .get(&url)
            .send()
            .await
            .expect("GET dest utxos")
            .json()
            .await
            .expect("dest utxos JSON");
        let dest_total: u64 = dest_utxos
            .as_array()
            .map(|list| list.iter().filter_map(|e| e["value"].as_u64()).sum())
            .unwrap_or(0);
        if dest_total == amount {
            break;
        }
        if Instant::now() >= deadline {
            panic!("destination balance never reached {amount} sats: {dest_utxos}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let balance = plugin
        .get_balance(&dest, NETWORK)
        .await
        .expect("get_balance for destination");
    assert_eq!(balance.confirmed, "0.0005", "50_000 sats = 0.0005 BTC");
    eprintln!(
        "BTC_MULTISIG_DEST_BALANCE confirmed={} unconfirmed={} unit={}",
        balance.confirmed, balance.unconfirmed, balance.unit
    );

    // The multisig address has a change UTXO back to its P2WSH script.
    let change_url = format!("{shim_base}/address/{}/utxo", spec.address);
    let change_utxos: Value = client
        .get(&change_url)
        .send()
        .await
        .expect("GET multisig utxos")
        .json()
        .await
        .expect("multisig utxos JSON");
    let has_change = change_utxos
        .as_array()
        .map(|list| {
            list.iter().any(|e| {
                e["value"].as_u64() == Some(in_sum - amount - paid_fee)
                    && e["txid"].as_str() == Some(txid.as_str())
            })
        })
        .unwrap_or(false);
    assert!(
        has_change,
        "multisig change output {} sats from {txid} must be present: {change_utxos}",
        in_sum - amount - paid_fee
    );
    eprintln!(
        "BTC_MULTISIG_OK txid={txid} dest={} balance={}",
        dest.address, balance.confirmed
    );
}
