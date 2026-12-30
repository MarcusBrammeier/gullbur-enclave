//! LTC opt-in RBF signalling and fee bump against a mocked Esplora node.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use crypto_core::signer_handle::{KeyPath, LocalSigner, SignerHandle};
use gullbur_bitcoin::sighash::{EcdsaSighashType, SighashCache};
use gullbur_bitcoin::{Amount, Sequence};
use plugin_ltc::LtcPlugin;
use wallet_plugin::{PluginError, TxRequest, WalletPlugin};

fn spawn_esplora_mock(
    utxos_json: String,
    prev_tx_json: String,
    prev_tx_hex: String,
) -> (String, Arc<Mutex<Vec<(String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock esplora");
    let addr = listener.local_addr().expect("local addr");
    let log: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let log2 = Arc::clone(&log);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = match stream.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf).to_string();
            let first = text.lines().next().unwrap_or("").to_string();
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let cl = text
                .lines()
                .find_map(|l| {
                    let lower = l.to_ascii_lowercase();
                    lower
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            let header_end = buf
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .unwrap_or(buf.len());
            let mut body = buf[header_end..].to_vec();
            while body.len() < cl {
                match stream.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.extend_from_slice(&tmp[..n]),
                }
            }
            let body_str = String::from_utf8_lossy(&body).to_string();
            log2.lock()
                .unwrap()
                .push((format!("{method} {path}"), body_str));
            let (status, resp) = if method == "GET" && path.ends_with("/utxo") {
                ("200 OK", utxos_json.clone())
            } else if method == "GET" && path.ends_with("/hex") {
                ("200 OK", prev_tx_hex.clone())
            } else if method == "GET" && path.starts_with("/tx/") && !path.contains("/status") {
                ("200 OK", prev_tx_json.clone())
            } else if method == "POST" && path == "/tx" {
                (
                    "200 OK",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                )
            } else {
                ("404 Not Found", "{}".to_string())
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    (format!("http://{addr}"), log)
}

#[tokio::test]
#[allow(unsafe_code)]
async fn ltc_bump_fee_rebuilds_change_resigns_and_rejects_invalid_cases() {
    let plugin = LtcPlugin::new();
    let signer = LocalSigner::new(vec![0x33u8; 64]);
    let account = plugin
        .create_account_with(&signer, 0, "litecoin")
        .await
        .expect("from account");
    let dest = plugin
        .create_account_with(&signer, 1, "litecoin")
        .await
        .expect("to account");
    let from = account.address.clone();
    let to = dest.address.clone();

    // P2WPKH script for the funding output (same witness program as the ltc1 address).
    let pk = signer.derive_public(&KeyPath::bip84(2, 0)).await.unwrap();
    let cpk =
        gullbur_bitcoin::CompressedPublicKey(gullbur_bitcoin::PublicKey::from_slice(&pk).unwrap());
    let from_addr = gullbur_bitcoin::Address::p2wpkh(&cpk, gullbur_bitcoin::Network::Bitcoin);
    let from_script = from_addr.script_pubkey();

    let funding_txid_hex = "22".repeat(32);
    let funding_txid = funding_txid_hex
        .parse::<gullbur_bitcoin::Txid>()
        .expect("placeholder txid");
    let _ = funding_txid; // replaced below by the real raw prev tx txid
    let prev_tx = gullbur_bitcoin::Transaction {
        version: gullbur_bitcoin::transaction::Version::TWO,
        lock_time: gullbur_bitcoin::absolute::LockTime::ZERO,
        input: vec![gullbur_bitcoin::TxIn {
            previous_output: gullbur_bitcoin::OutPoint::default(),
            script_sig: gullbur_bitcoin::ScriptBuf::new(),
            sequence: gullbur_bitcoin::Sequence::MAX,
            witness: gullbur_bitcoin::Witness::new(),
        }],
        output: vec![gullbur_bitcoin::TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: from_script.clone(),
        }],
    };
    let prev_tx_hex = hex::encode(gullbur_bitcoin::consensus::serialize(&prev_tx));
    let funding_txid_hex = prev_tx.txid().to_string();
    let utxos_json = format!(r#"[{{"txid":"{funding_txid_hex}","vout":0,"value":200000}}]"#);
    let script_hex = hex::encode(from_script.as_bytes());
    let prev_tx_json = format!(
        r#"{{"txid":"{funding_txid_hex}","vout":[{{"value":200000,"scriptpubkey":"{script_hex}"}}]}}"#
    );
    let (base, log) = spawn_esplora_mock(utxos_json, prev_tx_json, prev_tx_hex);
    // SAFETY: this integration-test binary runs a single test; no other test reads the env.
    unsafe { std::env::set_var("GULLBUR_LTC_ESPLORA_OVERRIDE", &base) };

    let request = TxRequest {
        from,
        to,
        amount: 50_000,
        fee_rate: Some(1.0),
        fee_level: None,
    };
    let psbt = plugin
        .build_transaction(&request, "litecoin")
        .await
        .expect("build");
    let signed = plugin
        .sign_transaction_with(&psbt, &signer, 0, "litecoin")
        .await
        .expect("sign");
    let raw = plugin
        .finalize_transaction(&signed, "litecoin")
        .await
        .expect("finalize");

    let original: gullbur_bitcoin::Transaction =
        gullbur_bitcoin::consensus::deserialize(&raw).expect("decode");
    assert_eq!(
        original.input[0].sequence,
        Sequence::ENABLE_RBF_NO_LOCKTIME,
        "built LTC transaction must opt in to RBF"
    );
    assert_eq!(original.input[0].sequence.to_consensus_u32(), 0xffff_fffd);
    assert_eq!(
        original.lock_time,
        gullbur_bitcoin::absolute::LockTime::ZERO
    );
    let original_vsize = original.vsize() as u64;
    let original_out: u64 = original.output.iter().map(|o| o.value.to_sat()).sum();
    let original_fee = 200_000 - original_out;
    assert_eq!(original_fee, 141);
    let original_change = original.output[1].value.to_sat();

    let bumped = plugin
        .bump_fee(&raw, &signer, 0, "litecoin", Some(2.0))
        .await
        .expect("bump_fee");
    let replacement: gullbur_bitcoin::Transaction =
        gullbur_bitcoin::consensus::deserialize(&bumped).expect("decode replacement");
    assert_ne!(original.txid(), replacement.txid());
    assert_eq!(
        replacement.input[0].sequence,
        Sequence::ENABLE_RBF_NO_LOCKTIME
    );
    assert_eq!(replacement.output[0], original.output[0]);
    let new_out: u64 = replacement.output.iter().map(|o| o.value.to_sat()).sum();
    let new_fee = 200_000 - new_out;
    let expected_target = (2.0 * original_vsize as f64).ceil() as u64;
    assert_eq!(new_fee, expected_target);
    assert!(new_fee > original_fee);
    let new_change = replacement.output[1].value.to_sat();
    assert_eq!(original_change - new_change, expected_target - original_fee);

    let witness = replacement.input[0].witness.to_vec();
    assert_eq!(witness.len(), 2, "P2WPKH witness [sig, pubkey]");
    let sig = gullbur_bitcoin::ecdsa::Signature::from_slice(&witness[0]).expect("DER sig");
    let pubkey = gullbur_bitcoin::PublicKey::from_slice(&witness[1]).expect("pubkey");
    let sighash = {
        let mut cache = SighashCache::new(&replacement);
        cache
            .p2wpkh_signature_hash(
                0,
                &from_script,
                Amount::from_sat(200_000),
                EcdsaSighashType::All,
            )
            .expect("sighash")
    };
    let digest: [u8; 32] = *sighash.as_ref();
    assert!(
        sig.verify(&pubkey, &digest),
        "replacement signature must verify"
    );

    let auto_bumped = plugin
        .bump_fee(&raw, &signer, 0, "litecoin", None)
        .await
        .expect("auto bump_fee");
    let auto_tx: gullbur_bitcoin::Transaction =
        gullbur_bitcoin::consensus::deserialize(&auto_bumped).expect("decode auto replacement");
    let auto_out: u64 = auto_tx.output.iter().map(|o| o.value.to_sat()).sum();
    let auto_fee = 200_000 - auto_out;
    assert_eq!(
        auto_fee,
        original_fee + (original_fee / 4).max(original_vsize)
    );

    let mut non_rbf = original.clone();
    non_rbf.input[0].sequence = Sequence::MAX;
    let non_rbf_raw = gullbur_bitcoin::consensus::serialize(&non_rbf);
    let err = plugin
        .bump_fee(&non_rbf_raw, &signer, 0, "litecoin", Some(2.0))
        .await
        .expect_err("non-RBF transaction must be rejected");
    match err {
        PluginError::Unsupported(msg) => {
            assert_eq!(msg, "transaction does not signal replace-by-fee")
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let err = plugin
        .bump_fee(&raw, &signer, 0, "litecoin", Some(2000.0))
        .await
        .expect_err("unabsorbable bump must be rejected");
    match err {
        PluginError::Unsupported(msg) => {
            assert_eq!(msg, "no change output large enough to absorb fee bump")
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // SAFETY: single-test binary.
    unsafe { std::env::remove_var("GULLBUR_LTC_ESPLORA_OVERRIDE") };

    let entries = log.lock().unwrap();
    assert!(
        entries
            .iter()
            .any(|(line, _)| line == &format!("GET /tx/{funding_txid_hex}")),
        "bump_fee fetched the prevout transaction: {:?}",
        entries.iter().map(|(l, _)| l).collect::<Vec<_>>()
    );
}
