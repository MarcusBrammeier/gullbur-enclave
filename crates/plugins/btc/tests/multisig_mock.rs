//! BTC P2WSH multisig end to end against a mocked Esplora node: create 2-of-2,
//! build spend PSBT, partially sign with two keys derived from the same seed,
//! finalize in witness-script pubkey order, and broadcast.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use crypto_core::signer_handle::{KeyPath, LocalSigner, SignerHandle};
use gullbur_bitcoin::psbt::Psbt;
use gullbur_bitcoin::sighash::{EcdsaSighashType, SighashCache};
use gullbur_bitcoin::{
    Address, Amount, CompressedPublicKey, Network, ScriptBuf, Sequence, Transaction,
};
use plugin_btc::BtcPlugin;
use wallet_plugin::WalletPlugin;

type MockLog = Arc<Mutex<Vec<(String, String)>>>;

fn spawn_esplora_mock(utxos_json: String) -> (String, MockLog) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock esplora");
    let addr = listener.local_addr().expect("local addr");
    let log: MockLog = Arc::new(Mutex::new(Vec::new()));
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
                .expect("mock log lock")
                .push((format!("{method} {path}"), body_str));
            let (status, resp) = if method == "POST" && path == "/tx" {
                (
                    "200 OK",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                )
            } else if path.ends_with("/utxo") {
                ("200 OK", utxos_json.clone())
            } else if path == "/fee-estimates" {
                ("200 OK", "{\"1\":1.0,\"3\":1.0,\"6\":1.0}".to_string())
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
async fn btc_multisig_build_sign_finalize_against_mock_node() {
    let signer = LocalSigner::new(vec![0x42u8; 64]);
    let pk0 = signer
        .derive_public(&KeyPath::bip84(1, 0))
        .await
        .expect("derive key 0");
    let pk1 = signer
        .derive_public(&KeyPath::bip84(1, 1))
        .await
        .expect("derive key 1");
    let pk2 = signer
        .derive_public(&KeyPath::bip84(1, 2))
        .await
        .expect("derive key 2");
    let cpk2 = CompressedPublicKey::from_slice(&pk2).expect("compressed key 2");
    let dest_addr = Address::p2wpkh(&cpk2, Network::Regtest);
    let dest = dest_addr.to_string();
    let dest_script = dest_addr.script_pubkey();

    let plugin = BtcPlugin::new(None);
    // Pass keys out of order; the spec canonicalizes them (BIP-67 sort).
    let spec = plugin
        .create_multisig("bitcoin-regtest", 2, vec![pk1.clone(), pk0.clone()])
        .await
        .expect("create 2-of-2");
    assert_eq!(spec.m, 2);
    assert_eq!(spec.n, 2);
    assert_eq!(spec.network, "bitcoin-regtest");
    let mut expected_keys = vec![pk0.clone(), pk1.clone()];
    expected_keys.sort();
    assert_eq!(spec.pubkeys, expected_keys);
    assert!(spec.address.starts_with("bcrt1q"));
    assert_eq!(spec.address.len(), 64);
    assert_eq!(
        spec.witness_script.len(),
        71,
        "OP_M + 2*(33-byte push) + OP_N + OP_CHECKMULTISIG"
    );
    assert_eq!(spec.witness_script[0], 0x52);
    assert_eq!(spec.witness_script[70], 0xae);
    assert!(
        plugin
            .validate_address(&spec.address, "bitcoin-regtest")
            .await
            .expect("validate p2wsh address")
    );

    let txid_hex = "11".repeat(32);
    let utxos_json = format!(r#"[{{"txid":"{txid_hex}","vout":1,"value":200000}}]"#);
    let (base, log) = spawn_esplora_mock(utxos_json);
    // SAFETY: this integration-test binary has a single test; no other test reads the env.
    unsafe { std::env::set_var("GULLBUR_BTC_ESPLORA_OVERRIDE", &base) };

    // Validation error paths at the plugin boundary.
    let err = plugin
        .build_multisig_spend(&spec, &dest, 545, 500, "bitcoin-regtest")
        .await
        .expect_err("sub-dust amount must fail");
    assert!(err.to_string().contains("dust"), "unexpected error: {err}");
    let err = plugin
        .build_multisig_spend(&spec, &dest, 50_000, 0, "bitcoin-regtest")
        .await
        .expect_err("zero fee must fail");
    assert!(err.to_string().contains("fee"), "unexpected error: {err}");
    let err = plugin
        .build_multisig_spend(&spec, &spec.address, 50_000, 500, "bitcoin-testnet")
        .await
        .expect_err("network mismatch must fail");
    assert!(
        err.to_string().contains("network"),
        "unexpected error: {err}"
    );

    let unsigned = plugin
        .build_multisig_spend(&spec, &dest, 50_000, 500, "bitcoin-regtest")
        .await
        .expect("build_multisig_spend");
    let psbt = Psbt::deserialize(&unsigned).expect("unsigned PSBT parses");
    assert_eq!(psbt.inputs.len(), 1);
    assert_eq!(psbt.unsigned_tx.output.len(), 2);
    assert_eq!(psbt.unsigned_tx.output[0].value.to_sat(), 50_000);
    assert_eq!(psbt.unsigned_tx.output[0].script_pubkey, dest_script);
    assert_eq!(psbt.unsigned_tx.output[1].value.to_sat(), 149_500);
    assert_eq!(
        psbt.unsigned_tx.input[0].sequence,
        Sequence::ENABLE_RBF_NO_LOCKTIME
    );
    let input = &psbt.inputs[0];
    assert!(input.partial_sigs.is_empty());
    assert_eq!(
        input.witness_script.as_ref().map(ScriptBuf::as_bytes),
        Some(spec.witness_script.as_slice())
    );
    let witness_utxo = input.witness_utxo.as_ref().expect("witness utxo");
    assert_eq!(witness_utxo.value.to_sat(), 200_000);
    assert!(witness_utxo.script_pubkey.is_p2wsh());
    assert_eq!(
        witness_utxo.script_pubkey,
        ScriptBuf::p2wsh_script_from_witness_script(&ScriptBuf::from_bytes(
            spec.witness_script.clone()
        ))
    );

    // Partial signing is per-key; both indices belong to the witness script.
    let signed0 = plugin
        .sign_multisig_psbt(&unsigned, &signer, 0, "bitcoin-regtest")
        .await
        .expect("sign with key 0");
    let psbt0 = Psbt::deserialize(&signed0).expect("partially signed PSBT parses");
    assert_eq!(psbt0.inputs[0].partial_sigs.len(), 1);
    let signed1 = plugin
        .sign_multisig_psbt(&signed0, &signer, 1, "bitcoin-regtest")
        .await
        .expect("sign with key 1");
    let psbt1 = Psbt::deserialize(&signed1).expect("twice-signed PSBT parses");
    assert_eq!(
        psbt1.inputs[0].partial_sigs.len(),
        2,
        "both partial signatures must accumulate"
    );

    // A key that is not part of the script is refused, not silently ignored.
    let err = plugin
        .sign_multisig_psbt(&signed0, &signer, 2, "bitcoin-regtest")
        .await
        .expect_err("key 2 is not in the 2-of-2 script");
    assert!(
        err.to_string().contains("not part of the multisig"),
        "unexpected error: {err}"
    );

    // Too few signatures cannot be finalized.
    let err = plugin
        .finalize_multisig_psbt(&signed0)
        .await
        .expect_err("one signature is not enough for 2-of-2");
    assert!(
        err.to_string().contains("needs 2") && err.to_string().contains("has 1"),
        "unexpected error: {err}"
    );

    let raw = plugin
        .finalize_multisig_psbt(&signed1)
        .await
        .expect("finalize 2-of-2");
    let tx: Transaction = gullbur_bitcoin::consensus::deserialize(&raw).expect("raw tx decodes");
    assert_eq!(tx.input.len(), 1);
    let witness = tx.input[0].witness.to_vec();
    assert_eq!(witness.len(), 4, "[dummy, sig_0, sig_1, witness_script]");
    assert!(witness[0].is_empty());
    assert_eq!(witness[3], spec.witness_script);
    assert_eq!(tx.output.len(), 2);
    assert_eq!(tx.output[0].value.to_sat(), 50_000);
    assert_eq!(tx.output[1].value.to_sat(), 149_500);

    // Both signatures verify over the P2WSH BIP-143 digest and are placed in
    // witness-script pubkey order.
    let witness_script = ScriptBuf::from_bytes(spec.witness_script.clone());
    let digest = {
        let mut cache = SighashCache::new(&psbt.unsigned_tx);
        let hash = cache
            .segwit_signature_hash(
                0,
                &witness_script,
                Amount::from_sat(200_000),
                EcdsaSighashType::All,
            )
            .expect("p2wsh sighash");
        let d: [u8; 32] = *hash.as_ref();
        d
    };
    for (idx, pk) in spec.pubkeys.iter().enumerate() {
        let sig = &witness[1 + idx];
        assert_eq!(*sig.last().expect("sighash byte"), 0x01);
        assert!(
            gullbur_bitcoin::ecdsa::verify_digest_sec1(pk, &digest, &sig[..sig.len() - 1]),
            "witness signature {idx} must verify under sorted pubkey {idx}"
        );
    }

    let txid = plugin
        .broadcast_transaction(&raw, "bitcoin-regtest")
        .await
        .expect("broadcast finalized multisig tx");
    assert_eq!(txid.len(), 64);
    assert!(txid.chars().all(|c| c.is_ascii_hexdigit()));
    // SAFETY: single-test binary.
    unsafe { std::env::remove_var("GULLBUR_BTC_ESPLORA_OVERRIDE") };

    let entries = log.lock().expect("mock log lock");
    assert!(
        entries
            .iter()
            .any(|(line, _)| line.contains("/address/") && line.ends_with("/utxo")),
        "builder fetched multisig UTXOs from esplora: {:?}",
        entries.iter().map(|(l, _)| l).collect::<Vec<_>>()
    );
    assert!(
        entries
            .iter()
            .any(|(line, body)| line == "POST /tx" && *body == hex::encode(&raw)),
        "broadcast posted the finalized raw transaction"
    );
}
