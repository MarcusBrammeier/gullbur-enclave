//! E6a: the BTC send path end to end — build → sign → finalize → broadcast — against a
//! mocked Esplora node (a local HTTP server on 127.0.0.1, injected with
//! GULLBUR_ESPLORA_OVERRIDE). Asserts acceptance, the fee and the change output.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use crypto_core::signer_handle::{KeyPath, LocalSigner, SignerHandle};
use plugin_btc::BtcPlugin;
use wallet_plugin::{TxRequest, WalletPlugin};

fn spawn_esplora_mock(utxos_json: String) -> (String, Arc<Mutex<Vec<(String, String)>>>) {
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
            // read the headers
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
async fn btc_send_path_build_sign_finalize_broadcast_against_mock_node() {
    let signer = LocalSigner::new(vec![0x22u8; 64]);
    let pk = signer.derive_public(&KeyPath::bip84(1, 0)).await.unwrap();
    let pk2 = signer.derive_public(&KeyPath::bip84(1, 1)).await.unwrap();
    let cpk =
        gullbur_bitcoin::CompressedPublicKey(gullbur_bitcoin::PublicKey::from_slice(&pk).unwrap());
    let cpk2 =
        gullbur_bitcoin::CompressedPublicKey(gullbur_bitcoin::PublicKey::from_slice(&pk2).unwrap());
    let from =
        gullbur_bitcoin::Address::p2wpkh(&cpk, gullbur_bitcoin::Network::Testnet4).to_string();
    let to =
        gullbur_bitcoin::Address::p2wpkh(&cpk2, gullbur_bitcoin::Network::Testnet4).to_string();

    let txid_hex = "11".repeat(32);
    let utxos_json = format!(r#"[{{"txid":"{txid_hex}","vout":1,"value":200000}}]"#);
    let (base, log) = spawn_esplora_mock(utxos_json);
    // SAFETY: this integration-test binary has a single test; no other test reads the env.
    unsafe { std::env::set_var("GULLBUR_ESPLORA_OVERRIDE", &base) };

    let plugin = BtcPlugin::new(None);
    let request = TxRequest {
        from,
        to,
        amount: 50_000,
        fee_rate: Some(1.0),
        fee_level: None,
    };
    let psbt = plugin
        .build_transaction(&request, "bitcoin-testnet")
        .await
        .expect("build");
    let signed = plugin
        .sign_transaction_with(&psbt, &signer, 0, "bitcoin-testnet")
        .await
        .expect("sign");
    let raw = plugin
        .finalize_transaction(&signed, "bitcoin-testnet")
        .await
        .expect("finalize");
    let txid = plugin
        .broadcast_transaction(&raw, "bitcoin-testnet")
        .await
        .expect("broadcast");
    // SAFETY: single-test binary.
    unsafe { std::env::remove_var("GULLBUR_ESPLORA_OVERRIDE") };

    assert_eq!(
        txid.len(),
        64,
        "mock node accepts the tx and returns a txid"
    );
    let tx: gullbur_bitcoin::Transaction = gullbur_bitcoin::consensus::deserialize(&raw).unwrap();
    assert_eq!(tx.input.len(), 1);
    assert_eq!(tx.input[0].previous_output.vout, 1);
    assert_eq!(tx.input[0].witness.len(), 2, "P2WPKH witness [sig, pubkey]");
    assert_eq!(tx.output.len(), 2, "payment + change");
    assert_eq!(tx.output[0].value.to_sat(), 50_000);
    // vsize(1 in, 2 out) = 68 + 62 + 11 = 141 vB at 1 sat/vB → fee 141, change 149_859
    assert_eq!(tx.output[1].value.to_sat(), 149_859);
    assert_eq!(200_000 - 50_000 - 149_859, 141);

    let entries = log.lock().unwrap();
    assert!(
        entries.iter().any(|(line, _)| line.ends_with("/utxo")),
        "the builder fetched UTXOs from the node: {:?}",
        entries.iter().map(|(l, _)| l).collect::<Vec<_>>()
    );
    assert!(
        entries
            .iter()
            .any(|(line, body)| line == "POST /tx" && *body == hex::encode(&raw)),
        "broadcast posted the finalized raw transaction"
    );
}
