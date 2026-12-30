//! ERC-20 token flow against a mocked JSON-RPC endpoint.
//!
//! Covers `token_metadata`, `token_balance`, `build_token_transfer` and the
//! full build → sign → finalize → broadcast path, decoding the final raw
//! EIP-1559 transaction to check the recipient, value 0 and the
//! `transfer(address,uint256)` calldata selector + arguments. Also checks the
//! raw `eth_call` passthrough.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use crypto_core::signer_handle::LocalSigner;
use plugin_evm::EvmPlugin;
use wallet_plugin::WalletPlugin;

const TOKEN: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const FROM: &str = "0x1111111111111111111111111111111111111111";
const RECIPIENT: &str = "0x2222222222222222222222222222222222222222";
const OWNER: &str = "0x3333333333333333333333333333333333333333";
const OTHER_CONTRACT: &str = "0x4444444444444444444444444444444444444444";
const TX_HASH: &str = "0xabababababababababababababababababababababababababababababababab";
const BALANCE: u128 = 123_456_789;
const NONCE: u128 = 7;
const GAS_LIMIT: u128 = 40_000;
const GAS_PRICE: u128 = 1_000_000_000;

fn abi_uint(value: u128) -> String {
    format!("0x{value:064x}")
}

fn abi_string(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    out.extend_from_slice(&[0u8; 31]);
    out.push(32); // offset word
    out.extend_from_slice(&[0u8; 31]);
    out.push(bytes.len() as u8); // length word
    out.extend_from_slice(bytes);
    let pad = (32 - bytes.len() % 32) % 32;
    out.extend(std::iter::repeat_n(0u8, pad));
    format!("0x{}", hex::encode(out))
}

fn spawn_rpc_mock() -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
    let addr = listener.local_addr().expect("local addr");
    let log: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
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
            let req: serde_json::Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(_) => continue,
            };
            log2.lock().expect("log lock").push(req.clone());
            let method = req["method"].as_str().unwrap_or("");
            let id = req["id"].clone();
            let result: Result<serde_json::Value, String> = match method {
                "eth_call" => {
                    let params = &req["params"][0];
                    let to = params["to"].as_str().unwrap_or("");
                    let data = params["data"].as_str().unwrap_or("");
                    let selector = data.strip_prefix("0x").unwrap_or("").get(..8).unwrap_or("");
                    match selector {
                        "06fdde03" => Ok(serde_json::json!(abi_string("USD Coin"))),
                        "95d89b41" => Ok(serde_json::json!(abi_string("USDC"))),
                        "313ce567" => Ok(serde_json::json!(abi_uint(6))),
                        "70a08231" => Ok(serde_json::json!(abi_uint(BALANCE))),
                        _ if to == OTHER_CONTRACT => Ok(serde_json::json!("0xdeadbeef")),
                        _ => Err(format!("unexpected eth_call to {to} data {data}")),
                    }
                }
                "eth_getTransactionCount" => Ok(serde_json::json!(format!("0x{NONCE:x}"))),
                "eth_estimateGas" => Ok(serde_json::json!(format!("0x{GAS_LIMIT:x}"))),
                "eth_gasPrice" => Ok(serde_json::json!(format!("0x{GAS_PRICE:x}"))),
                "eth_chainId" => Ok(serde_json::json!("0x1")),
                "eth_getBlockByNumber" => Ok(serde_json::json!({
                    "baseFeePerGas": format!("0x{GAS_PRICE:x}"),
                })),
                "eth_maxPriorityFeePerGas" => Ok(serde_json::json!(format!("0x{GAS_PRICE:x}"))),
                "eth_sendRawTransaction" => Ok(serde_json::json!(TX_HASH)),
                other => Err(format!("unexpected method {other}")),
            };
            let resp = match result {
                Ok(result) => serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                Err(message) => serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": message },
                }),
            };
            let resp = resp.to_string();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    (format!("http://{addr}"), log)
}

// ── Minimal RLP decoding for the final signed transaction ─────────────────

fn rlp_item(data: &[u8]) -> (Vec<u8>, &[u8]) {
    let prefix = *data.first().expect("non-empty rlp");
    if prefix <= 0x7f {
        (vec![prefix], &data[1..])
    } else if prefix <= 0xb7 {
        let len = (prefix - 0x80) as usize;
        (data[1..1 + len].to_vec(), &data[1 + len..])
    } else if prefix <= 0xbf {
        let len_len = (prefix - 0xb7) as usize;
        let len = usize::from_str_radix(&hex::encode(&data[1..1 + len_len]), 16).expect("len hex");
        (
            data[1 + len_len..1 + len_len + len].to_vec(),
            &data[1 + len_len + len..],
        )
    } else if prefix <= 0xf7 {
        let len = (prefix - 0xc0) as usize;
        (data[..1 + len].to_vec(), &data[1 + len..])
    } else {
        let len_len = (prefix - 0xf7) as usize;
        let len = usize::from_str_radix(&hex::encode(&data[1..1 + len_len]), 16).expect("len hex");
        (
            data[..1 + len_len + len].to_vec(),
            &data[1 + len_len + len..],
        )
    }
}

fn rlp_list_fields(rlp: &[u8]) -> Vec<Vec<u8>> {
    let prefix = *rlp.first().expect("list prefix");
    let payload = if prefix <= 0xf7 {
        let len = (prefix - 0xc0) as usize;
        &rlp[1..1 + len]
    } else {
        let len_len = (prefix - 0xf7) as usize;
        let len = usize::from_str_radix(&hex::encode(&rlp[1..1 + len_len]), 16).expect("len hex");
        &rlp[1 + len_len..1 + len_len + len]
    };
    let mut fields = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let (item, next) = rlp_item(rest);
        fields.push(item);
        rest = next;
    }
    fields
}

fn u128_from_be(bytes: &[u8]) -> u128 {
    let mut buf = [0u8; 16];
    let start = 16usize.saturating_sub(bytes.len());
    buf[start..].copy_from_slice(&bytes[bytes.len().saturating_sub(16)..]);
    u128::from_be_bytes(buf)
}

#[tokio::test]
#[allow(unsafe_code)]
async fn token_metadata_balance_transfer_and_eth_call_against_mock_rpc() {
    let (base, log) = spawn_rpc_mock();
    // SAFETY: this integration-test binary contains a single test; no other
    // test reads or writes this environment variable.
    unsafe { std::env::set_var("GULLBUR_EVM_RPC_OVERRIDE", &base) };

    let plugin = EvmPlugin::new();

    // ── metadata ────────────────────────────────────────────────────────
    let meta = plugin
        .token_metadata(TOKEN, "ethereum")
        .await
        .expect("token metadata");
    assert_eq!(meta.name, "USD Coin");
    assert_eq!(meta.symbol, "USDC");
    assert_eq!(meta.decimals, 6);
    assert_eq!(meta.address, TOKEN);

    // ── balance ─────────────────────────────────────────────────────────
    let balance = plugin
        .token_balance(TOKEN, OWNER, "ethereum")
        .await
        .expect("token balance");
    assert_eq!(balance, BALANCE.to_string());

    // The balanceOf call must carry the owner as a left-padded address word.
    let balance_call = log
        .lock()
        .expect("log lock")
        .iter()
        .find(|r| {
            r["method"] == "eth_call"
                && r["params"][0]["data"]
                    .as_str()
                    .is_some_and(|d| d.starts_with("0x70a08231"))
        })
        .expect("balanceOf eth_call recorded")
        .clone();
    let data = balance_call["params"][0]["data"]
        .as_str()
        .expect("data string");
    let arg = hex::decode(data.strip_prefix("0x70a08231").expect("selector")).expect("arg hex");
    assert_eq!(arg.len(), 32);
    assert!(arg[..12].iter().all(|b| *b == 0));
    assert_eq!(
        hex::encode(&arg[12..]),
        OWNER.strip_prefix("0x").expect("0x").to_lowercase()
    );

    // ── build → sign → finalize → broadcast ─────────────────────────────
    let unsigned = plugin
        .build_token_transfer(TOKEN, FROM, RECIPIENT, "1000000", "ethereum")
        .await
        .expect("build token transfer");
    assert_eq!(unsigned[0], 0x02, "EIP-1559 envelope");

    let signer = LocalSigner::new(vec![42u8; 64]);
    let signed = plugin
        .sign_transaction_with(&unsigned, &signer, 0, "ethereum")
        .await
        .expect("sign token transfer");
    let raw = plugin
        .finalize_transaction(&signed, "ethereum")
        .await
        .expect("finalize token transfer");
    assert_eq!(raw, signed, "EVM finalize is a pass-through");

    let txid = plugin
        .broadcast_transaction(&raw, "ethereum")
        .await
        .expect("broadcast token transfer");
    assert_eq!(txid, TX_HASH);

    // Decode the final signed transaction and inspect every field.
    assert_eq!(raw[0], 0x02, "signed tx keeps the type-2 prefix");
    let fields = rlp_list_fields(&raw[1..]);
    assert_eq!(fields.len(), 12, "9 payload fields + y_parity + r + s");
    assert_eq!(u128_from_be(&fields[0]), 1, "chain id");
    assert_eq!(u128_from_be(&fields[1]), NONCE, "nonce");
    assert_eq!(
        u128_from_be(&fields[2]),
        GAS_PRICE,
        "max priority fee is tip only"
    );
    assert_eq!(
        u128_from_be(&fields[3]),
        GAS_PRICE * 3,
        "max fee = 2 × base_fee + priority"
    );
    assert_eq!(u128_from_be(&fields[4]), GAS_LIMIT, "gas limit");
    assert_eq!(
        hex::encode(&fields[5]),
        TOKEN.strip_prefix("0x").expect("0x").to_lowercase(),
        "recipient is the token contract"
    );
    assert_eq!(u128_from_be(&fields[6]), 0, "token transfer value is zero");

    let calldata = &fields[7];
    assert_eq!(calldata.len(), 68, "4-byte selector + two 32-byte words");
    assert_eq!(
        &calldata[..4],
        &[0xa9, 0x05, 0x9c, 0xbb],
        "transfer selector"
    );
    assert!(calldata[4..16].iter().all(|b| *b == 0));
    assert_eq!(
        hex::encode(&calldata[16..36]),
        RECIPIENT.strip_prefix("0x").expect("0x").to_lowercase(),
        "transfer(address) argument"
    );
    assert!(calldata[36..60].iter().all(|b| *b == 0));
    assert_eq!(
        u128_from_be(&calldata[52..68]),
        1_000_000,
        "transfer amount"
    );

    // ── eth_call passthrough ────────────────────────────────────────────
    let result = plugin
        .eth_call(OTHER_CONTRACT, "0x1234", "ethereum")
        .await
        .expect("eth_call");
    assert_eq!(result, "0xdeadbeef");

    // ── invalid token address is rejected before RPC ────────────────────
    assert!(
        plugin
            .token_metadata("0xnot-an-address", "ethereum")
            .await
            .is_err()
    );
}
