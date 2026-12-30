//! In-process settlement: build and sign an EIP-1559
//! `transferWithAuthorization` transaction with k256 and broadcast it over
//! JSON-RPC, then poll for a successful receipt.
//!
//! This is the "self-facilitator" path: the payee (or a relayer key it
//! controls) submits the EIP-3009 authorization on-chain and pays gas. The
//! facilitator key never holds user funds; it only sends the token call whose
//! signature it cannot forge or alter.

use std::time::Duration;

use k256::SecretKey;
use serde_json::{Value, json};

use crate::eip712::{parse_nonce_hex, parse_u256_decimal};
use crate::error::X402Error;
use crate::eth_tx::Eip1559Tx;
use crate::sig::{format_address, parse_address, signing_key_address};
use crate::types::Authorization;

/// Canonical EIP-3009 function signature for `transferWithAuthorization`.
pub const TRANSFER_WITH_AUTHORIZATION_SIGNATURE: &str = "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)";

/// 4-byte selector for `transferWithAuthorization` (`0xe3ee160e`), computed
/// with our own keccak in [`transfer_with_authorization_selector`] and pinned
/// by a KAT test.
pub const TRANSFER_WITH_AUTHORIZATION_SELECTOR: [u8; 4] = [0xe3, 0xee, 0x16, 0x0e];

/// Gas limit used for the settlement transaction (EIP-3009 transfers are
/// typically ~65k gas; the headroom absorbs cold-balance and event costs).
pub const TRANSFER_GAS_LIMIT: u64 = 120_000;

/// Default cap on the priority fee (1 gwei).
pub const MAX_PRIORITY_FEE_WEI: u128 = 1_000_000_000;

/// Default receipt polling timeout in seconds.
pub const DEFAULT_RECEIPT_TIMEOUT_SECS: u64 = 120;

/// Compute the `transferWithAuthorization` selector with our keccak.
pub fn transfer_with_authorization_selector() -> [u8; 4] {
    let hash = crypto_core::keccak256(TRANSFER_WITH_AUTHORIZATION_SIGNATURE.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

/// ABI-encode `transferWithAuthorization(from,to,value,validAfter,validBefore,
/// nonce,v,r,s)`: selector + 9 32-byte words.
pub fn encode_transfer_with_authorization_calldata(
    auth: &Authorization,
    signature: &[u8; 65],
) -> Result<Vec<u8>, X402Error> {
    let selector = transfer_with_authorization_selector();
    debug_assert_eq!(selector, TRANSFER_WITH_AUTHORIZATION_SELECTOR);
    let v = signature[64];
    if v != 27 && v != 28 {
        return Err(X402Error::InvalidSignature(format!(
            "invalid EIP-3009 v value {v} (expected 27 or 28)"
        )));
    }
    let from = parse_address(&auth.from)?;
    let to = parse_address(&auth.to)?;
    let value = parse_u256_decimal(&auth.value)?;
    let valid_after = parse_u256_decimal(&auth.valid_after)?;
    let valid_before = parse_u256_decimal(&auth.valid_before)?;
    let nonce = parse_nonce_hex(&auth.nonce)?;

    let mut out = Vec::with_capacity(4 + 9 * 32);
    out.extend_from_slice(&selector);
    out.extend_from_slice(&address_word(&from));
    out.extend_from_slice(&address_word(&to));
    out.extend_from_slice(&value);
    out.extend_from_slice(&valid_after);
    out.extend_from_slice(&valid_before);
    out.extend_from_slice(&nonce);
    let mut v_word = [0u8; 32];
    v_word[31] = v;
    out.extend_from_slice(&v_word);
    out.extend_from_slice(&signature[..32]);
    out.extend_from_slice(&signature[32..64]);
    Ok(out)
}

fn address_word(address: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address);
    word
}

/// Result of a confirmed settlement transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// Transaction hash (`0x` + 64 hex).
    pub transaction_hash: String,
    /// Block number, when the receipt carried one.
    pub block_number: Option<u64>,
    /// Always `true` (a `0x0` status is returned as an error).
    pub status: bool,
}

/// Sign and broadcast `transferWithAuthorization` for `auth`/`sig` using
/// `facilitator_key`, then wait for a receipt with status `0x1`.
///
/// Before broadcasting, the call is simulated with `eth_call` and the
/// facilitator's ETH balance is checked against the maximum gas cost — a
/// reverting authorization or an underfunded key is refused without spending
/// gas.
///
/// JSON-RPC calls: `eth_chainId` (must equal `chain_id`), `eth_call`,
/// `eth_getBalance`, `eth_getTransactionCount`, `eth_gasPrice`,
/// `eth_sendRawTransaction`, `eth_getTransactionReceipt` (polled). Returns
/// the transaction hash.
pub async fn settle_transfer_with_authorization(
    rpc_url: &str,
    chain_id: u64,
    usdc_address: &str,
    facilitator_key: &SecretKey,
    auth: &Authorization,
    signature: &[u8; 65],
) -> Result<String, X402Error> {
    settle_transfer_with_authorization_with_proxy(
        rpc_url,
        chain_id,
        usdc_address,
        facilitator_key,
        auth,
        signature,
        None,
    )
    .await
}

/// Like [`settle_transfer_with_authorization`], but routes the JSON-RPC
/// client through `proxy` when present (normalised to `socks5h://` for
/// remote DNS).
#[allow(clippy::too_many_arguments)]
pub async fn settle_transfer_with_authorization_with_proxy(
    rpc_url: &str,
    chain_id: u64,
    usdc_address: &str,
    facilitator_key: &SecretKey,
    auth: &Authorization,
    signature: &[u8; 65],
    proxy: Option<&str>,
) -> Result<String, X402Error> {
    let client = crate::http::build_client_builder(Duration::from_secs(30), proxy)?
        .build()
        .map_err(|e| X402Error::Http(e.to_string()))?;
    settle_with_client(
        &client,
        rpc_url,
        chain_id,
        usdc_address,
        facilitator_key,
        auth,
        signature,
        Duration::from_secs(DEFAULT_RECEIPT_TIMEOUT_SECS),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn settle_with_client(
    client: &reqwest::Client,
    rpc_url: &str,
    chain_id: u64,
    usdc_address: &str,
    facilitator_key: &SecretKey,
    auth: &Authorization,
    signature: &[u8; 65],
    receipt_timeout: Duration,
) -> Result<String, X402Error> {
    let calldata = encode_transfer_with_authorization_calldata(auth, signature)?;
    let usdc = parse_address(usdc_address)?;

    let signing_key = k256::ecdsa::SigningKey::from(facilitator_key);
    let from = format_address(&signing_key_address(&signing_key));

    let chain_value = rpc_call(client, rpc_url, "eth_chainId", json!([])).await?;
    let actual_chain = parse_hex_u64_value(&chain_value, "eth_chainId")?;
    if actual_chain != chain_id {
        return Err(X402Error::ChainIdMismatch {
            expected: chain_id,
            actual: actual_chain,
        });
    }

    // Pre-broadcast simulation: eth_call the exact transferWithAuthorization
    // calldata from the facilitator address. A revert (expired/used nonce,
    // bad signature, insufficient token balance, paused token) is refused
    // here, before any transaction is signed or broadcast — no gas drain.
    let calldata_hex = format!("0x{}", hex::encode(&calldata));
    let simulation = rpc_call(
        client,
        rpc_url,
        "eth_call",
        json!([
            {
                "from": from,
                "to": format_address(&usdc),
                "data": calldata_hex,
            },
            "latest"
        ]),
    )
    .await;
    match simulation {
        Ok(result) if !result.is_null() => {}
        Ok(_) => {
            return Err(X402Error::SimulationFailed(
                "eth_call returned null (no simulation result)".into(),
            ));
        }
        Err(error) => {
            return Err(X402Error::SimulationFailed(format!(
                "transferWithAuthorization simulation reverted: {error}"
            )));
        }
    }

    let gas_price_value = rpc_call(client, rpc_url, "eth_gasPrice", json!([])).await?;
    let gas_price = parse_hex_u128_value(&gas_price_value, "eth_gasPrice")?;
    let max_priority_fee_per_gas = gas_price.clamp(1, MAX_PRIORITY_FEE_WEI);
    let max_fee_per_gas = gas_price
        .saturating_mul(12)
        .saturating_div(10)
        .max(max_priority_fee_per_gas);

    // Balance check: the facilitator key must be able to pay the maximum gas
    // cost of the settlement transaction.
    let max_gas_cost = max_fee_per_gas.saturating_mul(u128::from(TRANSFER_GAS_LIMIT));
    let balance_value =
        rpc_call(client, rpc_url, "eth_getBalance", json!([from, "latest"])).await?;
    let balance = parse_hex_u128_value(&balance_value, "eth_getBalance")?;
    if balance < max_gas_cost {
        return Err(X402Error::SimulationFailed(format!(
            "facilitator balance {balance} wei is below max settlement gas cost {max_gas_cost} wei"
        )));
    }

    let nonce_value = rpc_call(
        client,
        rpc_url,
        "eth_getTransactionCount",
        json!([from, "pending"]),
    )
    .await?;
    let nonce = parse_hex_u64_value(&nonce_value, "eth_getTransactionCount")?;

    let tx = Eip1559Tx {
        chain_id,
        nonce,
        max_priority_fee_per_gas,
        max_fee_per_gas,
        gas_limit: TRANSFER_GAS_LIMIT,
        to: usdc,
        value: 0,
        data: calldata,
    };
    let raw = tx.sign(facilitator_key)?;
    let raw_hex = format!("0x{}", hex::encode(&raw));

    let hash_value = rpc_call(client, rpc_url, "eth_sendRawTransaction", json!([raw_hex])).await?;
    let tx_hash = extract_tx_hash(&hash_value)?;

    verify_receipt(client, rpc_url, &tx_hash, receipt_timeout).await?;
    Ok(tx_hash)
}

/// Poll `eth_getTransactionReceipt` until the transaction is mined. Returns
/// [`X402Error::TransactionFailed`] for status `0x0`, or
/// [`X402Error::SettlementTimeout`] if no receipt arrives within `timeout`
/// (the broadcast may still be pending — the tx hash is in the error).
pub async fn verify_receipt(
    client: &reqwest::Client,
    rpc_url: &str,
    tx_hash: &str,
    timeout: Duration,
) -> Result<Receipt, X402Error> {
    verify_receipt_with_interval(client, rpc_url, tx_hash, timeout, Duration::from_secs(2)).await
}

async fn verify_receipt_with_interval(
    client: &reqwest::Client,
    rpc_url: &str,
    tx_hash: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<Receipt, X402Error> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let result = rpc_call(
            client,
            rpc_url,
            "eth_getTransactionReceipt",
            json!([tx_hash]),
        )
        .await?;
        if !result.is_null() {
            let status_value = result
                .get("status")
                .cloned()
                .unwrap_or_else(|| Value::String("0x0".into()));
            let status = parse_hex_u64_value(&status_value, "receipt.status")?;
            if status != 1 {
                return Err(X402Error::TransactionFailed(tx_hash.to_string()));
            }
            let block_number = result
                .get("blockNumber")
                .and_then(Value::as_str)
                .and_then(|value| parse_hex_u64_str(value).ok());
            return Ok(Receipt {
                transaction_hash: tx_hash.to_string(),
                block_number,
                status: true,
            });
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(X402Error::SettlementTimeout(tx_hash.to_string()));
        }
        tokio::time::sleep(poll_interval).await;
    }
}

async fn rpc_call(
    client: &reqwest::Client,
    rpc_url: &str,
    method: &str,
    params: Value,
) -> Result<Value, X402Error> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let response = client
        .post(rpc_url)
        .json(&body)
        .send()
        .await
        .map_err(|e| X402Error::Http(format!("RPC {method}: {e}")))?;
    let status = response.status();
    let text = crate::http::read_body_string(response, crate::http::MAX_RESPONSE_BODY_BYTES)
        .await
        .map_err(|e| X402Error::Http(format!("RPC {method}: {e}")))?;
    if !status.is_success() {
        return Err(X402Error::Rpc(format!(
            "{method}: HTTP {status}: {}",
            text.chars().take(200).collect::<String>()
        )));
    }
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| X402Error::Rpc(format!("{method}: invalid JSON response: {e}")))?;
    if let Some(error) = value.get("error")
        && !error.is_null()
    {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        return Err(X402Error::Rpc(format!("{method}: {message}")));
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| X402Error::Rpc(format!("{method}: response has no result")))
}

fn parse_hex_u64_value(value: &Value, context: &str) -> Result<u64, X402Error> {
    let text = value
        .as_str()
        .ok_or_else(|| X402Error::Rpc(format!("{context}: expected a hex string, got {value}")))?;
    parse_hex_u64_str(text).map_err(|e| X402Error::Rpc(format!("{context}: {e}")))
}

fn parse_hex_u128_value(value: &Value, context: &str) -> Result<u128, X402Error> {
    let text = value
        .as_str()
        .ok_or_else(|| X402Error::Rpc(format!("{context}: expected a hex string, got {value}")))?;
    let hex_part = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u128::from_str_radix(hex_part, 16)
        .map_err(|e| X402Error::Rpc(format!("{context}: invalid hex quantity {text:?}: {e}")))
}

fn parse_hex_u64_str(text: &str) -> Result<u64, String> {
    let hex_part = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u64::from_str_radix(hex_part, 16).map_err(|e| format!("invalid hex quantity {text:?}: {e}"))
}

fn extract_tx_hash(value: &Value) -> Result<String, X402Error> {
    let hash = value
        .as_str()
        .ok_or_else(|| X402Error::Rpc(format!("eth_sendRawTransaction: {value}")))?;
    let hex_part = hash.strip_prefix("0x").unwrap_or("");
    if hex_part.len() != 64 || !hex_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(X402Error::Rpc(format!(
            "eth_sendRawTransaction returned an invalid tx hash: {hash:?}"
        )));
    }
    Ok(hash.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::routing::post;
    use axum::{Json, Router};

    use super::*;
    use crate::eip712::{DomainInfo, USDC_BASE_SEPOLIA, authorization_digest, u256_from_u64};
    use crate::eth_tx::{rlp_decode_bytes, rlp_decode_uint, rlp_encode_list, rlp_split_list};
    use crate::sig::{recover_address, sign_digest_bytes, signing_key_address};
    use crate::test_util::{
        SAMPLE_NONCE, SAMPLE_PAY_TO, other_signing_key, other_signing_key_address_string,
        signing_key,
    };
    use crate::types::Authorization;

    fn facilitator_secret() -> SecretKey {
        let bytes = hex::decode(crate::test_util::TEST_PRIVATE_KEY).expect("facilitator key hex");
        SecretKey::from_slice(&bytes).expect("facilitator secret")
    }

    fn sample_settlement_auth_and_sig() -> (Authorization, [u8; 65]) {
        let auth = Authorization {
            from: other_signing_key_address_string(),
            to: SAMPLE_PAY_TO.to_string(),
            value: "10000".to_string(),
            valid_after: "1740672100".to_string(),
            valid_before: "1740672700".to_string(),
            nonce: SAMPLE_NONCE.to_string(),
        };
        let domain = DomainInfo::usdc_base_sepolia();
        let digest = authorization_digest(&domain, &auth).expect("digest");
        let sig = sign_digest_bytes(&other_signing_key(), &digest).expect("sign");
        (auth, sig)
    }

    #[test]
    fn selector_kat_is_e3ee160e() {
        assert_eq!(
            transfer_with_authorization_selector(),
            [0xe3, 0xee, 0x16, 0x0e]
        );
        assert_eq!(
            TRANSFER_WITH_AUTHORIZATION_SELECTOR,
            [0xe3, 0xee, 0x16, 0x0e]
        );
        let hash = crypto_core::keccak256(TRANSFER_WITH_AUTHORIZATION_SIGNATURE.as_bytes());
        assert_eq!(&hash[..4], &[0xe3, 0xee, 0x16, 0x0e]);
    }

    #[test]
    fn calldata_has_selector_and_nine_words() {
        let (auth, sig) = sample_settlement_auth_and_sig();
        let calldata = encode_transfer_with_authorization_calldata(&auth, &sig).expect("calldata");
        assert_eq!(calldata.len(), 4 + 9 * 32);
        assert_eq!(&calldata[..4], &TRANSFER_WITH_AUTHORIZATION_SELECTOR);
        // word 0: from
        let from = parse_address(&auth.from).expect("from");
        assert_eq!(&calldata[4 + 12..4 + 32], &from);
        // word 1: to
        let to = parse_address(&auth.to).expect("to");
        assert_eq!(&calldata[36 + 12..36 + 32], &to);
        // word 2: value 10000
        assert_eq!(&calldata[68..100], &u256_from_u64(10_000));
        // word 3/4: validAfter/validBefore
        assert_eq!(&calldata[100..132], &u256_from_u64(1_740_672_100));
        assert_eq!(&calldata[132..164], &u256_from_u64(1_740_672_700));
        // word 5: nonce
        assert_eq!(
            &calldata[164..196],
            &parse_nonce_hex(SAMPLE_NONCE).expect("nonce")
        );
        // word 6: v (27/28)
        assert_eq!(calldata[196 + 31], sig[64]);
        assert!(calldata[196..196 + 31].iter().all(|b| *b == 0));
        // word 7/8: r/s
        assert_eq!(&calldata[228..260], &sig[..32]);
        assert_eq!(&calldata[260..292], &sig[32..64]);

        // Bad v is rejected.
        let mut bad_sig = sig;
        bad_sig[64] = 0;
        assert!(matches!(
            encode_transfer_with_authorization_calldata(&auth, &bad_sig),
            Err(X402Error::InvalidSignature(_))
        ));
    }

    #[derive(Clone)]
    struct MockRpcState {
        chain_id: u64,
        receipt_status: Option<&'static str>,
        calls: Arc<Mutex<Vec<(String, Value)>>>,
        simulate_revert: bool,
        balance: &'static str,
    }

    async fn mock_rpc_handler(
        State(state): State<MockRpcState>,
        Json(request): Json<Value>,
    ) -> Json<Value> {
        let method = request["method"].as_str().unwrap_or("").to_string();
        let params = request["params"].clone();
        state
            .calls
            .lock()
            .expect("mock rpc lock")
            .push((method.clone(), params.clone()));
        if method == "eth_call" && state.simulate_revert {
            return Json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": {"code": 3, "message": "execution reverted"}
            }));
        }
        let result = match method.as_str() {
            "eth_chainId" => json!(format!("0x{:x}", state.chain_id)),
            "eth_call" => json!("0x"),
            "eth_getBalance" => json!(state.balance),
            "eth_getTransactionCount" => json!("0x7"),
            "eth_gasPrice" => json!("0x3b9aca00"),
            "eth_sendRawTransaction" => {
                let raw_hex = params[0].as_str().unwrap_or("");
                let raw = hex::decode(raw_hex.trim_start_matches("0x")).expect("raw tx hex");
                json!(format!("0x{}", hex::encode(crypto_core::keccak256(&raw))))
            }
            "eth_getTransactionReceipt" => match state.receipt_status {
                Some(status) => {
                    let hash = params[0].as_str().unwrap_or("");
                    json!({
                        "transactionHash": hash,
                        "status": status,
                        "blockNumber": "0x2a"
                    })
                }
                None => Value::Null,
            },
            _ => Value::Null,
        };
        Json(json!({"jsonrpc": "2.0", "id": 1, "result": result}))
    }

    async fn spawn_mock_rpc(
        chain_id: u64,
        receipt_status: Option<&'static str>,
    ) -> (String, Arc<Mutex<Vec<(String, Value)>>>) {
        spawn_mock_rpc_custom(chain_id, receipt_status, false, "0xde0b6b3a7640000").await
    }

    async fn spawn_mock_rpc_custom(
        chain_id: u64,
        receipt_status: Option<&'static str>,
        simulate_revert: bool,
        balance: &'static str,
    ) -> (String, Arc<Mutex<Vec<(String, Value)>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let state = MockRpcState {
            chain_id,
            receipt_status,
            calls: calls.clone(),
            simulate_revert,
            balance,
        };
        let app = Router::new()
            .route("/", post(mock_rpc_handler))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock rpc");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}/"), calls)
    }

    #[tokio::test]
    async fn settle_signs_and_broadcasts_valid_eip1559_tx() {
        let (rpc_url, calls) = spawn_mock_rpc(84532, Some("0x1")).await;
        let (auth, sig) = sample_settlement_auth_and_sig();
        let secret = facilitator_secret();

        let tx_hash = settle_transfer_with_authorization(
            &rpc_url,
            84532,
            USDC_BASE_SEPOLIA,
            &secret,
            &auth,
            &sig,
        )
        .await
        .expect("settle");

        let calls_snapshot = calls.lock().expect("calls lock").clone();
        let methods: Vec<&str> = calls_snapshot.iter().map(|(m, _)| m.as_str()).collect();
        assert!(methods.contains(&"eth_chainId"));
        assert!(
            methods.contains(&"eth_call"),
            "must simulate before broadcast"
        );
        assert!(methods.contains(&"eth_getBalance"));
        assert!(methods.contains(&"eth_getTransactionCount"));
        assert!(methods.contains(&"eth_gasPrice"));
        assert!(methods.contains(&"eth_sendRawTransaction"));
        assert!(methods.contains(&"eth_getTransactionReceipt"));
        let call_index = methods.iter().position(|m| *m == "eth_call");
        let send_index = methods.iter().position(|m| *m == "eth_sendRawTransaction");
        assert!(
            call_index < send_index,
            "eth_call simulation must happen before eth_sendRawTransaction"
        );

        let raw_hex = calls_snapshot
            .iter()
            .find(|(method, _)| method == "eth_sendRawTransaction")
            .and_then(|(_, params)| params[0].as_str())
            .expect("broadcast raw tx");
        let raw = hex::decode(raw_hex.trim_start_matches("0x")).expect("raw hex");
        assert_eq!(
            format!("0x{}", hex::encode(crypto_core::keccak256(&raw))),
            tx_hash
        );
        assert_eq!(raw[0], 0x02, "EIP-1559 type prefix");

        // Decode and sanity-check every signed field.
        let items = rlp_split_list(&raw[1..]).expect("signed tx RLP");
        assert_eq!(items.len(), 12);
        assert_eq!(rlp_decode_uint(&items[0]).expect("chain id"), 84532);
        assert_eq!(rlp_decode_uint(&items[1]).expect("nonce"), 7);
        assert_eq!(
            rlp_decode_uint(&items[2]).expect("priority fee"),
            MAX_PRIORITY_FEE_WEI
        );
        assert_eq!(
            rlp_decode_uint(&items[3]).expect("max fee"),
            MAX_PRIORITY_FEE_WEI * 12 / 10
        );
        assert_eq!(
            rlp_decode_uint(&items[4]).expect("gas limit"),
            TRANSFER_GAS_LIMIT as u128
        );
        assert_eq!(
            rlp_decode_bytes(&items[5]).expect("to"),
            parse_address(USDC_BASE_SEPOLIA).expect("usdc")
        );
        assert_eq!(rlp_decode_uint(&items[6]).expect("value"), 0);
        let expected_calldata =
            encode_transfer_with_authorization_calldata(&auth, &sig).expect("calldata");
        assert_eq!(
            rlp_decode_bytes(&items[7]).expect("data"),
            expected_calldata
        );
        assert_eq!(items[8], vec![0xc0], "empty access list");
        let y_parity = rlp_decode_uint(&items[9]).expect("y parity") as u8;
        assert!(y_parity <= 1);
        let r = pad_left(&rlp_decode_bytes(&items[10]).expect("r"), 32);
        let s = pad_left(&rlp_decode_bytes(&items[11]).expect("s"), 32);

        // Recompute the signing hash from the decoded first 9 fields and
        // recover the facilitator address from (r, s, y_parity).
        let mut unsigned = vec![0x02u8];
        unsigned.extend_from_slice(&rlp_encode_list(&items[..9]));
        let signing_hash = crypto_core::keccak256(&unsigned);
        let mut recovered_sig = [0u8; 65];
        recovered_sig[..32].copy_from_slice(&r);
        recovered_sig[32..64].copy_from_slice(&s);
        recovered_sig[64] = 27 + y_parity;
        assert_eq!(
            recover_address(&signing_hash, &recovered_sig).expect("recover"),
            signing_key_address(&signing_key()),
            "tx must be signed by the facilitator key"
        );
        assert_ne!(
            signing_key_address(&signing_key()),
            parse_address(&other_signing_key_address_string()).expect("payer")
        );
    }

    #[tokio::test]
    async fn settle_errors_on_chain_id_mismatch_before_broadcast() {
        let (rpc_url, calls) = spawn_mock_rpc(84532, Some("0x1")).await;
        let (auth, sig) = sample_settlement_auth_and_sig();
        let err = settle_with_client(
            &reqwest::Client::new(),
            &rpc_url,
            8453,
            USDC_BASE_SEPOLIA,
            &facilitator_secret(),
            &auth,
            &sig,
            Duration::from_secs(5),
        )
        .await
        .expect_err("chain mismatch");
        assert_eq!(
            err,
            X402Error::ChainIdMismatch {
                expected: 8453,
                actual: 84532
            }
        );
        let calls_snapshot = calls.lock().expect("calls lock").clone();
        assert!(
            calls_snapshot
                .iter()
                .all(|(method, _)| method != "eth_sendRawTransaction"),
            "must not broadcast on chain mismatch"
        );
    }

    #[tokio::test]
    async fn settle_refuses_reverting_simulation_without_broadcast() {
        let (rpc_url, calls) =
            spawn_mock_rpc_custom(84532, Some("0x1"), true, "0xde0b6b3a7640000").await;
        let (auth, sig) = sample_settlement_auth_and_sig();
        let err = settle_transfer_with_authorization(
            &rpc_url,
            84532,
            USDC_BASE_SEPOLIA,
            &facilitator_secret(),
            &auth,
            &sig,
        )
        .await
        .expect_err("reverting simulation must be refused");
        assert!(
            matches!(err, X402Error::SimulationFailed(_)),
            "expected SimulationFailed, got {err:?}"
        );
        let calls_snapshot = calls.lock().expect("calls lock").clone();
        assert!(
            calls_snapshot
                .iter()
                .all(|(method, _)| method != "eth_sendRawTransaction"),
            "must not broadcast when simulation reverts"
        );
        assert!(
            calls_snapshot
                .iter()
                .all(|(method, _)| method != "eth_getTransactionCount"),
            "simulation failure should abort before nonce fetch/signing"
        );
    }

    #[tokio::test]
    async fn settle_refuses_underfunded_facilitator_without_broadcast() {
        let (rpc_url, calls) = spawn_mock_rpc_custom(84532, Some("0x1"), false, "0x0").await;
        let (auth, sig) = sample_settlement_auth_and_sig();
        let err = settle_transfer_with_authorization(
            &rpc_url,
            84532,
            USDC_BASE_SEPOLIA,
            &facilitator_secret(),
            &auth,
            &sig,
        )
        .await
        .expect_err("zero balance must be refused");
        assert!(
            matches!(err, X402Error::SimulationFailed(ref message) if message.contains("balance")),
            "expected balance SimulationFailed, got {err:?}"
        );
        let calls_snapshot = calls.lock().expect("calls lock").clone();
        assert!(
            calls_snapshot
                .iter()
                .all(|(method, _)| method != "eth_sendRawTransaction"),
            "must not broadcast when facilitator cannot pay gas"
        );
    }

    #[tokio::test]
    async fn settle_errors_when_receipt_status_is_zero() {
        let (rpc_url, _calls) = spawn_mock_rpc(84532, Some("0x0")).await;
        let (auth, sig) = sample_settlement_auth_and_sig();
        let err = settle_transfer_with_authorization(
            &rpc_url,
            84532,
            USDC_BASE_SEPOLIA,
            &facilitator_secret(),
            &auth,
            &sig,
        )
        .await
        .expect_err("reverted");
        assert!(matches!(err, X402Error::TransactionFailed(_)), "{err:?}");
    }

    #[tokio::test]
    async fn receipt_poll_times_out_without_a_receipt() {
        let (rpc_url, _calls) = spawn_mock_rpc(84532, None).await;
        let client = reqwest::Client::new();
        let hash = format!("0x{}", "ab".repeat(32));
        let err = verify_receipt_with_interval(
            &client,
            &rpc_url,
            &hash,
            Duration::from_millis(50),
            Duration::from_millis(5),
        )
        .await
        .expect_err("timeout");
        assert_eq!(err, X402Error::SettlementTimeout(hash));
    }

    #[tokio::test]
    async fn receipt_parses_block_number() {
        let (rpc_url, _calls) = spawn_mock_rpc(84532, Some("0x1")).await;
        let client = reqwest::Client::new();
        let hash = format!("0x{}", "cd".repeat(32));
        let receipt = verify_receipt(&client, &rpc_url, &hash, Duration::from_secs(5))
            .await
            .expect("receipt");
        assert_eq!(receipt.transaction_hash, hash);
        assert_eq!(receipt.block_number, Some(0x2a));
        assert!(receipt.status);
    }

    fn pad_left(input: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let start = len.saturating_sub(input.len());
        out[start..].copy_from_slice(input);
        out
    }
}
