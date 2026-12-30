//! dApp → vault method router.
//!
//! Translates Ethereum JSON-RPC methods (eth_*, personal_sign) into
//! vault-core IPC method calls. Enforces the security invariant that
//! state-changing methods (eth_sendTransaction, personal_sign) always
//! require explicit user approval before execution.

use serde_json::{Map, Value, json};

/// Default EVM network when a dApp supplies positional JSON-RPC params
/// (EIP-1193 dApps assume Ethereum mainnet / `0x1`).
const DEFAULT_EVM_NETWORK: &str = "ethereum";

/// Routing result: the vault method to call + approval metadata.
pub struct RoutedRequest {
    /// The vault IPC method name (e.g., "vault.create_account")
    pub vault_method: String,
    /// Parameters to pass to the vault method
    pub params: Value,
    /// Whether this request requires explicit user approval before execution
    pub requires_approval: bool,
    /// Human-readable description for the approval prompt
    pub approval_description: Option<String>,
}

fn ensure_network(mut object: Map<String, Value>) -> Value {
    object
        .entry("network".to_string())
        .or_insert_with(|| json!(DEFAULT_EVM_NETWORK));
    Value::Object(object)
}

fn object_from_params(params: Value) -> Map<String, Value> {
    match params {
        Value::Object(map) => map,
        Value::Array(mut items) => items
            .drain(..)
            .find_map(|item| item.as_object().cloned())
            .unwrap_or_default(),
        _ => Map::new(),
    }
}

/// Convert JSON-RPC positional array params (what EIP-1193 dApps send) into
/// the named-object params the vault handlers expect, and fill the defaults
/// `vault.create_account` / the EVM network handlers require.
pub fn normalize_params(method: &str, params: Value) -> Value {
    match method {
        "eth_accounts" => match params {
            // vault.status ignores params; always hand it an object, never a
            // positional array.
            other => Value::Object(object_from_params(other)),
        },
        "eth_requestAccounts" => {
            let mut object = object_from_params(params);
            object
                .entry("network".to_string())
                .or_insert_with(|| json!(DEFAULT_EVM_NETWORK));
            object
                .entry("index".to_string())
                .or_insert_with(|| json!(0));
            Value::Object(object)
        }
        "eth_getBalance" => {
            let object = match params {
                Value::Object(map) => map,
                Value::Array(items) => {
                    let mut map = Map::new();
                    if let Some(Value::String(address)) = items.first() {
                        map.insert("address".to_string(), Value::String(address.clone()));
                    }
                    if let Some(Value::String(block)) = items.get(1) {
                        map.insert("block".to_string(), Value::String(block.clone()));
                    }
                    map
                }
                _ => Map::new(),
            };
            ensure_network(object)
        }
        "eth_estimateGas" | "eth_sendTransaction" => {
            let object = match params {
                Value::Object(map) => map,
                Value::Array(mut items) => match items.first_mut().map(Value::take) {
                    Some(Value::Object(map)) => map,
                    Some(other) => {
                        let mut map = Map::new();
                        map.insert("value".to_string(), other);
                        map
                    }
                    None => Map::new(),
                },
                _ => Map::new(),
            };
            ensure_network(object)
        }
        "personal_sign" => {
            let object = match params {
                Value::Object(map) => map,
                Value::Array(items) => {
                    let mut map = Map::new();
                    if let Some(data) = items.first() {
                        map.insert("data".to_string(), data.clone());
                    }
                    if let Some(address) = items.get(1) {
                        map.insert("address".to_string(), address.clone());
                    }
                    map
                }
                _ => Map::new(),
            };
            ensure_network(object)
        }
        _ => match params {
            Value::Array(_) | Value::Null => Value::Object(Map::new()),
            other => other,
        },
    }
}

/// Routes a dApp JSON-RPC method to the corresponding vault operation.
///
/// # Security
///
/// `eth_sendTransaction` and `personal_sign` always set `requires_approval: true`.
/// The caller MUST gate these behind a user confirmation before forwarding to vault-core.
pub fn route(method: &str, params: Value) -> Option<RoutedRequest> {
    let params = normalize_params(method, params);
    match method {
        "eth_requestAccounts" => Some(RoutedRequest {
            vault_method: "vault.create_account".into(),
            params,
            requires_approval: true,
            approval_description: Some(
                "dApp is requesting access to your Ethereum accounts".into(),
            ),
        }),
        "eth_accounts" => Some(RoutedRequest {
            vault_method: "vault.status".into(),
            params,
            requires_approval: false,
            approval_description: None,
        }),
        // eth_chainId is intentionally NOT supported. The vault no longer exposes a
        // network-list IPC method (vault.list_networks was deleted; there is no
        // network-selection concept in the vault), so there is nothing honest to
        // route it to. Returning None here makes the relay respond with -32601
        // "Method not found", which is honest and lets dApps fall back gracefully.
        "eth_chainId" => None,
        "eth_getBalance" => Some(RoutedRequest {
            vault_method: "vault.get_balance".into(),
            params,
            requires_approval: false,
            approval_description: None,
        }),
        "eth_estimateGas" => Some(RoutedRequest {
            vault_method: "vault.estimate_fee".into(),
            params,
            requires_approval: false,
            approval_description: None,
        }),
        "eth_sendTransaction" => Some(RoutedRequest {
            vault_method: "vault.sign_transaction".into(),
            params,
            requires_approval: true,
            approval_description: Some("Confirm transaction in Gullbúr Enclave".into()),
        }),
        "personal_sign" => Some(RoutedRequest {
            vault_method: "vault.sign_transaction".into(),
            params,
            requires_approval: true,
            approval_description: Some("Sign message with your wallet".into()),
        }),
        // wallet_switchEthereumChain is intentionally NOT supported. The vault
        // does not dynamically switch chains from a dApp context; routing it to
        // a metadata list call is a silent no-op that misleads callers. Returning
        // None here makes the relay respond with -32601 "Method not found",
        // which is honest and lets dApps fall back gracefully.
        "wallet_switchEthereumChain" => None,
        _ => None, // unsupported method — caller should return error to dApp
    }
}

/// Returns whether a method always requires user approval.
///
/// # Security
///
/// This is the canonical list of gated methods. Any new state-changing
/// method added to `route()` MUST also be added here.
pub fn requires_approval(method: &str) -> bool {
    matches!(
        method,
        "eth_sendTransaction" | "personal_sign" | "eth_requestAccounts"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_route_all_6_methods() {
        let methods = [
            "eth_requestAccounts",
            "eth_accounts",
            "eth_getBalance",
            "eth_estimateGas",
            "eth_sendTransaction",
            "personal_sign",
        ];
        for m in &methods {
            let r = route(m, json!({}));
            assert!(r.is_some(), "method {m} should be routable");
        }
    }

    #[test]
    fn test_deleted_and_unsupported_methods_return_none() {
        for m in [
            "eth_chainId",
            "vault_executeBatch",
            "vault_requestSessionKey",
            "vault_simulateAndSend",
        ] {
            assert!(
                route(m, json!({})).is_none(),
                "method {m} must be unsupported (route() returns None)"
            );
        }
    }

    #[test]
    fn test_wallet_switch_chain_is_explicitly_unsupported() {
        // L7: wallet_switchEthereumChain must NOT be silently no-op'd to a
        // metadata list call. It returns None so the relay answers with
        // -32601 "Method not found" — honest, and dApps fall back gracefully.
        assert!(
            route("wallet_switchEthereumChain", json!({})).is_none(),
            "wallet_switchEthereumChain must be unsupported, not a silent no-op"
        );
    }

    #[test]
    fn test_unknown_method_returns_none() {
        assert!(route("eth_unknownMethod", json!({})).is_none());
    }

    #[test]
    fn test_send_transaction_requires_approval() {
        let r = route("eth_sendTransaction", json!({"from": "0x123"})).expect("test invariant");
        assert!(r.requires_approval);
        assert!(r.approval_description.is_some());
        assert_eq!(r.vault_method, "vault.sign_transaction");
    }

    #[test]
    fn test_personal_sign_requires_approval() {
        let r = route("personal_sign", json!({"data": "0xdeadbeef"})).expect("test invariant");
        assert!(r.requires_approval);
        assert_eq!(r.vault_method, "vault.sign_transaction");
    }

    #[test]
    fn test_get_balance_no_approval() {
        let r = route("eth_getBalance", json!({"address": "0x123"})).expect("test invariant");
        assert!(!r.requires_approval);
        assert_eq!(r.vault_method, "vault.get_balance");
    }

    #[test]
    fn test_requires_approval_function() {
        assert!(requires_approval("eth_sendTransaction"));
        assert!(requires_approval("personal_sign"));
        assert!(requires_approval("eth_requestAccounts"));
        assert!(!requires_approval("eth_getBalance"));
        assert!(!requires_approval("eth_chainId"));
    }

    #[test]
    fn test_request_accounts_approval() {
        let r = route("eth_requestAccounts", json!({})).expect("test invariant");
        assert!(r.requires_approval);
        assert_eq!(r.vault_method, "vault.create_account");
    }

    #[test]
    fn test_chain_id_is_explicitly_unsupported() {
        assert!(
            route("eth_chainId", json!({})).is_none(),
            "eth_chainId must return None — the vault has no network-list IPC method"
        );
    }

    #[test]
    fn positional_array_params_become_named_objects() {
        let accounts = route("eth_accounts", json!([])).expect("routable");
        assert!(accounts.params.is_object());
        assert_eq!(accounts.params, json!({}));

        let request = route("eth_requestAccounts", json!([])).expect("routable");
        assert_eq!(request.params["network"], json!("ethereum"));
        assert_eq!(request.params["index"], json!(0));

        let balance = route("eth_getBalance", json!(["0xabc", "latest"])).expect("routable");
        assert_eq!(balance.params["network"], json!("ethereum"));
        assert_eq!(balance.params["address"], json!("0xabc"));
        assert_eq!(balance.params["block"], json!("latest"));

        let gas =
            route("eth_estimateGas", json!([{"from": "0x1", "to": "0x2"}])).expect("routable");
        assert_eq!(gas.params["network"], json!("ethereum"));
        assert_eq!(gas.params["to"], json!("0x2"));

        let send = route(
            "eth_sendTransaction",
            json!([{"from": "0x1", "to": "0x2", "value": "0x10"}]),
        )
        .expect("routable");
        assert_eq!(send.params["network"], json!("ethereum"));
        assert_eq!(send.params["value"], json!("0x10"));

        let sign = route("personal_sign", json!(["0xdeadbeef", "0xabc"])).expect("routable");
        assert_eq!(sign.params["network"], json!("ethereum"));
        assert_eq!(sign.params["data"], json!("0xdeadbeef"));
        assert_eq!(sign.params["address"], json!("0xabc"));
    }

    #[test]
    fn object_params_are_preserved_with_default_network() {
        let balance = route(
            "eth_getBalance",
            json!({"address": "0x123", "network": "sepolia"}),
        )
        .expect("routable");
        assert_eq!(balance.params["network"], json!("sepolia"));
        assert_eq!(balance.params["address"], json!("0x123"));
        let defaulted = route("eth_getBalance", json!({"address": "0x123"})).expect("routable");
        assert_eq!(defaulted.params["network"], json!("ethereum"));
    }
}
