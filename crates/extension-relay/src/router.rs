//! dApp → vault method router.
//!
//! Translates Ethereum JSON-RPC methods (eth_*, personal_sign) into
//! vault-core IPC method calls. Enforces the security invariant that
//! state-changing methods (eth_sendTransaction, personal_sign) always
//! require explicit user approval before execution.

use serde_json::Value;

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

/// Routes a dApp JSON-RPC method to the corresponding vault operation.
///
/// # Security
///
/// `eth_sendTransaction` and `personal_sign` always set `requires_approval: true`.
/// The caller MUST gate these behind a user confirmation before forwarding to vault-core.
pub fn route(method: &str, params: Value) -> Option<RoutedRequest> {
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
}
