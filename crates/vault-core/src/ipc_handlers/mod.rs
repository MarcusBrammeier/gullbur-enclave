//! JSON-RPC IPC handlers for vault-core operations.
//!
//! Registers all vault operations as JSON-RPC methods on the IPC
//! MessageHandler. Each handler is a closure that captures the
//! shared plugin_host, seed, initialized, and approval_queue Arc's.
//!
//! The module is split per feature:
//!
//! - `auth`: the [`AUTH_TABLE`] and the [`auth_guard`] dispatch guard.
//! - `register`: [`register_vault_handlers`] / [`register_vault_handlers_with`].
//! - `initialize`, `unlock`, `status`, `accounts`, `balance`, `send`, `fee`,
//!   `multisig`, `plugins`, `backup`, `beta_gate`, `pending`: one module per feature,
//!   each installing its own `vault.*` handlers.
//! - `dispatch`: [`VaultDispatcher`], a dispatcher over the registered map.
//!
//! # Approval Gating
//!
//! State-changing operations that arrive via the extension relay
//! (with an `origin` param) are gated through the ApprovalQueue.
//! The handler submits an approval request and blocks until the
//! Tauri/Svelte UI responds. If denied, the handler returns an
//! RPC error. If approved, the operation proceeds normally.
//!
//! Operations without an `origin` (called directly by the Tauri
//! desktop app) bypass approval gating — the user is already
//! interacting with the app.

mod accounts;
mod auth;
mod backup;
mod balance;
mod beta_gate;
mod dispatch;
mod fee;
mod fiat;
mod initialize;
mod labels;
mod ledger;
mod multisig;
mod pending;
mod plugins;
mod register;
mod send;
mod status;
mod token;
mod tor;
mod unlock;
mod x402_pay;

pub use auth::{AUTH_TABLE, AuthRule, auth_guard, auth_guard_with_secrets, auth_rule};
pub use dispatch::VaultDispatcher;
pub use register::{
    register_vault_handlers, register_vault_handlers_with,
    register_vault_handlers_with_fiat_persistence, register_vault_handlers_with_ledger,
    register_vault_handlers_with_persistence, register_vault_handlers_with_tor_persistence,
};

/// Approval origin for a value-moving handler.
///
/// An explicit `origin` parameter wins (extension/MCP callers). A call that was
/// authenticated by a per-call capability token but omitted `origin` is still
/// approval-gated under the synthetic origin `"ipc:capability"`: the
/// capability token may be readable from disk by a same-uid process, so
/// dropping `origin` must not skip user consent. Interactive session calls
/// with neither `origin` nor a capability token keep the old bypass.
pub(super) fn approval_origin<'a>(params: &'a serde_json::Value) -> Option<&'a str> {
    if let Some(origin) = params.get("origin").and_then(serde_json::Value::as_str) {
        return Some(origin);
    }
    if params
        .get(ipc_core::handler::CAPABILITY_AUTHENTICATED_PARAM)
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        return Some("ipc:capability");
    }
    None
}

/// Parse an optional non-negative `account_index` parameter, rejecting values
/// that do not fit the `u32` derivation index (a wrapped index would silently
/// sign with a different key than the approval prompt named).
pub(super) fn parse_account_index(
    params: &serde_json::Value,
) -> Result<u32, ipc_protocol::RpcError> {
    parse_u32_param(params, "account_index")
}

fn parse_u32_param(params: &serde_json::Value, key: &str) -> Result<u32, ipc_protocol::RpcError> {
    match params.get(key) {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                ipc_protocol::RpcError::new(-32602, format!("{key} must be a non-negative integer"))
            })?;
            u32::try_from(raw).map_err(|_| {
                ipc_protocol::RpcError::new(
                    -32602,
                    format!(
                        "{key} {raw} exceeds the maximum supported value {}",
                        u32::MAX
                    ),
                )
            })
        }
    }
}

/// Parse the required `index` parameter of `vault.create_account`, rejecting
/// values that do not fit `u32`.
pub(super) fn parse_required_index(
    params: &serde_json::Value,
) -> Result<u32, ipc_protocol::RpcError> {
    let value = params
        .get("index")
        .ok_or_else(ipc_protocol::RpcError::invalid_params)?;
    let raw = value
        .as_u64()
        .ok_or_else(ipc_protocol::RpcError::invalid_params)?;
    u32::try_from(raw).map_err(|_| {
        ipc_protocol::RpcError::new(
            -32602,
            format!(
                "index {raw} exceeds the maximum supported value {}",
                u32::MAX
            ),
        )
    })
}

#[cfg(test)]
mod approval_origin_tests {
    use super::approval_origin;

    #[test]
    fn explicit_origin_wins() {
        let params = serde_json::json!({
            "origin": "https://dapp.example",
            "__capability_authenticated": true,
        });
        assert_eq!(approval_origin(&params), Some("https://dapp.example"));
    }

    #[test]
    fn capability_call_without_origin_uses_ipc_origin() {
        let params = serde_json::json!({ "__capability_authenticated": true });
        assert_eq!(approval_origin(&params), Some("ipc:capability"));
    }

    #[test]
    fn plain_session_call_without_origin_keeps_no_approval() {
        let params = serde_json::json!({ "network": "sepolia" });
        assert_eq!(approval_origin(&params), None);
        let spoofed = serde_json::json!({ "__capability_authenticated": false });
        assert_eq!(approval_origin(&spoofed), None);
    }
}
