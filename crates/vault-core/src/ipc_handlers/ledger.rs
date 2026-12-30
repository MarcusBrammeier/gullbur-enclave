//! Ledger hardware-wallet handlers (`vault.ledger_status`,
//! `vault.ledger_import_evm_account`).
//!
//! Level 2 of the hardware-wallet integration: device presence probing and
//! Ethereum address import through the Ledger Ethereum app's `GET_PUBLIC_KEY`
//! command. The imported account carries [`wallet_plugin::HardwareInfo`]
//! metadata and has no local key material; signing through the device is not
//! implemented yet; any send/sign/build path refuses hardware accounts.

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::{Value, json};
use std::sync::Arc;
use wallet_plugin::PluginError;

use super::register::Ctx;

/// Default Ethereum derivation path for `vault.ledger_import_evm_account`.
pub const DEFAULT_ETH_PATH: &str = "m/44'/60'/0'/0/0";
/// Default EVM network for `vault.ledger_import_evm_account`.
///
/// Testnet by default (Sepolia): omitting `network` must never silently import
/// on Ethereum mainnet and bypass the beta/testnet gates.
pub const DEFAULT_EVM_NETWORK: &str = "sepolia";

/// Map a Ledger protocol/transport error to a JSON-RPC error.
///
/// A malformed/hardened path is a caller mistake (`-32602`); everything else
/// (no device, I/O failure, non-`0x9000` status word, malformed response) is a
/// device failure (`-32000`) with the Ledger error text forwarded so callers
/// see e.g. "no Ledger device found" or the status-word name.
fn map_ledger_error(err: gullbur_ledger::LedgerError) -> RpcError {
    match err {
        err @ gullbur_ledger::LedgerError::BadPath(_) => RpcError::new(-32602, err.to_string()),
        other => RpcError::new(-32000, format!("Ledger device error: {other}")),
    }
}

fn string_param(params: &Value, key: &str) -> Result<Option<String>, RpcError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(RpcError::new(-32602, format!("{key} must be a string"))),
    }
}

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.ledger_status (Open, read-only) ───────────────────────────
    {
        let ledger = ctx.ledger.clone();
        handler.register("vault.ledger_status", move |_params: Value| {
            let ledger = ledger.clone();
            async move {
                let available = ledger.available();
                Ok(json!({
                    "available": available,
                    "kind": "ledger",
                }))
            }
        });
    }

    // ── vault.ledger_import_evm_account (Protected) ─────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let ledger = ctx.ledger.clone();
        handler.register("vault.ledger_import_evm_account", move |params: Value| {
            let ph = Arc::clone(&ph);
            let ledger = ledger.clone();
            async move {
                let path =
                    string_param(&params, "path")?.unwrap_or_else(|| DEFAULT_ETH_PATH.to_string());
                let display = match params.get("display") {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(value)) => *value,
                    Some(_) => {
                        return Err(RpcError::new(-32602, "display must be a boolean"));
                    }
                };
                let label = string_param(&params, "label")?;
                let network = string_param(&params, "network")?
                    .unwrap_or_else(|| DEFAULT_EVM_NETWORK.to_string());

                // Validate the network before touching the device: the import
                // uses the Ledger Ethereum app, so only EVM networks apply.
                {
                    let host = ph.read().await;
                    match host.resolve(&network) {
                        Some(plugin) if plugin.id() == "evm" => {}
                        Some(_) => {
                            return Err(RpcError::new(
                                -32602,
                                format!("network '{network}' is not an EVM network"),
                            ));
                        }
                        None => {
                            return Err(RpcError::new(
                                -32602,
                                format!("unknown network '{network}'"),
                            ));
                        }
                    }
                    host.ensure_testnet_ok(&network).map_err(|error| {
                        RpcError::new(-32000, format!("Ledger import refused: {error}"))
                    })?;
                }

                // Device I/O is blocking; keep no host lock across it.
                let (address, pubkey) = ledger
                    .eth_public_key(&path, display)
                    .map_err(map_ledger_error)?;

                let host = ph.read().await;
                let account = host
                    .add_hardware_account(&network, &address, &path, pubkey, label)
                    .map_err(|err| match err {
                        PluginError::InvalidAddress(msg) | PluginError::UnsupportedNetwork(msg) => {
                            RpcError::new(-32602, msg)
                        }
                        other => {
                            RpcError::new(-32000, format!("Ledger account import failed: {other}"))
                        }
                    })?;

                serde_json::to_value(&account)
                    .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))
            }
        });
    }
}
