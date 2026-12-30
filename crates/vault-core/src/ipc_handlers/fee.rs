//! Fee estimation and address validation handlers (`vault.estimate_fee`,
//! `vault.validate_address`).

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::Value;
use std::sync::Arc;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.estimate_fee ──────────────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.estimate_fee", move |params: Value| {
            let ph = Arc::clone(&ph);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();

                let host = ph.read().await;
                let estimate = host
                    .estimate_fee(&[], &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Fee estimation failed: {e}")))?;

                serde_json::to_value(&estimate)
                    .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))
            }
        });
    }

    // ── vault.validate_address ──────────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.validate_address", move |params: Value| {
            let ph = Arc::clone(&ph);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let address = params
                    .get("address")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();

                let host = ph.read().await;
                let valid = host
                    .validate_address(&address, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Validation failed: {e}")))?;

                Ok(serde_json::json!({
                    "valid": valid,
                }))
            }
        });
    }
}
