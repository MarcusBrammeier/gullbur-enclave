//! Beta gate IPC handlers (`vault.get_beta_gate`, `vault.set_beta_gate`).

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::{Value, json};

use crate::beta_gate::{BetaGate, beta_notice};

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.get_beta_gate ─────────────────────────────────────────────
    // Params are ignored. Read-only pre-unlock surface (`AuthRule::Open`).
    {
        let gate = std::sync::Arc::clone(&ctx.beta_gate);
        handler.register("vault.get_beta_gate", move |_params: Value| {
            let gate: std::sync::Arc<BetaGate> = std::sync::Arc::clone(&gate);
            async move {
                Ok(json!({
                    "mainnet_acknowledged": gate.acknowledged(),
                    "notice": beta_notice(),
                }))
            }
        });
    }

    // ── vault.set_beta_gate ─────────────────────────────────────────────
    // Persists `{"acknowledged": bool}` atomically to `<data_dir>/beta-gate.json`.
    // Protected (`AuthRule::Requires(BiometricUnlocked)`).
    {
        let gate = std::sync::Arc::clone(&ctx.beta_gate);
        handler.register("vault.set_beta_gate", move |params: Value| {
            let gate: std::sync::Arc<BetaGate> = std::sync::Arc::clone(&gate);
            async move {
                let acknowledged = params
                    .get("acknowledged")
                    .and_then(|value| value.as_bool())
                    .ok_or_else(RpcError::invalid_params)?;
                gate.set_acknowledged(acknowledged).map_err(|error| {
                    RpcError::new(
                        -32000,
                        format!("Failed to persist beta gate state: {error}"),
                    )
                })?;
                Ok(json!({
                    "mainnet_acknowledged": gate.acknowledged(),
                    "notice": beta_notice(),
                }))
            }
        });
    }
}
