//! Beta gate IPC handlers (`vault.get_beta_gate`, `vault.set_beta_gate`).

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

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
    // Protected (`AuthRule::Requires(BiometricUnlocked)`) and approval-gated:
    // acknowledging the mainnet warning is a sensitive admin mutation.
    {
        let gate = std::sync::Arc::clone(&ctx.beta_gate);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        handler.register("vault.set_beta_gate", move |params: Value| {
            let gate: std::sync::Arc<BetaGate> = std::sync::Arc::clone(&gate);
            let aq = Arc::clone(&aq);
            let auth = Arc::clone(&auth);
            async move {
                let acknowledged = params
                    .get("acknowledged")
                    .and_then(|value| value.as_bool())
                    .ok_or_else(RpcError::invalid_params)?;
                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert(
                        "purpose".into(),
                        "Change mainnet beta-warning acknowledgement".into(),
                    );
                    summary.insert("acknowledged".into(), acknowledged.to_string());
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.set_beta_gate",
                        if acknowledged {
                            "Approve acknowledging the mainnet beta warning"
                        } else {
                            "Approve re-enabling the mainnet beta warning"
                        },
                        summary,
                        &params,
                    )
                    .await?;
                }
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
