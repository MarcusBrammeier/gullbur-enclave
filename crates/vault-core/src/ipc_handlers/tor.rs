//! Tor SOCKS5 proxy handlers (`vault.get_tor_status`, `vault.set_tor_enabled`).
//!
//! `vault.get_tor_status` is Open (status is not secret, mirrors
//! `vault.get_beta_gate`); `vault.set_tor_enabled` persists the preference,
//! reconfigures every plugin's HTTP client through the SOCKS5 proxy and is
//! Protected (`BiometricUnlocked`), mirroring the other mutating admin
//! surfaces.

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.get_tor_status ────────────────────────────────────────────
    {
        let tor = Arc::clone(&ctx.tor);
        handler.register("vault.get_tor_status", move |_params: Value| {
            let tor = Arc::clone(&tor);
            async move {
                serde_json::to_value(tor.status())
                    .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))
            }
        });
    }

    // ── vault.set_tor_enabled ───────────────────────────────────────────
    {
        let tor = Arc::clone(&ctx.tor);
        let plugin_host = Arc::clone(&ctx.plugin_host);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        handler.register("vault.set_tor_enabled", move |params: Value| {
            let tor = Arc::clone(&tor);
            let plugin_host = Arc::clone(&plugin_host);
            let aq = Arc::clone(&aq);
            let auth = Arc::clone(&auth);
            async move {
                let enabled = params
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .ok_or_else(RpcError::invalid_params)?;
                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert("purpose".into(), "Change Tor SOCKS5 proxy routing".into());
                    summary.insert("enabled".into(), enabled.to_string());
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.set_tor_enabled",
                        if enabled {
                            "Approve enabling Tor proxy routing"
                        } else {
                            "Approve disabling Tor proxy routing"
                        },
                        summary,
                        &params,
                    )
                    .await?;
                }
                tor.set_enabled(&plugin_host, enabled)
                    .await
                    .map_err(|error| {
                        RpcError::new(-32000, format!("Failed to apply Tor setting: {error}"))
                    })?;
                serde_json::to_value(tor.status())
                    .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))
            }
        });
    }
}
