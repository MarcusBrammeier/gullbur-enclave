//! Plugin management handlers (`vault.list_plugins`,
//! `vault.set_plugin_enabled`).

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.list_plugins ──────────────────────────────────────────────
    // Params are ignored: the call needs none. Built-in plugins report
    // `signature: null`; external plugins carry their manifest signature
    // status and the IDs disabled in `disabled.txt`.
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.list_plugins", move |_params: Value| {
            let ph = Arc::clone(&ph);
            async move {
                let host = ph.read().await;
                let mut plugins = Vec::new();
                for id in host.plugin_ids() {
                    let Some(plugin) = host.get(&id) else {
                        continue;
                    };
                    let external = host.is_external_plugin(&id);
                    let signature = if external {
                        host.external_signature_status(&id)
                            .map(|status| match status {
                                plugin_remote::SignatureStatus::Verified => "verified",
                                plugin_remote::SignatureStatus::Unverified => "unverified",
                            })
                    } else {
                        None
                    };
                    let capabilities: Vec<Value> = match serde_json::to_value(plugin.capabilities())
                    {
                        Ok(Value::Array(items)) => items,
                        Ok(_) => Vec::new(),
                        Err(e) => {
                            return Err(RpcError::new(
                                -32000,
                                format!("Serialization failed: {e}"),
                            ));
                        }
                    };
                    let networks: Vec<String> = plugin
                        .supported_networks()
                        .iter()
                        .map(|network| network.id.clone())
                        .collect();
                    plugins.push(json!({
                        "id": id,
                        "name": plugin.name(),
                        "plugin_version": plugin.plugin_version(),
                        "fpi_version": plugin.fpi_version(),
                        "external": external,
                        "signature": signature,
                        "capabilities": capabilities,
                        "builds_transactions": plugin.builds_transactions(),
                        "networks": networks,
                    }));
                }
                Ok(json!({
                    "plugins": plugins,
                    "disabled_external": host.external_disabled_ids(),
                }))
            }
        });
    }

    // ── vault.set_plugin_enabled ────────────────────────────────────────
    // Persists to `disabled.txt` in the plugins directory; takes effect on
    // the next vault start (loaded plugins stay registered until restart).
    // Unknown external plugin -> -32602 (invalid params); persistence
    // failures once the id is known -> -32000 (server error).
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        handler.register("vault.set_plugin_enabled", move |params: Value| {
            let ph = Arc::clone(&ph);
            let aq = Arc::clone(&aq);
            let auth = Arc::clone(&auth);
            async move {
                let id = params
                    .get("id")
                    .and_then(|v| v.as_str())
                    .filter(|id| !id.is_empty())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let enabled = params
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .ok_or_else(RpcError::invalid_params)?;

                let host = ph.write().await;
                if !host.is_external_plugin(&id) {
                    return Err(RpcError::new(
                        -32602,
                        format!("unknown external plugin: {id}"),
                    ));
                }
                drop(host);

                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert("purpose".into(), "Change external plugin enablement".into());
                    summary.insert("id".into(), id.clone());
                    summary.insert("enabled".into(), enabled.to_string());
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.set_plugin_enabled",
                        if enabled {
                            "Approve enabling external plugin"
                        } else {
                            "Approve disabling external plugin"
                        },
                        summary,
                        &params,
                    )
                    .await?;
                }

                let mut host = ph.write().await;
                if !host.is_external_plugin(&id) {
                    return Err(RpcError::new(
                        -32602,
                        format!("unknown external plugin: {id}"),
                    ));
                }
                host.set_plugin_enabled(&id, enabled).map_err(|error| {
                    RpcError::new(-32000, format!("Failed to persist plugin state: {error}"))
                })?;
                Ok(json!({
                    "id": id,
                    "enabled": enabled,
                    "effective": "next_start",
                }))
            }
        });
    }
}
