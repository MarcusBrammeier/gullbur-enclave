//! Account creation handler (`vault.create_account`).

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.create_account ────────────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let sd = Arc::clone(&ctx.seed);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        handler.register("vault.create_account", move |params: Value| {
            let ph = Arc::clone(&ph);
            let sd = Arc::clone(&sd);
            let aq = Arc::clone(&aq);
            let auth = Arc::clone(&auth);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let index = super::parse_required_index(&params)?;

                // Approval gate: if called from extension with origin,
                // require user consent before deriving an account. Uses the
                // same approval_origin rule as every other value/sensitive
                // handler (explicit origin OR capability-authenticated call).
                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert("network".into(), network.clone());
                    summary.insert("index".into(), index.to_string());
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.create_account",
                        "dApp is requesting access to your Ethereum accounts",
                        summary,
                        &params,
                    )
                    .await?;
                }

                let seed_guard = sd.read().await;
                let seed = seed_guard
                    .as_ref()
                    .map(|s| s.as_slice())
                    .ok_or_else(|| RpcError::new(-32000, "Vault is not initialized"))?;
                let seed_vec = seed.to_vec();
                drop(seed_guard);

                let host = ph.read().await;
                let account = host
                    .create_account(&seed_vec, index, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Account creation failed: {e}")))?;

                serde_json::to_value(&account)
                    .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))
            }
        });
    }

    // ── vault.add_watch_only_account ────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.add_watch_only_account", move |params: Value| {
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
                let label = params
                    .get("label")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);

                let host = ph.read().await;
                match host.add_watch_only_account(&network, &address, label).await {
                    Ok(account) => serde_json::to_value(&account)
                        .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}"))),
                    Err(
                        wallet_plugin::PluginError::InvalidAddress(msg)
                        | wallet_plugin::PluginError::UnsupportedNetwork(msg),
                    ) => Err(RpcError::new(-32602, msg)),
                    Err(e) => Err(RpcError::new(
                        -32000,
                        format!("Watch-only account creation failed: {e}"),
                    )),
                }
            }
        });
    }
}
