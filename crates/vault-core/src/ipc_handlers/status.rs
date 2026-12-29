//! Vault status handler (`vault.status`).

use ipc_core::handler::MessageHandler;
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.status ────────────────────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let init = Arc::clone(&ctx.initialized);
        handler.register("vault.status", move |_params: Value| {
            let ph = Arc::clone(&ph);
            let init = Arc::clone(&init);
            async move {
                let initialized = init.load(Ordering::SeqCst);
                let host = ph.read().await;
                let plugin_ids = host.plugin_ids();
                let mut networks = Vec::new();
                for pid in &plugin_ids {
                    if let Some(plugin) = host.get(pid) {
                        networks.extend_from_slice(plugin.supported_networks());
                    }
                }
                let accounts = host.list_accounts();

                Ok(serde_json::json!({
                    "initialized": initialized,
                    "status": if initialized { "Initialized" } else { "Connected" },
                    "plugin_ids": plugin_ids,
                    "networks": networks,
                    "accounts": accounts,
                    "testnet_only": host.testnet_only_enabled(),
                }))
            }
        });
    }
}
