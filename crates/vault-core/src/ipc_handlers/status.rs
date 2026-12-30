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
        let auth = Arc::clone(&ctx.auth_manager);
        handler.register("vault.status", move |_params: Value| {
            let ph = Arc::clone(&ph);
            let init = Arc::clone(&init);
            let auth = Arc::clone(&auth);
            async move {
                let initialized = init.load(Ordering::SeqCst);
                // Locked-vault metadata boundary: while the vault is locked
                // (or awaiting hardware confirmation) status exposes only
                // liveness/version — never accounts, addresses, labels or
                // watch-only metadata. The rich status stays for unlocked
                // sessions.
                let locked = auth.check_and_lock() || !auth.status().can_sign();
                if locked {
                    return Ok(serde_json::json!({
                        "initialized": initialized,
                        "version": env!("CARGO_PKG_VERSION"),
                        "locked": true,
                    }));
                }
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
                    "version": env!("CARGO_PKG_VERSION"),
                    "locked": false,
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
