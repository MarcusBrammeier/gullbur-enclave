//! Seed/mnemonic backup export handler (`vault.export_seed`).
//!
//! Protected by `AUTH_TABLE` (`Requires(BiometricUnlocked)` + capability
//! token); the caller must have unlocked the vault. Secret values are never
//! logged — only the fact that an export happened.

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::Value;
use std::sync::Arc;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.export_seed ───────────────────────────────────────────────
    {
        let sd = Arc::clone(&ctx.seed);
        let mn = Arc::clone(&ctx.mnemonic);
        handler.register("vault.export_seed", move |_params: Value| {
            let sd = Arc::clone(&sd);
            let mn = Arc::clone(&mn);
            async move {
                let seed_guard = sd.read().await;
                let seed = seed_guard
                    .as_ref()
                    .ok_or_else(|| RpcError::new(-32000, "Vault is not initialized"))?;
                let seed_hex = hex::encode(seed.as_slice());
                let mnemonic = mn.read().await.clone();
                drop(seed_guard);

                // Never log secret values — only the fact of the export.
                tracing::info!("seed exported");

                Ok(serde_json::json!({
                    "mnemonic": mnemonic,
                    "seed_hex": seed_hex,
                }))
            }
        });
    }
}
