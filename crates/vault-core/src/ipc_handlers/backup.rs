//! Seed/mnemonic backup export handler (`vault.export_seed`).
//!
//! Protected by `AUTH_TABLE` (`Requires(BiometricUnlocked)` + capability
//! token); the caller must have unlocked the vault. Every export additionally
//! requires explicit human approval through the approval queue (unconditional
//! — no caller-supplied flag can skip it). Secret values are never logged —
//! only the fact that an export happened.

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.export_seed ───────────────────────────────────────────────
    {
        let sd = Arc::clone(&ctx.seed);
        let mn = Arc::clone(&ctx.mnemonic);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        let persistence = ctx.seed_persistence.clone();
        handler.register("vault.export_seed", move |params: Value| {
            let sd = Arc::clone(&sd);
            let mn = Arc::clone(&mn);
            let aq = Arc::clone(&aq);
            let auth = Arc::clone(&auth);
            let persistence = persistence.clone();
            async move {
                // ALWAYS approval-gated: the recovery phrase is the highest-value
                // secret in the wallet, so a live human must approve each export.
                let origin = params
                    .get("origin")
                    .and_then(Value::as_str)
                    .unwrap_or("ipc:local");
                let mut summary = HashMap::new();
                summary.insert("purpose".into(), "Export recovery seed phrase".into());
                summary.insert("method".into(), "vault.export_seed".into());
                let approval_params = serde_json::json!({
                    "method": "vault.export_seed",
                    "purpose": "Export recovery seed phrase",
                });
                crate::approval::request_and_wait(
                    &aq,
                    &auth,
                    origin,
                    "vault.export_seed",
                    "Export recovery seed phrase",
                    summary,
                    &approval_params,
                )
                .await?;

                // Read the plaintext from the unlocked state, or unseal it from
                // the sealed blob if the vault was restored in a locked state
                // and unlocked without hydrating (e.g. a test harness).
                let existing_phrase = mn.read().await.clone();
                let existing_seed = sd.read().await.clone();
                let (mnemonic, seed) = match (existing_phrase, existing_seed) {
                    (Some(phrase), Some(seed)) => (Some(phrase), Some(seed)),
                    _ => match persistence.unseal_current().map_err(|e| {
                        RpcError::new(-32000, format!("Failed to unseal vault: {e}"))
                    })? {
                        Some(payload) => (
                            Some(payload.mnemonic.as_str().to_string()),
                            Some(payload.seed),
                        ),
                        None => (None, None),
                    },
                };
                let seed = seed.ok_or_else(|| RpcError::new(-32000, "Vault is not initialized"))?;
                let seed_hex = hex::encode(seed.as_slice());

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
