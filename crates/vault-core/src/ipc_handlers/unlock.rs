//! Explicit unlock handler (`vault.unlock`).

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::Value;
use std::sync::Arc;
use subtle::ConstantTimeEq;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.unlock ─────────────────────────────────────────────────────
    // The explicit unlock surface. Since init no longer auto-unlocks
    // (SECURITY H1), a caller must explicitly unlock before sensitive ops.
    //
    // F8: the passphrase is now actually verified. The typed passphrase is
    // re-derived against the stored mnemonic and constant-time compared with the
    // stored seed (same pattern as Vault::unlock_with_password). A correct
    // passphrase mints a fresh per-call capability token at the resulting auth
    // level and returns it; a wrong one neither changes auth state nor mints.
    // A passphrase is always required — even when already unlocked, so no free
    // tokens exist.
    {
        let auth = Arc::clone(&ctx.auth_manager);
        let sd = Arc::clone(&ctx.seed);
        let mn = Arc::clone(&ctx.mnemonic);
        let caps = Arc::clone(&ctx.capabilities);
        handler.register("vault.unlock", move |params: Value| {
            let auth = Arc::clone(&auth);
            let sd = Arc::clone(&sd);
            let mn = Arc::clone(&mn);
            let caps = Arc::clone(&caps);
            async move {
                let passphrase = params
                    .get("passphrase")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?;

                let phrase = {
                    let guard = mn.read().await;
                    guard
                        .as_ref()
                        .cloned()
                        .ok_or_else(|| RpcError::new(-32000, "Vault is not initialized"))?
                };
                let stored_seed = {
                    let guard = sd.read().await;
                    guard
                        .as_ref()
                        .cloned()
                        .ok_or_else(|| RpcError::new(-32000, "Vault is not initialized"))?
                };

                // Re-derive the seed from the mnemonic + typed passphrase.
                let words = crypto_core::keys::mnemonic_from_string(&phrase)
                    .map_err(|e| RpcError::new(-32000, format!("Invalid mnemonic: {e}")))?;
                let derived = crypto_core::keys::mnemonic_to_seed(words.as_words(), passphrase)
                    .map_err(|e| RpcError::new(-32000, format!("Seed derivation failed: {e}")))?;

                // Constant-time compare of the 64-byte seed so a wrong passphrase
                // cannot be distinguished by timing.
                let matches = bool::from(stored_seed.as_slice().ct_eq(derived.as_slice()));
                if !matches {
                    tracing::warn!("vault.unlock: passphrase did not reproduce the seed");
                    return Err(RpcError::new(-32002, "Incorrect passphrase"));
                }

                if !auth.status().can_sign() {
                    auth.try_password().map_err(|e| {
                        RpcError::new(-32002, format!("Authentication failed: {e}"))
                    })?;
                }
                auth.touch();
                let level = auth.status();
                let token = caps.issue(level);
                Ok(serde_json::json!({ "unlocked": true, "capability": token }))
            }
        });
    }
}
