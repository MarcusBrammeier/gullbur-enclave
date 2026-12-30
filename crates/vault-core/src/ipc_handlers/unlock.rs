//! Explicit unlock handler (`vault.unlock`).

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::{Value, json};
use std::sync::Arc;
use subtle::ConstantTimeEq;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.unlock ─────────────────────────────────────────────────────
    // The explicit unlock surface. Since init no longer auto-unlocks
    // (SECURITY H1), a caller must explicitly unlock before sensitive ops.
    //
    // F8: the passphrase is verified by re-deriving the seed from the stored
    // (or sealed) mnemonic and constant-time comparing with the stored seed.
    // A correct passphrase mints a fresh per-call capability token at the
    // resulting auth level and returns it; a wrong one neither changes auth
    // state nor mints. Failed attempts are throttled per vault (3 failures →
    // 1s backoff doubling to 30s, reset on success). A wallet initialized with
    // a passphrase rejects an empty passphrase outright.
    {
        let auth = Arc::clone(&ctx.auth_manager);
        let sd = Arc::clone(&ctx.seed);
        let mn = Arc::clone(&ctx.mnemonic);
        let caps = Arc::clone(&ctx.capabilities);
        let persistence = ctx.seed_persistence.clone();
        handler.register("vault.unlock", move |params: Value| {
            let auth = Arc::clone(&auth);
            let sd = Arc::clone(&sd);
            let mn = Arc::clone(&mn);
            let caps = Arc::clone(&caps);
            let persistence = persistence.clone();
            async move {
                let passphrase = params
                    .get("passphrase")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?;

                if let Some(seconds) = auth.unlock_retry_after_seconds() {
                    return Err(RpcError::with_data(
                        -32000,
                        format!("Too many attempts, retry in {seconds}s"),
                        json!({ "retry_after_seconds": seconds }),
                    ));
                }

                // Plaintext seed/mnemonic may be absent while restored-and-locked;
                // unseal the persisted blob into zeroizing temporaries for verification.
                let existing_phrase = mn.read().await.clone();
                let existing_seed = sd.read().await.clone();
                let (phrase, stored_seed, passphrase_protected) =
                    match (existing_phrase, existing_seed) {
                        (Some(phrase), Some(seed)) => (zeroize::Zeroizing::new(phrase), seed, None),
                        _ => {
                            let payload = persistence
                                .unseal_current()
                                .map_err(|e| {
                                    RpcError::new(-32000, format!("Failed to unseal vault: {e}"))
                                })?
                                .ok_or_else(|| RpcError::new(-32000, "Vault is not initialized"))?;
                            (
                                payload.mnemonic,
                                payload.seed,
                                payload.passphrase_protected,
                            )
                        }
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
                    if passphrase.is_empty() && passphrase_protected != Some(false) {
                        tracing::warn!(
                            "vault.unlock: wallet requires a passphrase; empty passphrase rejected"
                        );
                        return Err(RpcError::new(-32602, "Passphrase required"));
                    }
                    let delay = auth.record_unlock_failure();
                    tracing::warn!(
                        "vault.unlock: passphrase did not reproduce the seed (failure #{}, backoff {}s)",
                        auth.unlock_failure_count(),
                        delay
                    );
                    return Err(RpcError::new(-32002, "Incorrect passphrase"));
                }
                auth.reset_unlock_failures();

                if !auth.status().can_sign() {
                    auth.try_password().map_err(|e| {
                        RpcError::new(-32002, format!("Authentication failed: {e}"))
                    })?;
                }
                auth.touch();

                // Hydrate the shared plaintext Arcs now that the credential is verified.
                if sd.read().await.is_none() {
                    *sd.write().await = Some(zeroize::Zeroizing::new(stored_seed.to_vec()));
                }
                if mn.read().await.is_none() {
                    *mn.write().await = Some(phrase.as_str().to_string());
                }

                let level = auth.status();
                let token = caps.issue(level);
                Ok(json!({ "unlocked": true, "capability": token }))
            }
        });
    }
}
