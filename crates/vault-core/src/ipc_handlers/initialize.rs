//! Vault initialization and mnemonic staging handlers (`vault.initialize`,
//! `vault.stage_mnemonic`, `vault.clear_staged`).

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.initialize ────────────────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let sd = Arc::clone(&ctx.seed);
        let mn = Arc::clone(&ctx.mnemonic);
        let init = Arc::clone(&ctx.initialized);
        let persistence = ctx.seed_persistence.clone();
        // Staged mnemonic produced by vault.stage_mnemonic (kept in Rust so the
        // phrase is never re-sent from the UI after generation).
        let staged = Arc::clone(&ctx.staged_mnemonic);
        let init_lock = Arc::clone(&ctx.init_lock);
        handler.register("vault.initialize", move |params: Value| {
            let ph = Arc::clone(&ph);
            let sd = Arc::clone(&sd);
            let mn = Arc::clone(&mn);
            let init = Arc::clone(&init);
            let persistence = persistence.clone();
            let staged = Arc::clone(&staged);
            let init_lock = Arc::clone(&init_lock);
            async move {
                // Serialize concurrent initialize calls so only one can pass
                // the checks and persist the keystore.
                let _init_guard = init_lock.lock().await;
                if init.load(Ordering::SeqCst) {
                    return Err(RpcError::new(-32000, "Vault is already initialized"));
                }
                // Never overwrite an existing on-disk keystore (e.g. a fresh
                // process pointed at an existing data dir). A real forced-reset
                // flow must remove/backup the keystore explicitly first.
                if persistence.keystore_exists().map_err(|e| {
                    RpcError::new(-32000, format!("Failed to check existing keystore: {e}"))
                })? {
                    return Err(RpcError::new(-32000, "Vault is already initialized"));
                }

                let seed_phrase = params
                    .get("seed_phrase")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let passphrase = params
                    .get("passphrase")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if passphrase.chars().count() < crate::MIN_PASSPHRASE_LEN {
                    return Err(RpcError::new(-32602, "passphrase too short"));
                }

                // Prefer the staged (Rust-held) mnemonic when the UI generates a new
                // wallet — the phrase never has to be re-submitted from JavaScript.
                // A staged phrase takes precedence over an empty seed_phrase.
                let use_staged = seed_phrase.is_empty() && staged.read().await.is_some();

                // Process seed phrase through BIP-39 → BIP-44 (matching Vault::initialize)
                let (phrase_str, seed_512): (String, [u8; 64]) = if use_staged {
                    let guard = staged.read().await;
                    let staged_phrase = guard
                        .clone()
                        .ok_or_else(|| RpcError::new(-32000, "Staged mnemonic unavailable"))?;
                    let phrase_str = staged_phrase.to_string();
                    let phrase = crypto_core::keys::mnemonic_from_string(&phrase_str)
                        .map_err(|e| RpcError::new(-32000, format!("Invalid mnemonic: {e}")))?;
                    let seed = crypto_core::keys::mnemonic_to_seed(phrase.as_words(), passphrase)
                        .map_err(|e| {
                        RpcError::new(-32000, format!("Seed derivation failed: {e}"))
                    })?;
                    (phrase_str, *seed)
                } else if seed_phrase.is_empty() {
                    // Generate a new BIP-39 mnemonic and derive the 512-bit seed
                    let phrase = crypto_core::keys::generate_mnemonic(
                        crypto_core::MnemonicStrength::TwentyFourWords,
                    )
                    .map_err(|e| {
                        RpcError::new(-32000, format!("Mnemonic generation failed: {e}"))
                    })?;
                    let phrase_str = phrase.to_string();
                    let seed = crypto_core::keys::mnemonic_to_seed(phrase.as_words(), passphrase)
                        .map_err(|e| {
                        RpcError::new(-32000, format!("Seed derivation failed: {e}"))
                    })?;
                    (phrase_str, *seed)
                } else {
                    // Parse an existing BIP-39 mnemonic
                    let phrase = crypto_core::keys::mnemonic_from_string(seed_phrase)
                        .map_err(|e| RpcError::new(-32000, format!("Invalid mnemonic: {e}")))?;
                    let phrase_str = phrase.to_string();
                    let seed = crypto_core::keys::mnemonic_to_seed(phrase.as_words(), passphrase)
                        .map_err(|e| {
                        RpcError::new(-32000, format!("Seed derivation failed: {e}"))
                    })?;
                    (phrase_str, *seed)
                };

                // Derive master key via BIP-44 path: m/44'/60'/0'/0/0
                let master_secret = crypto_core::keys::derive_bip44_eth_key(&seed_512, 0)
                    .map_err(|e| RpcError::new(-32000, format!("Key derivation failed: {e}")))?;
                let master_key = crypto_core::KeyHandle {
                    key_id: "bip44-eth-0".to_string(),
                    key_type: crypto_core::KeyType::Secp256k1,
                    public_key: master_secret.public_key().to_sec1_bytes().to_vec(),
                };

                // Persist the sealed seed exactly like `Vault::initialize`:
                // {seed, mnemonic} encrypted with Argon2id under the per-device
                // key and written atomically (0600) to <data_dir>/keystore.
                // Previously this encrypted under a throwaway random key that
                // was discarded, so the wallet vanished on restart.
                persistence
                    .persist(&seed_512, &phrase_str, !passphrase.is_empty())
                    .map_err(|e| RpcError::new(-32000, format!("Seed persistence failed: {e}")))?;

                // Store seed (64-byte BIP-39 seed)
                *sd.write().await = Some(zeroize::Zeroizing::new(seed_512.to_vec()));
                // Store mnemonic for later retrieval
                *mn.write().await = Some(phrase_str.clone());

                // Initialize default plugins
                {
                    let mut host = ph.write().await;
                    host.initialize_default_plugins();
                }

                init.store(true, Ordering::SeqCst);

                // SECURITY (H1): do NOT auto-unlock as a side effect of init.
                // Previously `auth.try_biometric()` here silently flipped the
                // AuthManager to BiometricUnlocked with NO credential check —
                // letting an unauthenticated loopback caller who invokes
                // vault.initialize escalate straight to a fully-signing unlocked
                // state (and receive a freshly-generated mnemonic). The vault is
                // now initialized but LOCKED; the caller must explicitly unlock
                // (biometric/password) before any sensitive operation.

                // Clear the staged mnemonic now that the vault holds the real seed.
                *staged.write().await = None;

                let mut resp = serde_json::json!({
                    "success": true,
                    "initialized": true,
                    "master_key": serde_json::to_value(&master_key)
                        .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))?,
                });

                // Only return mnemonic when we generated/staged a new one (not an
                // explicit user-typed seed).
                if seed_phrase.is_empty() {
                    resp["mnemonic"] = serde_json::Value::String(phrase_str);
                }

                Ok(resp)
            }
        });
    }

    // ── vault.stage_mnemonic ─────────────────────────────────────────────
    // Generates a fresh BIP-39 mnemonic in Rust and holds it in memory so the
    // UI can display it once for backup, then initialize without re-sending
    // the phrase. The staged value is zero-copied into vault.initialize.
    {
        let staged = Arc::clone(&ctx.staged_mnemonic);
        handler.register("vault.stage_mnemonic", move |_params: Value| {
            let staged = Arc::clone(&staged);
            async move {
                let phrase = crypto_core::keys::generate_mnemonic(
                    crypto_core::MnemonicStrength::TwentyFourWords,
                )
                .map_err(|e| RpcError::new(-32000, e.to_string()))?;
                let phrase_str = phrase.to_string();
                *staged.write().await = Some(zeroize::Zeroizing::new(phrase_str.clone()));
                Ok(serde_json::json!({ "mnemonic": phrase_str }))
            }
        });
    }

    // ── vault.clear_staged ──────────────────────────────────────────────
    // Discard any staged mnemonic (user backed out of the generate flow without
    // initializing) so no seed lingers in Rust memory.
    {
        let staged = Arc::clone(&ctx.staged_mnemonic);
        handler.register("vault.clear_staged", move |_params: Value| {
            let staged = Arc::clone(&staged);
            async move {
                *staged.write().await = None;
                Ok(serde_json::json!({ "success": true }))
            }
        });
    }
}
