//! Auth/unlock Tauri commands: biometric/password unlock, initialize, lock, hardware confirmation, security stats.
//!
//! Split out of the original monolithic `commands.rs`; every item is re-exported
//! from `commands` so existing `commands::*` paths keep working.

use super::ipc::{agent_capability_path_in, clear_agent_capability};
use super::state::*;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tauri::Emitter;
use tauri::State;
use tokio::sync::RwLock;

/// Biometric unlock — restores the shared vault in place from its persisted
/// keystore (if needed), then requires a real biometric verification before
/// unlocking. Fails closed: an unsupported or failing biometric engine never
/// unlocks the vault and never mints a capability; the user stays on the
/// passphrase path.
///
/// On Android this bridges to the OS biometric prompt via the Tauri plugin.
#[tauri::command]
pub async fn biometric_unlock_vault(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<VaultStatus, String> {
    let vs = vault_state.read().await;
    let mut vault_guard = vs.vault.write().await;
    let vault = vault_guard.as_mut().ok_or("Vault not available")?;

    restore_vault_in_place(vault).await?;
    if !vault.initialized.load(Ordering::SeqCst) {
        return Err("No persisted vault found — please create or restore a wallet".into());
    }

    // Prompt biometric auth and fail closed on any error (including
    // NotSupported — never unlock without verification).
    match vs
        .biometric_engine
        .verify(auth_core::AuthStatus::BiometricUnlocked)
    {
        Ok(()) => {
            // Decrypt the sealed blob before changing auth state so an unseal
            // failure cannot leave the auth manager unlocked without secrets.
            vault
                .hydrate_unlocked_secrets()
                .await
                .map_err(|e| format!("Failed to restore vault secrets: {e}"))?;
            if !vault.auth_manager.status().can_sign() {
                vault
                    .auth_manager
                    .try_biometric()
                    .map_err(|e| format!("Auth error: {e}"))?;
            }
            vault.auth_manager.touch();
            let capability = vault.capabilities.issue_scoped(
                vault.auth_manager.status(),
                vault_core::capability::DEFAULT_SESSION_METHODS,
            );
            drop(vault_guard);
            Ok(vault_status_from(&vs, Some(capability)).await)
        }
        Err(auth_core::AuthError::NotSupported) => Err(
            "Biometric authentication is not available on this device. Use your passphrase.".into(),
        ),
        Err(e) => Err(format!("Biometric verification failed: {e}")),
    }
}

#[tauri::command]
pub async fn password_unlock_vault(
    passphrase: String,
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<VaultStatus, String> {
    let vs = vault_state.read().await;
    let mut vault_guard = vs.vault.write().await;
    let vault = vault_guard.as_mut().ok_or("Vault not available")?;

    // No initialized vault loaded — restore the SAME shared vault in place from
    // the persisted keystore (never swap in a new Vault: the IPC server holds
    // this vault's Arcs and capability authority).
    restore_vault_in_place(vault).await?;
    if !vault.initialized.load(Ordering::SeqCst) {
        return Err("No persisted vault found — please create or restore a wallet".into());
    }

    let result = dispatch_vault(vault, "vault.unlock", json!({ "passphrase": passphrase })).await?;
    let capability = result
        .get("capability")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    drop(vault_guard);
    Ok(vault_status_from(&vs, capability).await)
}

#[tauri::command]
pub async fn initialize_vault(
    seed: Option<String>,
    passphrase: Option<String>,
    capability: Option<String>,
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<VaultStatus, String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault state not available")?;

    let params = with_capability(
        json!({
            "seed_phrase": seed.unwrap_or_default(),
            "passphrase": passphrase.as_deref().unwrap_or(""),
        }),
        capability,
    );
    let result = dispatch_vault(vault, "vault.initialize", params).await?;
    let initialized = result
        .get("initialized")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    Ok(VaultStatus {
        initialized,
        connected: vs.ipc_handle.read().await.is_some(),
        tor_enabled: vault.tor_enabled(),
        active_plugins: vec!["btc".into(), "evm".into(), "xmr".into()],
        capability: None,
    })
}

// ── Auth Commands ──────────────────────────────────────────────────────────

/// Lock the vault — resets auth status to Unauthenticated.
/// Emits a `security-lock` event so the frontend reacts immediately.
#[tauri::command]
pub async fn lock_vault(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
    app_handle: tauri::AppHandle,
) -> Result<(), String> {
    let vs = vault_state.read().await;
    lock_vault_inner(&vs, &agent_capability_path_in(&token_base_dir_for(&vs))).await?;
    let _ = app_handle.emit("security-lock", serde_json::json!({"reason": "user"}));
    Ok(())
}

/// Lock the vault and drop everything tied to the unlocked window: auth state,
/// capability tokens, pending approvals, the agent capability file, and the
/// in-memory plaintext seed + mnemonic (zeroized and cleared).
pub(super) async fn lock_vault_inner(
    vs: &VaultState,
    capability_path: &std::path::Path,
) -> Result<(), String> {
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    // Locks auth, revokes every capability token, cancels pending
    // approvals, and wipes plaintext seed/mnemonic from memory (C-2).
    let cancelled = vault.lock_and_wipe().await;
    if cancelled > 0 {
        tracing::info!("[auth] lock_vault cancelled {cancelled} pending approval(s)");
    }
    // The agent capability file must not outlive the unlock.
    if let Err(e) = clear_agent_capability(vault, &vs.agent_capability, capability_path) {
        tracing::warn!("[auth] lock_vault failed to remove agent capability: {e}");
    }
    tracing::info!("[auth] Vault locked by user (plaintext secrets wiped)");
    Ok(())
}

/// Confirm hardware authentication — routes through the FIDO2 / Biometric
/// engine and fails closed.
///
/// There is NO SoftwareAuth fallback: if the engine is unsupported or fails,
/// return an error and keep the user on the passphrase path (a failed/absent
/// biometric must never confirm hardware). After 5 PermissionDenied failures
/// native biometry is disabled for the session (passphrase remains available).
/// On success returns the confirmation plus a fresh capability token.
#[tauri::command]
pub async fn confirm_hardware(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
    app_handle: tauri::AppHandle,
) -> Result<HardwareConfirmation, String> {
    let vs = vault_state.read().await;

    // ── FIDO2 path (HardwareRequired) ─────────────────────────────────
    {
        let vault_guard = vs.vault.read().await;
        let vault = vault_guard.as_ref().ok_or("Vault not available")?;
        if vault.auth_manager.status() != auth_core::AuthStatus::HardwareRequired {
            // Not FIDO2 tier — fall through to biometric path
        } else {
            let fido2 = Arc::clone(&vs.fido2_authenticator);

            // Probe first (non-blocking)
            match fido2.probe() {
                auth_core::Fido2Status::DeviceNotFound => {
                    return Err("FIDO2 device not found — use your passphrase".into());
                }
                auth_core::Fido2Status::DeviceFound => { /* proceed */ }
                _ => return Err("Unexpected FIDO2 status".into()),
            }

            // Generate random 32-byte challenge
            let challenge: [u8; 32] = rand::random();

            // Spawn blocking HID I/O
            let result =
                tokio::task::spawn_blocking(move || fido2.authenticate(&challenge, 30_000))
                    .await
                    .map_err(|e| format!("FIDO2 task failed: {e}"))?
                    .map_err(|e| format!("FIDO2 error: {e} — use your passphrase"))?;

            match result {
                auth_core::Fido2Status::AssertionReceived(_sig) => {
                    // Need to re-acquire vault reference
                    drop(vault_guard);
                    let vault_guard = vs.vault.read().await;
                    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
                    vault
                        .hydrate_unlocked_secrets()
                        .await
                        .map_err(|e| format!("Failed to restore vault secrets: {e}"))?;
                    vault
                        .auth_manager
                        .confirm_hardware()
                        .map_err(|e| format!("Auth error: {e}"))?;
                    vault.auth_manager.touch();
                    let capability = vault.capabilities.issue_scoped(
                        auth_core::AuthStatus::BiometricUnlocked,
                        vault_core::capability::DEFAULT_SESSION_METHODS,
                    );
                    tracing::info!("[auth] FIDO2 authentication succeeded");
                    return Ok(HardwareConfirmation {
                        confirmed: true,
                        capability: Some(capability),
                    });
                }
                auth_core::Fido2Status::Timeout => {
                    tracing::warn!("[auth] FIDO2 timeout — locking vault");
                    drop(vault_guard);
                    let vault_guard = vs.vault.read().await;
                    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
                    let _ = vault.lock_and_wipe().await;
                    if let Err(e) = clear_agent_capability(
                        vault,
                        &vs.agent_capability,
                        &agent_capability_path_in(&token_base_dir_for(&vs)),
                    ) {
                        tracing::warn!(
                            "[auth] fido2 timeout failed to remove agent capability: {e}"
                        );
                    }
                    let _ = app_handle.emit(
                        "security-lock",
                        serde_json::json!({"reason": "fido2_timeout"}),
                    );
                    return Err("FIDO2 authentication timed out — use your passphrase".into());
                }
                _ => return Err("FIDO2 authentication failed — use your passphrase".into()),
            }
        }
    } // vault_guard dropped here — FIDO2 path done

    // ── Tier 1: Biometric path ─────────────────────────────────────────
    if vs
        .native_biometry_enabled
        .load(std::sync::atomic::Ordering::Acquire)
    {
        match vs
            .biometric_engine
            .verify(auth_core::AuthStatus::BiometricUnlocked)
        {
            Ok(()) => {
                // Success — reset failure counter via the tested policy.
                let policy = auth_core::BiometricPolicy::new();
                let (outcome, _) =
                    policy.classify(Ok(()), vs.biometric_failures.load(Ordering::Acquire));
                debug_assert_eq!(outcome, auth_core::BiometricOutcome::Success);
                vs.biometric_failures
                    .store(0, std::sync::atomic::Ordering::Release);
                let vault_guard = vs.vault.read().await;
                let vault = vault_guard.as_ref().ok_or("Vault not available")?;
                vault
                    .hydrate_unlocked_secrets()
                    .await
                    .map_err(|e| format!("Failed to restore vault secrets: {e}"))?;
                if !vault.auth_manager.status().can_sign() {
                    vault
                        .auth_manager
                        .try_biometric()
                        .map_err(|e| format!("Auth error: {e}"))?;
                }
                vault.auth_manager.touch();
                let capability = vault.capabilities.issue_scoped(
                    vault.auth_manager.status(),
                    vault_core::capability::DEFAULT_SESSION_METHODS,
                );
                tracing::info!("[auth] Biometric authentication succeeded");
                return Ok(HardwareConfirmation {
                    confirmed: true,
                    capability: Some(capability),
                });
            }
            Err(auth_core::AuthError::NotSupported) => {
                // Engine can't handle this — disable native biometry and fail
                // closed. NotSupported does NOT count as a user denial (policy
                // rule), but it must never fall back to SoftwareAuth.
                vs.native_biometry_enabled
                    .store(false, std::sync::atomic::Ordering::Release);
                tracing::warn!("[auth] Biometric engine not supported — staying on passphrase");
                return Err(
                    "Biometric authentication is not available on this device. Use your passphrase."
                        .into(),
                );
            }
            Err(auth_core::AuthError::PermissionDenied) => {
                // Route the failure through the tested lockout policy.
                let policy = auth_core::BiometricPolicy::new();
                let prev = vs.biometric_failures.load(Ordering::Acquire);
                let (outcome, count) =
                    policy.classify(Err(auth_core::AuthError::PermissionDenied), prev);
                vs.biometric_failures
                    .store(count, std::sync::atomic::Ordering::Release);
                match outcome {
                    auth_core::BiometricOutcome::LockedOut => {
                        vs.native_biometry_enabled
                            .store(false, std::sync::atomic::Ordering::Release);
                        return Err(
                            "Biometric authentication failed 5 times. Use your passphrase to unlock."
                                .into(),
                        );
                    }
                    _ => {
                        tracing::warn!("[auth] Biometric denied ({count}/5)");
                        return Err("Biometric authentication denied".into());
                    }
                }
            }
            Err(auth_core::AuthError::BiometricFailed(msg)) => {
                tracing::error!("[auth] Biometric error: {msg}");
                return Err(format!("Biometric error: {msg}"));
            }
            Err(e) => {
                return Err(format!("Biometric error: {e}"));
            }
        }
    }

    // No SoftwareAuth fallback: hardware confirmation fails closed and the user
    // stays on the passphrase path.
    Err(
        "Hardware confirmation is not available on this device. Use your passphrase to unlock."
            .into(),
    )
}

/// Get remaining security stats for the UI.
/// Returns `{ remaining_seconds: u32, auth_status: string }`.
#[tauri::command]
pub async fn get_security_stats(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<serde_json::Value, String> {
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    let remaining = vault.auth_manager.remaining_seconds();
    let status = vault.auth_manager.status().as_str();
    Ok(serde_json::json!({
        "remaining_seconds": remaining,
        "auth_status": status,
    }))
}
