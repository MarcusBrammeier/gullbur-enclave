//! Tauri command shared state, response types, and vault dispatch helpers.
//!
//! Split out of the original monolithic `commands.rs`; every item is re-exported
//! from `commands` so existing `commands::*` paths keep working.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::sync::RwLock;
use vault_core::Vault;

use super::ipc::ipc_token_base_dir;

/// Protected methods granted to the local agent MCP capability file.
///
/// Mirrors the protected subset of the MCP server's safe read-only default
/// agent allowlist (`crates/mcp-server/src/tools.rs::DEFAULT_AGENT_ALLOWLIST`):
/// balances/history/token balances only — never send/sign/export/account
/// creation. The minted token itself is scoped to this list (H-9), so a direct
/// IPC caller cannot use the agent token for anything else.
pub(super) const AGENT_CAPABILITY_METHODS: &[&str] = &[
    "vault.get_balance",
    "vault.get_transaction_history",
    "vault.token_balance",
];

/// Application state holding the vault engine + IPC lifecycle.
pub struct VaultState {
    pub vault: Arc<RwLock<Option<Vault>>>,
    pub ipc_port: u16,
    pub ipc_handle: Arc<RwLock<Option<tokio::task::JoinHandle<()>>>>,
    pub biometric_engine: Arc<dyn auth_core::BiometricEngine>,
    pub native_biometry_enabled: std::sync::atomic::AtomicBool,
    /// Consecutive biometric failure counter (resets on success)
    pub biometric_failures: std::sync::atomic::AtomicU8,
    pub fido2_authenticator: Arc<dyn auth_core::Fido2Authenticator>,
    /// Optional explicit directory for the IPC one-time auth token file
    /// (set from the Tauri app cache dir at startup; replaces the old
    /// process-global `TMPDIR` mutation).
    pub token_base_dir: Option<std::path::PathBuf>,
    /// Token last written by `grant_agent_capability`, remembered so
    /// `revoke_agent_capability` and lock can revoke exactly that capability.
    pub agent_capability: std::sync::Mutex<Option<String>>,
}

impl Default for VaultState {
    fn default() -> Self {
        Self {
            vault: Arc::new(RwLock::new(Some(Vault::new()))),
            ipc_port: 19876,
            ipc_handle: Arc::new(RwLock::new(None)),
            // Deny-by-default engines: no mock authenticator may ever unlock
            // the production vault. Platform backends are injected explicitly
            // via `with_biometric_engine` / `with_fido2_authenticator`.
            biometric_engine: Arc::new(auth_core::UnavailableEngine),
            native_biometry_enabled: std::sync::atomic::AtomicBool::new(true),
            biometric_failures: std::sync::atomic::AtomicU8::new(0),
            fido2_authenticator: Arc::new(auth_core::UnavailableFido2Authenticator),
            token_base_dir: None,
            agent_capability: std::sync::Mutex::new(None),
        }
    }
}

impl VaultState {
    /// Builder: inject a real biometric engine (desktop Touch ID / Android
    /// BiometricPrompt). Defaults to `UnavailableEngine` (fail closed).
    /// Mirrors the `Vault` key-provider seam so Android wires a
    /// Tauri-plugin-backed engine here.
    // #[allow(dead_code)] — consumed by the Android Tauri setup (not the desktop
    // build path, so the Rust compiler flags it unused here).
    #[allow(dead_code)]
    pub fn with_biometric_engine(mut self, engine: Arc<dyn auth_core::BiometricEngine>) -> Self {
        self.biometric_engine = engine;
        self
    }

    /// Builder: inject a real FIDO2 authenticator (YubiKey / Android FIDO2).
    /// Defaults to `UnavailableFido2Authenticator` (fail closed).
    #[allow(dead_code)]
    pub fn with_fido2_authenticator(
        mut self,
        auth: Arc<dyn auth_core::Fido2Authenticator>,
    ) -> Self {
        self.fido2_authenticator = auth;
        self
    }
}

/// Base directory for IPC token / agent-capability files, preferring the
/// explicit app cache dir passed by the Tauri shell and falling back to the
/// environment-derived default.
pub(super) fn token_base_dir_for(vs: &VaultState) -> std::path::PathBuf {
    vs.token_base_dir.clone().unwrap_or_else(ipc_token_base_dir)
}

/// Fill a `VaultStatus` snapshot from the currently shared vault state.
pub(super) async fn vault_status_from(vs: &VaultState, capability: Option<String>) -> VaultStatus {
    let vault_guard = vs.vault.read().await;
    let initialized = vault_guard
        .as_ref()
        .is_some_and(|vault| vault.initialized.load(Ordering::SeqCst));
    let tor_enabled = vault_guard
        .as_ref()
        .is_some_and(|vault| vault.tor_enabled());
    drop(vault_guard);
    VaultStatus {
        initialized,
        connected: vs.ipc_handle.read().await.is_some(),
        tor_enabled,
        active_plugins: vec!["btc".into(), "evm".into(), "xmr".into()],
        capability,
    }
}

/// Require an unlocked vault session for Tauri commands that mutate vault
/// state or expose account/approval data. Mirrors vault-core's auth guard:
/// checks the auto-lock timer first, then accepts any signing-capable status.
pub(super) fn require_unlocked_auth(auth: &auth_core::AuthManager) -> Result<(), String> {
    if auth.check_and_lock() {
        return Err("Unlock the wallet first".into());
    }
    match auth.status() {
        auth_core::AuthStatus::BiometricUnlocked | auth_core::AuthStatus::PasswordUnlocked => {
            Ok(())
        }
        _ => Err("Unlock the wallet first".into()),
    }
}

pub(super) fn require_unlocked(vault: &Vault) -> Result<(), String> {
    require_unlocked_auth(&vault.auth_manager)
}

/// Ensure the shared vault is restored in place from its persisted keystore
/// when it has not been initialized yet. Mutating in place (never swapping in
/// a brand-new `Vault`) keeps the IPC server bound to the same shared Arcs —
/// capability tokens minted on unlock keep working over WS IPC.
pub(super) async fn restore_vault_in_place(vault: &mut Vault) -> Result<(), String> {
    if !vault.initialized.load(Ordering::SeqCst) {
        vault
            .try_restore()
            .await
            .map_err(|e| format!("Failed to restore vault: {e}"))?;
    }
    Ok(())
}

// ── Response types ────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultStatus {
    pub initialized: bool,
    pub connected: bool,
    pub tor_enabled: bool,
    pub active_plugins: Vec<String>,
    /// Per-call capability token, present only on responses from a successful
    /// unlock command. Callers pass it back as `params.__capability` on protected calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
}

/// Result of `confirm_hardware`: whether the hardware confirmation succeeded and, when
/// it did, the fresh capability token minted for the unlocked window.
#[derive(Debug, Serialize, Deserialize)]
pub struct HardwareConfirmation {
    pub confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AccountInfo {
    pub id: String,
    pub network: String,
    pub address: String,
    pub balance: String,
}

/// Result of `grant_agent_capability`: the path of the `0600` capability file the
/// agent MCP server reads. The token itself is never returned to the webview.
#[derive(Debug, Serialize, Deserialize)]
pub struct AgentGrant {
    pub path: String,
}

// ── Vault IPC dispatch (single authorization story) ───────────────────────

/// Reserved params key carrying the per-call capability token. Mirrors
/// `ipc_core::handler::CAPABILITY_PARAM`; the vault-core `auth_guard` checks it
/// and strips it before the handler runs.
pub(super) const CAPABILITY_PARAM: &str = "__capability";

/// Pseudo-origin the desktop shell labels its own approval-gated requests with.
/// Passed through to the registered handler so `vault.create_account` /
/// `vault.sign_transaction` still surface the H4-A consent modal on desktop.
pub(super) const DESKTOP_ORIGIN: &str = "gullbur://desktop";

/// Merge the per-call capability token into params as `__capability` so the
/// vault-core dispatch guard sees exactly what the WebSocket client sends.
pub(super) fn with_capability(
    mut params: serde_json::Value,
    capability: Option<String>,
) -> serde_json::Value {
    if let Some(token) = capability
        && let Some(object) = params.as_object_mut()
    {
        object.insert(
            CAPABILITY_PARAM.to_string(),
            serde_json::Value::String(token),
        );
    }
    params
}

/// Dispatch a vault method + params through vault-core's registered handler map.
///
/// This is the SAME vault handler registry and the SAME `auth_rule` / `auth_guard`
/// capability check the WebSocket IPC server uses — there is no parallel
/// validation or handler body in the Tauri crate. RPC errors (e.g. `-32002`
/// missing/invalid capability) are flattened to the `String` error Tauri commands
/// return, with the numeric code preserved at the front.
pub(super) async fn dispatch_vault(
    vault: &Vault,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    vault
        .dispatch_registered(method, params)
        .await
        .map_err(|e| format!("{}: {}", e.code, e.message))
}
