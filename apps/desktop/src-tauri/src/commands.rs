use crate::isolation;
/// Tauri command handlers — the bridge between Svelte UI and Rust vault engine.
///
/// SECURITY: These commands route through the vault-core engine. The UI never
/// touches raw key material. All signing, key derivation, and cryptographic
/// operations happen exclusively in the Rust memory heap.
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tauri::Emitter;
use tauri::State;
use tokio::sync::RwLock;
use vault_core::Vault;
use vault_core::approval::ApprovalRequest;
use vault_core::ipc_handlers::auth_rule;

/// Protected methods granted to the local agent MCP capability file.
///
/// Mirrors the protected subset of the MCP server's safe read-only default
/// agent allowlist (`crates/mcp-server/src/tools.rs::DEFAULT_AGENT_ALLOWLIST`):
/// balances/history/token balances only — never send/sign/export/account
/// creation. The minted token itself is scoped to this list (H-9), so a direct
/// IPC caller cannot use the agent token for anything else.
const AGENT_CAPABILITY_METHODS: &[&str] = &[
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
fn token_base_dir_for(vs: &VaultState) -> std::path::PathBuf {
    vs.token_base_dir.clone().unwrap_or_else(ipc_token_base_dir)
}

/// Fill a `VaultStatus` snapshot from the currently shared vault state.
async fn vault_status_from(vs: &VaultState, capability: Option<String>) -> VaultStatus {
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
fn require_unlocked_auth(auth: &auth_core::AuthManager) -> Result<(), String> {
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

fn require_unlocked(vault: &Vault) -> Result<(), String> {
    require_unlocked_auth(&vault.auth_manager)
}

/// Ensure the shared vault is restored in place from its persisted keystore
/// when it has not been initialized yet. Mutating in place (never swapping in
/// a brand-new `Vault`) keeps the IPC server bound to the same shared Arcs —
/// capability tokens minted on unlock keep working over WS IPC.
async fn restore_vault_in_place(vault: &mut Vault) -> Result<(), String> {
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
const CAPABILITY_PARAM: &str = "__capability";

/// Pseudo-origin the desktop shell labels its own approval-gated requests with.
/// Passed through to the registered handler so `vault.create_account` /
/// `vault.sign_transaction` still surface the H4-A consent modal on desktop.
const DESKTOP_ORIGIN: &str = "gullbur://desktop";

/// Merge the per-call capability token into params as `__capability` so the
/// vault-core dispatch guard sees exactly what the WebSocket client sends.
fn with_capability(mut params: serde_json::Value, capability: Option<String>) -> serde_json::Value {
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
async fn dispatch_vault(
    vault: &Vault,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    vault
        .dispatch_registered(method, params)
        .await
        .map_err(|e| format!("{}: {}", e.code, e.message))
}

// ── Command Handlers ──────────────────────────────────────────────────────

#[tauri::command]
pub async fn get_vault_status(
    state: State<'_, Arc<RwLock<VaultState>>>,
    capability: Option<String>,
) -> Result<VaultStatus, String> {
    let vs = state.read().await;
    // Returning users: restore in place so status reports initialized (the UI
    // lands on /lock, not /onboarding) before the IPC server is launched.
    {
        let mut vault_guard = vs.vault.write().await;
        if let Some(vault) = vault_guard.as_mut() {
            restore_vault_in_place(vault).await?;
        }
    }
    let initialized = {
        let vault_guard = vs.vault.read().await;
        match vault_guard.as_ref() {
            Some(vault) => {
                let result = dispatch_vault(
                    vault,
                    "vault.status",
                    with_capability(json!({}), capability),
                )
                .await?;
                result
                    .get("initialized")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            }
            None => false,
        }
    };
    let ipc_running = vs.ipc_handle.read().await.is_some();
    let tor_enabled = {
        let vault_guard = vs.vault.read().await;
        vault_guard
            .as_ref()
            .is_some_and(|vault| vault.tor_enabled())
    };
    Ok(VaultStatus {
        initialized,
        connected: ipc_running,
        tor_enabled,
        active_plugins: vec!["btc".into(), "evm".into(), "xmr".into()],
        capability: None,
    })
}

#[tauri::command]
pub async fn approval_list(
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<Vec<ApprovalRequest>, String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    require_unlocked(vault)?;
    let queue = vault.approval_queue.read().await;
    Ok(queue.list_pending())
}

/// Respond to a pending approval request. `approved=true` grants the
/// operation; `approved=false` denies it (an optional `reason` is shown to
/// the caller). `expected_digest` binds the answer to the digest the UI
/// displayed: a mismatch refuses the response and leaves the request pending.
/// Returns `false` if the request no longer exists or the digest did not match.
#[tauri::command(rename_all = "snake_case")]
pub async fn approval_respond(
    id: String,
    approved: bool,
    reason: Option<String>,
    expected_digest: Option<String>,
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<bool, String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    require_unlocked(vault)?;
    let mut queue = vault.approval_queue.write().await;
    Ok(queue.respond_verified(&id, approved, reason, expected_digest.as_deref()))
}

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

/// Desktop adapter for `vault.create_account`: passes the desktop pseudo-origin so the
/// registered handler still runs the H4-A approval gate, then maps the handler's Account
/// JSON to the Tauri `AccountInfo` return shape.
async fn create_account_on(
    vault: &Vault,
    network: &str,
    index: u32,
    capability: Option<String>,
) -> Result<AccountInfo, String> {
    let params = with_capability(
        json!({
            "network": network,
            "index": index,
            "origin": DESKTOP_ORIGIN,
        }),
        capability,
    );
    let result = dispatch_vault(vault, "vault.create_account", params).await?;
    Ok(AccountInfo {
        id: result
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        network: result
            .get("network")
            .and_then(|v| v.as_str())
            .unwrap_or(network)
            .to_string(),
        address: result
            .get("address")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        balance: "0".into(),
    })
}

#[tauri::command]
pub async fn create_account(
    network: String,
    index: u32,
    capability: Option<String>,
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<AccountInfo, String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    create_account_on(vault, &network, index, capability).await
}

async fn get_balance_on(
    vault: &Vault,
    network: &str,
    address: &str,
    capability: Option<String>,
) -> Result<String, String> {
    let params = with_capability(
        json!({ "network": network, "address": address }),
        capability,
    );
    let result = dispatch_vault(vault, "vault.get_balance", params).await?;
    result
        .get("confirmed")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| "vault.get_balance returned no confirmed balance".to_string())
}

#[tauri::command]
pub async fn get_balance(
    network: String,
    address: String,
    capability: Option<String>,
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<String, String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    get_balance_on(vault, &network, &address, capability).await
}

/// Desktop adapter for `vault.sign_transaction`: the registered handler performs the
/// approval gate (desktop origin) and all validation/signing; the adapter only maps the
/// `{ signed_tx_hex }` response back to the Tauri command's hex-string shape.
async fn sign_transaction_on(
    vault: &Vault,
    network: &str,
    tx_hex: &str,
    key_id: &str,
    account_index: Option<u32>,
    capability: Option<String>,
) -> Result<String, String> {
    let params = with_capability(
        json!({
            "network": network,
            "tx_hex": tx_hex,
            "key_id": key_id,
            "account_index": account_index.unwrap_or(0),
            "origin": DESKTOP_ORIGIN,
        }),
        capability,
    );
    let result = dispatch_vault(vault, "vault.sign_transaction", params).await?;
    result
        .get("signed_tx_hex")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| "vault.sign_transaction returned no signed_tx_hex".to_string())
}

#[tauri::command]
pub async fn sign_transaction(
    network: String,
    tx_hex: String,
    _key_id: String,
    account_index: Option<u32>,
    capability: Option<String>,
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<String, String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    sign_transaction_on(
        vault,
        &network,
        &tx_hex,
        &_key_id,
        account_index,
        capability,
    )
    .await
}

async fn broadcast_transaction_on(
    vault: &Vault,
    network: &str,
    signed_tx_hex: &str,
    capability: Option<String>,
) -> Result<String, String> {
    let params = with_capability(
        json!({ "network": network, "signed_tx_hex": signed_tx_hex }),
        capability,
    );
    let result = dispatch_vault(vault, "vault.broadcast_transaction", params).await?;
    result
        .get("txid")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| "vault.broadcast_transaction returned no txid".to_string())
}

#[tauri::command]
pub async fn broadcast_transaction(
    network: String,
    signed_tx_hex: String,
    capability: Option<String>,
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<String, String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    broadcast_transaction_on(vault, &network, &signed_tx_hex, capability).await
}

async fn get_transaction_history_on(
    vault: &Vault,
    network: &str,
    address: &str,
    limit: Option<u32>,
    capability: Option<String>,
) -> Result<serde_json::Value, String> {
    let params = with_capability(
        json!({
            "network": network,
            "address": address,
            "limit": limit.unwrap_or(10),
        }),
        capability,
    );
    // The registry handler already returns the `{ "transactions": [...] }` shape
    // (txid/from/to/amount/blockHeight/timestamp/status) the Tauri command returned.
    dispatch_vault(vault, "vault.get_transaction_history", params).await
}

#[tauri::command]
pub async fn get_transaction_history(
    network: String,
    address: String,
    limit: Option<u32>,
    capability: Option<String>,
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<serde_json::Value, String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    get_transaction_history_on(vault, &network, &address, limit, capability).await
}

// ── Simulation ─────────────────────────────────────────────────

const SIMULATE_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Hard cap on a simulation RPC response body (256 KiB).
const SIMULATE_MAX_RESPONSE_BYTES: usize = 256 * 1024;

struct SimulateNetwork {
    rpc_url: &'static str,
    #[allow(dead_code)]
    chain_id: u64,
    is_testnet: bool,
}

fn simulate_network(network: &str) -> Option<SimulateNetwork> {
    let (rpc_url, chain_id, is_testnet) = match network {
        "ethereum" => ("https://ethereum-rpc.publicnode.com", 1u64, false),
        "arbitrum" => ("https://arbitrum-one-rpc.publicnode.com", 42161, false),
        "base" => ("https://base-rpc.publicnode.com", 8453, false),
        "polygon" => ("https://polygon-bor-rpc.publicnode.com", 137, false),
        "optimism" => ("https://optimism-rpc.publicnode.com", 10, false),
        "bnb" => ("https://bsc-rpc.publicnode.com", 56, false),
        "sepolia" => (
            "https://ethereum-sepolia-rpc.publicnode.com",
            11155111,
            true,
        ),
        _ => return None,
    };
    Some(SimulateNetwork {
        rpc_url,
        chain_id,
        is_testnet,
    })
}

/// Parse the decimal u128 transfer value into the `0x…` quantity the JSON-RPC
/// API expects. Invalid values are rejected explicitly — never coerced to 0.
fn parse_simulate_value(value: &str) -> Result<u128, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("Invalid transfer value: value is empty".into());
    }
    trimmed.parse::<u128>().map_err(|_| {
        format!("Invalid transfer value: expected an unsigned decimal integer, got {value:?}")
    })
}

/// Build the simulation HTTP client, routing through the `socks5h://` Tor proxy
/// when Tor is enabled.
fn build_simulate_client(proxy: Option<&str>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder().timeout(SIMULATE_RPC_TIMEOUT);
    if let Some(proxy_url) = proxy {
        let proxy =
            reqwest::Proxy::all(proxy_url).map_err(|e| format!("Invalid Tor proxy URL: {e}"))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))
}

/// Read a JSON-RPC response body with a hard size cap and explicit HTTP error.
async fn read_simulate_json(
    mut response: reqwest::Response,
    context: &str,
) -> Result<serde_json::Value, String> {
    let status = response.status();
    if !status.is_success() {
        return Err(format!("{context} failed: HTTP {status}"));
    }
    let mut body = Vec::new();
    loop {
        let chunk = response
            .chunk()
            .await
            .map_err(|e| format!("{context} read failed: {e}"))?;
        let Some(chunk) = chunk else { break };
        if body.len().saturating_add(chunk.len()) > SIMULATE_MAX_RESPONSE_BYTES {
            return Err(format!(
                "{context} response exceeded {SIMULATE_MAX_RESPONSE_BYTES} bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|e| format!("{context} response invalid: {e}"))
}

async fn simulate_transfer_on(
    vault: &Vault,
    network: &str,
    from: &str,
    to: &str,
    value: &str,
) -> Result<serde_json::Value, String> {
    require_unlocked(vault)?;
    let spec = simulate_network(network)
        .ok_or_else(|| format!("Unsupported network for simulation: {network}"))?;

    if !spec.is_testnet {
        if vault.testnet_only_enabled().await {
            return Err(format!(
                "network '{network}' is mainnet; disable testnet-only mode to use it"
            ));
        }
        let gate = vault
            .data_dir()
            .map(vault_core::beta_gate::BetaGate::new)
            .unwrap_or_else(vault_core::beta_gate::BetaGate::default_home);
        if !gate.acknowledged() {
            return Err(vault_core::beta_gate::mainnet_locked_message());
        }
    }

    let value_units = parse_simulate_value(value)?;

    // Honour the Tor preference: fail closed if Tor is enabled but no proxy
    // URL can be resolved rather than silently connecting directly.
    let proxy =
        if vault.tor_enabled() {
            Some(vault.tor.proxy_url().ok_or_else(|| {
                "Tor is enabled but the SOCKS5 proxy URL is unavailable".to_string()
            })?)
        } else {
            None
        };
    let client = build_simulate_client(proxy.as_deref())?;

    // Build eth_call params
    let tx_obj = serde_json::json!({
        "from": from,
        "to": to,
        "value": format!("0x{value_units:x}"),
    });

    let rpc_url = spec.rpc_url;

    // Step 1: eth_estimateGas
    let gas_used: u64 = {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "eth_estimateGas",
            "params": [tx_obj.clone()],
            "id": 1,
        });
        let resp = client
            .post(rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("Gas estimation HTTP failed: {e}"))?;
        let json = read_simulate_json(resp, "Gas estimation").await?;
        if let Some(err) = json.get("error") {
            let msg = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            return Err(format!("Gas estimation failed: {msg}"));
        }
        let hex = json
            .get("result")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Gas estimation failed: missing result".to_string())?;
        u64::from_str_radix(hex.trim_start_matches("0x"), 16)
            .map_err(|_| format!("Gas estimation failed: invalid result {hex:?}"))?
    };

    // Step 2: eth_call (latest block) to check for revert
    let (success, return_data) = {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "eth_call",
            "params": [tx_obj, "latest"],
            "id": 2,
        });
        let resp = client
            .post(rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("eth_call HTTP failed: {e}"))?;
        let json = read_simulate_json(resp, "eth_call").await?;
        if let Some(err) = json.get("error") {
            let msg = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("reverted");
            (false, format!("reverted: {msg}"))
        } else {
            let hex = json.get("result").and_then(|v| v.as_str()).unwrap_or("0x");
            (true, hex.to_string())
        }
    };

    Ok(serde_json::json!({
        "success": success,
        "gasUsed": gas_used,
        "gasEstimate": format!("{}", gas_used),
        "returnData": return_data,
        "revertReason": if success { serde_json::Value::Null } else { serde_json::Value::String(return_data) },
    }))
}

/// Simulate an EVM transfer via eth_call before signing.
/// Takes simple params (network, from, to, value) — no raw tx hex needed.
/// Returns gas estimate and revert check result.
#[tauri::command]
pub async fn simulate_transfer(
    network: String,
    from: String,
    to: String,
    value: String,
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<serde_json::Value, String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    simulate_transfer_on(vault, &network, &from, &to, &value).await
}

#[tauri::command]
pub async fn list_accounts(
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<Vec<AccountInfo>, String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    let status = dispatch_vault(vault, "vault.status", json!({})).await?;
    let accounts = status
        .get("accounts")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    Ok(accounts
        .into_iter()
        .map(|account| AccountInfo {
            id: account
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            network: account
                .get("network")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            address: account
                .get("address")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            balance: "0".into(),
        })
        .collect())
}

/// Launch the IPC server bound to the SAME shared `Vault` that `get_vault_status`
/// / unlock commands operate on (restored in place on cold start). Returning
/// users therefore see initialized=true and land on /lock, and capability
/// tokens minted by the Tauri unlock commands verify over WS IPC because both
/// surfaces share this vault's Arcs and `CapabilityAuthority`.
#[tauri::command]
pub async fn launch_ipc_server(state: State<'_, Arc<RwLock<VaultState>>>) -> Result<u16, String> {
    let vs = state.read().await;
    {
        let handle_guard = vs.ipc_handle.read().await;
        if handle_guard.is_some() {
            return Ok(vs.ipc_port); // already running
        }
    }

    let mut vault_guard = vs.vault.write().await;
    let vault = vault_guard.as_mut().ok_or("Vault not available")?;
    // Cold start: restore the shared vault in place BEFORE binding the server,
    // so the WS handler map gets the same seed/mnemonic/initialized Arcs.
    restore_vault_in_place(vault).await?;
    let port = vs.ipc_port;
    vault
        .launch_with_token_dir(port, None, vs.token_base_dir.clone())
        .await
        .map_err(|e| e.to_string())?;

    // Take the real IPC handle from vault and track it in VaultState
    let mut handle_guard = vs.ipc_handle.write().await;
    *handle_guard = vault.take_ipc_handle();
    Ok(port)
}

// ── Isolation Pattern Commands ──────────────────────────────────────────────

/// SECURITY (H2): return the one-time IPC auth token to the trusted frontend.
/// The frontend opens a raw WebSocket to ws://127.0.0.1:{port} and must present
/// this token to authenticate (the server no longer trusts a bare loopback
/// "hello"). The token is written by the IPC server to a `gullbur-auth-*.token`
/// file; we read the newest one and return its (trimmed) contents. This is the
/// trusted in-app delivery path for the token (the webview is part of the app,
/// protected by Tauri's origin + CSP), so a same-host third process cannot
/// obtain it.
#[tauri::command]
pub async fn get_ipc_auth_token(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<String, String> {
    let vs = vault_state.read().await;
    let base = token_base_dir_for(&vs);
    drop(vs);

    let entries = std::fs::read_dir(&base).map_err(|e| format!("read token dir: {e}"))?;
    let mut newest: Option<(std::time::SystemTime, std::path::PathBuf)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("gullbur-auth-") || !name.ends_with(".token") {
            continue;
        }
        let mtime = entry.metadata().ok().and_then(|m| m.modified().ok());
        let Some(mtime) = mtime else { continue };
        if newest.as_ref().map(|(t, _)| mtime > *t).unwrap_or(true) {
            newest = Some((mtime, entry.path()));
        }
    }
    let Some((_, path)) = newest else {
        return Err("no IPC auth token file found — is the IPC server running?".into());
    };
    std::fs::read_to_string(&path)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("read token file: {e}"))
}

/// Current process uid (Linux `/proc`, else the home directory owner).
fn current_uid() -> Option<u32> {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:")
                && let Some(first) = rest.split_whitespace().next()
                && let Ok(uid) = first.parse::<u32>()
            {
                return Some(uid);
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(home) = std::env::var_os("HOME")
            && let Ok(meta) = std::fs::metadata(home)
        {
            return Some(meta.uid());
        }
    }
    None
}

/// Dedicated per-user temp directory (`<tmp>/gullbur-<uid>`); never the shared
/// temp root itself.
fn dedicated_temp_dir() -> std::path::PathBuf {
    let suffix = current_uid()
        .map(|uid| format!("gullbur-{uid}"))
        .unwrap_or_else(|| "gullbur".to_string());
    std::env::temp_dir().join(suffix)
}

/// Resolve the base directory for IPC token files.
///
/// Mirrors `ipc-core::server` and the extension relay / MCP client:
/// `$XDG_RUNTIME_DIR` (user-private) → `$TMPDIR/gullbur-<uid>` (dedicated
/// subdirectory, never the shared temp root) → `~/.gullbur/ipc-tokens` →
/// `<tmp>/gullbur-<uid>`.
fn resolve_token_base_dir(
    xdg_runtime_dir: Option<std::ffi::OsString>,
    tmpdir: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> std::path::PathBuf {
    if let Some(xdg) = xdg_runtime_dir {
        return std::path::PathBuf::from(xdg);
    }
    if let Some(tmp) = tmpdir {
        let suffix = current_uid()
            .map(|uid| format!("gullbur-{uid}"))
            .unwrap_or_else(|| "gullbur".to_string());
        return std::path::PathBuf::from(tmp).join(suffix);
    }
    if let Some(home) = home {
        return std::path::PathBuf::from(home)
            .join(".gullbur")
            .join("ipc-tokens");
    }
    dedicated_temp_dir()
}

fn ipc_token_base_dir() -> std::path::PathBuf {
    resolve_token_base_dir(
        std::env::var_os("XDG_RUNTIME_DIR"),
        std::env::var_os("TMPDIR"),
        std::env::var_os("HOME"),
    )
}

/// Name of the agent capability file, placed next to the `gullbur-auth-*.token`
/// files so the MCP server can be pointed at it with `--capability-file`.
const AGENT_CAPABILITY_FILE: &str = "agent-capability.token";

fn agent_capability_path_in(base: &std::path::Path) -> std::path::PathBuf {
    base.join(AGENT_CAPABILITY_FILE)
}

/// Write `token` to `path` with owner-only permissions: parent directory `0700`
/// (created if needed), file `0600`, truncated on rewrite.
fn write_agent_capability_file(path: &std::path::Path, token: &str) -> Result<(), String> {
    use std::io::Write;

    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    // Never chmod a shared directory such as `/tmp` or `/` to 0700.
    if dir == std::path::Path::new("/") || dir == std::env::temp_dir() {
        return Err(format!(
            "refusing to store agent capability in shared directory {}",
            dir.display()
        ));
    }
    if let Ok(meta) = std::fs::metadata(dir) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o002 != 0 {
                return Err(format!(
                    "refusing to store agent capability in world-writable directory {}",
                    dir.display()
                ));
            }
        }
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("create agent capability dir {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod agent capability dir {}: {e}", dir.display()))?;
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("open agent capability file {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // `mode(0o600)` only applies when the file is created; tighten an
        // existing file (or one created under a permissive umask) too.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod agent capability file {}: {e}", path.display()))?;
    }
    file.write_all(token.as_bytes())
        .map_err(|e| format!("write agent capability file {}: {e}", path.display()))?;
    Ok(())
}

/// Remove the agent capability file, ignoring `NotFound`.
fn remove_agent_capability_file(path: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "remove agent capability file {}: {e}",
            path.display()
        )),
    }
}

/// Revoke the remembered agent capability (if any) and delete its file.
fn clear_agent_capability(
    vault: &Vault,
    agent_capability: &std::sync::Mutex<Option<String>>,
    path: &std::path::Path,
) -> Result<(), String> {
    let remembered = agent_capability
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(token) = remembered {
        vault.capabilities.revoke(&token);
    }
    remove_agent_capability_file(path)
}

/// Grant an agent capability: mint at the current unlocked level, write it to
/// `path` (0600), and remember it so revoke/lock can target it.
fn grant_agent_capability_in(
    vault: &Vault,
    agent_capability: &std::sync::Mutex<Option<String>>,
    path: &std::path::Path,
) -> Result<AgentGrant, String> {
    let status = vault.auth_manager.status();
    if !matches!(
        status,
        auth_core::AuthStatus::BiometricUnlocked | auth_core::AuthStatus::PasswordUnlocked
    ) {
        return Err("Unlock the wallet first".into());
    }
    let token = vault
        .capabilities
        .issue_scoped(status, AGENT_CAPABILITY_METHODS);
    if let Err(e) = write_agent_capability_file(path, &token) {
        vault.capabilities.revoke(&token);
        return Err(e);
    }
    let previous = agent_capability
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .replace(token);
    if let Some(previous) = previous {
        // Re-granting replaces the previous token; it must stop working.
        vault.capabilities.revoke(&previous);
    }
    Ok(AgentGrant {
        path: path.display().to_string(),
    })
}

fn revoke_agent_capability_in(
    vault: &Vault,
    agent_capability: &std::sync::Mutex<Option<String>>,
    path: &std::path::Path,
) -> Result<(), String> {
    clear_agent_capability(vault, agent_capability, path)
}

#[tauri::command]
pub async fn grant_agent_capability(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<AgentGrant, String> {
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    grant_agent_capability_in(
        vault,
        &vs.agent_capability,
        &agent_capability_path_in(&token_base_dir_for(&vs)),
    )
}

#[tauri::command]
pub async fn revoke_agent_capability(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<(), String> {
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    revoke_agent_capability_in(
        vault,
        &vs.agent_capability,
        &agent_capability_path_in(&token_base_dir_for(&vs)),
    )
}

/// Isolation dispatch surface. The one-time key-exchange command
/// (`__get_isolation_key`) is intentionally NOT registered on the main-window
/// Tauri command surface: a key reachable from the main webview gives no
/// isolation guarantee (audit H24). With no key delivery the encrypted
/// isolation bridge is inert; the live UI uses the authenticated WS IPC. Keep
/// this handler only for the registry dispatch path it documents.
#[tauri::command]
pub async fn isolation_invoke(
    isolation: State<'_, Arc<isolation::IsolationState>>,
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
    method: String,
    encrypted: isolation::EncryptedPayload,
) -> Result<serde_json::Value, String> {
    // Decrypt the payload
    let args = isolation.decrypt(&encrypted).await?;

    // Dispatch to the appropriate handler
    let result = dispatch_method(&method, &args, &vault_state).await?;

    // Encrypt the response (fail-closed once a session key was sent)
    isolation::maybe_encrypt_response(&isolation, &result).await
}

/// Map a name arriving over the isolation bridge to one of the registered vault IPC
/// methods. The registry is the whole surface: only the 13 methods in `AUTH_TABLE`
/// (plus the legacy bare aliases for seven of them) are reachable; anything else —
/// `launch_ipc_server` included — is rejected.
fn isolation_registry_method(method: &str) -> Option<&str> {
    let canonical = match method {
        "get_vault_status" => "vault.status",
        "initialize_vault" => "vault.initialize",
        "create_account" => "vault.create_account",
        "get_balance" => "vault.get_balance",
        "sign_transaction" => "vault.sign_transaction",
        "broadcast_transaction" => "vault.broadcast_transaction",
        "get_transaction_history" => "vault.get_transaction_history",
        other => other,
    };
    auth_rule(canonical).map(|_| canonical)
}

/// Dispatch a decrypted isolation call through the same registered vault handler map
/// and `auth_rule` / `auth_guard` capability check the WS server uses. There are no
/// per-method handler bodies or parallel validation arms here any more.
async fn dispatch_method(
    method: &str,
    args: &serde_json::Value,
    vault_state: &State<'_, Arc<RwLock<VaultState>>>,
) -> Result<serde_json::Value, String> {
    let canonical =
        isolation_registry_method(method).ok_or_else(|| format!("Unknown method: {method}"))?;
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    dispatch_vault(vault, canonical, args.clone()).await
}

// ── Tor Daemon Commands ──────────────────────────────────────────────────────

/// Toggle the Tor SOCKS5 proxy preference and plugin HTTP routing on or off.
///
/// Delegates to `vault.set_tor_enabled`, which persists `tor.json`, applies
/// (or clears) the SOCKS5 proxy on every plugin's reqwest client, best-effort
/// starts/stops the managed tor-daemon, and returns the honest status.
/// Returns whether the preference is now enabled.
#[tauri::command]
pub async fn toggle_tor(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
    enabled: bool,
) -> Result<bool, String> {
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    require_unlocked(vault)?;

    let status = vault
        .set_tor_enabled(enabled)
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!(
        "[tor] preference={} wired={} proxy={:?} daemon_running={} last_error={:?}",
        status.enabled,
        status.wired,
        status.proxy,
        status.daemon_running,
        status.last_error
    );
    Ok(status.enabled)
}

/// Set testnet-only enforcement in the engine. While true, mainnet
/// create-account / sign / broadcast are rejected.
#[tauri::command]
pub async fn set_testnet_only(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
    enabled: bool,
) -> Result<bool, String> {
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    require_unlocked(vault)?;
    vault
        .set_testnet_only(enabled)
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!("[testnet-only] enforcement set to {enabled}");
    Ok(enabled)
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
async fn lock_vault_inner(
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

// ── Account Management ──────────────────────────────────────────────────────

/// Rename an account label through the encrypted store
/// (`vault.set_account_label`). Resolves the account id from the unlocked
/// vault status by `(network, address)` and requires a capability token.
#[tauri::command]
pub async fn rename_account(
    network: String,
    address: String,
    label: String,
    capability: Option<String>,
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<(), String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    let status = dispatch_vault(
        vault,
        "vault.status",
        with_capability(json!({}), capability.clone()),
    )
    .await?;
    let account_id = status
        .get("accounts")
        .and_then(|value| value.as_array())
        .and_then(|accounts| {
            accounts.iter().find_map(|account| {
                let account_network = account.get("network").and_then(|v| v.as_str());
                let account_address = account.get("address").and_then(|v| v.as_str());
                if account_network == Some(network.as_str())
                    && account_address.is_some_and(|a| a.eq_ignore_ascii_case(address.trim()))
                {
                    account
                        .get("id")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| format!("account not found for {network} {address}"))?;
    dispatch_vault(
        vault,
        "vault.set_account_label",
        with_capability(
            json!({ "account_id": account_id, "label": label }),
            capability,
        ),
    )
    .await?;
    Ok(())
}

// ── Bug Reporter ────────────────────────────────────────────────────────────

/// Build a GitHub issue URL with the sanitized crash payload and open it
/// in the user's default browser.
///
/// SAFETY: The reporter strips PII (local paths, IPs, hex key material)
/// before URL-encoding the markdown body. No seed data, keys, or
/// transaction details are ever included.
#[tauri::command]
pub async fn webview_log(level: String, message: String) -> Result<(), String> {
    // Bridge: route frontend console.* into the native/Rust log so WebView
    // errors surface in the terminal (desktop) and logcat (Android), not just
    // the web inspector. Best-effort — never fails the caller.
    let msg = format!("[webview:{level}] {message}");
    match level.as_str() {
        "error" | "warn" => {
            tracing::warn!("{msg}");
        }
        _ => {
            tracing::info!("{msg}");
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn report_bug(
    description: Option<String>,
    app_handle: tauri::AppHandle,
) -> Result<String, String> {
    use std::sync::LazyLock;
    use std::sync::Mutex;

    static LAST_CRASH: LazyLock<Mutex<Option<serde_json::Value>>> =
        LazyLock::new(|| Mutex::new(None));

    let mut body = String::new();
    body.push_str("## Bug Report\n\n");

    if let Some(desc) = &description {
        body.push_str(&format!("**Description:** {desc}\n\n"));
    }

    // Inject crash report if one exists
    if let Ok(guard) = LAST_CRASH.lock()
        && let Some(ref crash) = *guard
    {
        let sanitized = sanitize_crash_report(crash);
        body.push_str(&format!(
            "### Crash Report\n\n```json\n{}\n```\n\n",
            serde_json::to_string_pretty(&sanitized).unwrap_or_default()
        ));
    }

    // Read and rotate crash files from disk
    let crash_dir = gullbur_homedir::home_dir()
        .unwrap_or_default()
        .join(".gullbur")
        .join("crashes");

    if let Ok(entries) = std::fs::read_dir(&crash_dir) {
        let mut crash_files: Vec<_> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .collect();
        crash_files.sort_by_key(|e| e.path());
        // Take the most recent crash
        if let Some(latest) = crash_files.pop()
            && let Ok(raw) = std::fs::read_to_string(latest.path())
            && let Ok(crash) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            let sanitized = sanitize_crash_report(&crash);
            if let Ok(mut guard) = LAST_CRASH.lock() {
                *guard = Some(crash.clone());
            }
            body.push_str(&format!(
                "### Crash Report\n\n```json\n{}\n```\n\n",
                serde_json::to_string_pretty(&sanitized).unwrap_or_default()
            ));
        }
    }

    body.push_str("### Environment\n\n");
    body.push_str(&format!(
        "- **Version:** {}\n- **OS:** {} {}\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    ));

    // Build the GitHub issue URL
    // Build the GitHub issue URL
    let repo = "MarcusBrammeier/gullbur-enclave";
    let base_url = format!("https://github.com/{repo}/issues/new");

    // Build final URL with URL-encoded body
    let title = urlencoding("Bug Report: [describe the issue]");
    let labels = urlencoding("bug");
    let encoded_body = urlencoding(&body);
    let issue_url = format!("{base_url}?title={title}&labels={labels}&body={encoded_body}");

    // Open in default browser using tauri-plugin-shell
    use tauri_plugin_shell::ShellExt;
    let shell = app_handle.shell();
    #[allow(deprecated)]
    let _ = shell.open(&issue_url, None);

    Ok(issue_url)
}

fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "passphrase",
        "passcode",
        "password",
        "mnemonic",
        "seed",
        "capability",
        "private",
        "secret",
        "token",
        "authorization",
        "apikey",
        "api_key",
        "cookie",
        "credential",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn looks_like_fs_path(word: &str) -> bool {
    word.starts_with('/')
        || word.starts_with("./")
        || word.starts_with("../")
        || word.starts_with("~/")
        || word.starts_with("$HOME/")
        || word.starts_with("\\\\")
        || (word.len() >= 3
            && word.as_bytes()[1] == b':'
            && (word.as_bytes()[2] == b'\\' || word.as_bytes()[2] == b'/'))
}

fn sanitize_text_word(word: &str, redact_next: &mut bool) -> String {
    let trimmed = word.trim_matches(|c: char| {
        matches!(
            c,
            '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '"' | '\''
        )
    });
    if *redact_next {
        *redact_next = false;
        return "[REDACTED]".to_string();
    }
    if trimmed.eq_ignore_ascii_case("bearer") || trimmed.eq_ignore_ascii_case("basic") {
        *redact_next = true;
        return word.to_string();
    }
    if let Some((key, _)) = trimmed.split_once('=')
        && is_secret_key(key)
    {
        return format!("{key}=[REDACTED]");
    }
    if !looks_like_fs_path(trimmed)
        && let Some((key, value)) = trimmed.split_once(':')
        && is_secret_key(key)
    {
        if value.is_empty() {
            *redact_next = true;
            return word.to_string();
        }
        return format!("{key}:[REDACTED]");
    }
    if looks_like_fs_path(trimmed) {
        if trimmed.contains(':') && trimmed.contains(".rs") {
            // Keep the source filename:line but strip the absolute prefix.
            return trimmed.rsplit('/').next().unwrap_or(trimmed).to_string();
        }
        return "$PATH".to_string();
    }
    if trimmed.len() >= 32 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        // 32+ hex chars look like keys, seeds, capability tokens or digests.
        return "[REDACTED]".to_string();
    }
    if trimmed.starts_with("eyJ") && trimmed.len() >= 20 {
        // JWT / base64url token.
        return "[REDACTED]".to_string();
    }
    if trimmed.len() >= 40 && trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
        // Long opaque token / base58 key material.
        return "[REDACTED]".to_string();
    }
    if is_ip_address(trimmed) {
        return "[REDACTED]".to_string();
    }
    word.to_string()
}

/// Sanitize PII from a crash report JSON value.
/// Strips: secret-bearing object keys, local filesystem paths, IP addresses,
/// token/secret assignments, JWTs, long hex/key material, and the full tail of
/// any line containing a mnemonic/seed/private-key/keystore/passphrase marker.
/// Multi-line 12/24-word mnemonic sequences are dropped entirely.
pub(crate) fn sanitize_crash_report(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => {
            let mut s = s.clone();
            // Remove home directory paths
            if let Some(home) = gullbur_homedir::home_dir() {
                let home_str = home.to_string_lossy();
                s = s.replace(&*home_str, "$HOME");
            }
            serde_json::Value::String(sanitize_text_block(&s))
        }
        serde_json::Value::Object(map) => {
            let sanitized: serde_json::Map<_, _> = map
                .iter()
                .map(|(k, v)| {
                    let value = if is_secret_key(k) {
                        serde_json::Value::String("[REDACTED]".to_string())
                    } else {
                        sanitize_crash_report(v)
                    };
                    (k.clone(), value)
                })
                .collect();
            serde_json::Value::Object(sanitized)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(sanitize_crash_report).collect())
        }
        other => other.clone(),
    }
}

/// Line-level secret markers. Any line containing one masks everything after
/// the marker to end-of-line (conservative — the value may contain spaces).
const SECRET_LINE_MARKERS: &[&str] = &[
    "mnemonic",
    "seed",
    "private key",
    "private_key",
    "privatekey",
    "keystore",
    "passphrase",
    "password",
];

fn find_secret_marker(line: &str) -> Option<(usize, usize)> {
    let lower = line.to_ascii_lowercase();
    let mut best: Option<(usize, usize)> = None;
    for marker in SECRET_LINE_MARKERS {
        if let Some(index) = lower.find(marker) {
            let candidate = (index, marker.len());
            if best.is_none_or(|(b, _)| index < b) {
                best = Some(candidate);
            }
        }
    }
    best
}

/// True for a line that is only lowercase mnemonic-like words (no punctuation,
/// digits or mixed case). Returns the word count.
fn mnemonic_word_count(line: &str) -> Option<usize> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.bytes().all(|b| b.is_ascii_lowercase() || b == b' ') {
        return None;
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if words
        .iter()
        .all(|word| (3..=8).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase()))
    {
        Some(words.len())
    } else {
        None
    }
}

fn sanitize_line_words(line: &str) -> String {
    let indent_len = line.len() - line.trim_start().len();
    let indent = &line[..indent_len];
    let mut redact_next = false;
    let mut changed = false;
    let cleaned: Vec<String> = line
        .split_whitespace()
        .map(|word| {
            let sanitized = sanitize_text_word(word, &mut redact_next);
            if sanitized != word {
                changed = true;
            }
            sanitized
        })
        .collect();
    if changed {
        format!("{indent}{}", cleaned.join(" "))
    } else {
        line.to_string()
    }
}

/// Sanitize a multi-line crash-report string: preserve normal text and line
/// structure while dropping multi-line 12/24-word mnemonic sequences and
/// masking the entire tail of any secret-marker line.
fn sanitize_text_block(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut index = 0usize;

    while index < lines.len() {
        let line = lines[index];

        // Drop a contiguous run of mnemonic-word-only lines totalling exactly
        // 12 or 24 words (e.g. a phrase wrapped over several lines). Start at
        // each line so a phrase embedded next to word-only crash text is still
        // found.
        if mnemonic_word_count(line).is_some() {
            let mut probe = index;
            let mut total = 0usize;
            let mut found_end = None;
            while probe < lines.len() {
                let Some(count) = mnemonic_word_count(lines[probe]) else {
                    break;
                };
                if total + count > 24 {
                    break;
                }
                total += count;
                probe += 1;
                if total == 12 || total == 24 {
                    found_end = Some(probe);
                    break;
                }
            }
            if let Some(end) = found_end {
                index = end;
                continue;
            }
        }

        if let Some((marker_start, marker_len)) = find_secret_marker(line) {
            let prefix = sanitize_line_words(&line[..marker_start]);
            let marker_end = marker_start + marker_len;
            // Preserve an immediately-following key delimiter (`:`/`=`) or the
            // rest of the key name (e.g. `seed_hex=`) but never the value.
            let mut keep_end = marker_end;
            let rest = &line[marker_end..];
            if let Some(delim_offset) = rest.find([':', '=']) {
                let candidate = &rest[..delim_offset];
                if !candidate.chars().any(char::is_whitespace) {
                    keep_end = marker_end + delim_offset + 1;
                }
            } else if let Some(space_offset) = rest.find(char::is_whitespace) {
                // Key name with suffix (e.g. `seed_hex=...` handled above);
                // otherwise keep just the marker token.
                let token = &rest[..space_offset];
                if !token.is_empty()
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    keep_end = marker_end + space_offset;
                }
            }
            let kept = &line[marker_start..keep_end];
            let tail = &line[keep_end..];
            let has_tail = !tail.trim().is_empty();
            let joined = if prefix.trim().is_empty() {
                kept.to_string()
            } else {
                let separator = if line[..marker_start].ends_with(char::is_whitespace) {
                    " "
                } else {
                    ""
                };
                format!("{}{separator}{kept}", prefix.trim_end())
            };
            if has_tail {
                out.push(format!("{joined} [REDACTED]"));
            } else {
                out.push(joined);
            }

            // A bare marker line (`mnemonic:`) followed by word-only lines is a
            // wrapped phrase: consume and drop those continuation lines.
            if tail.trim().is_empty() || tail.trim().chars().all(|c| matches!(c, ':' | '=')) {
                let mut probe = index + 1;
                let mut consumed = 0usize;
                while probe < lines.len() {
                    let Some(count) = mnemonic_word_count(lines[probe]) else {
                        break;
                    };
                    if consumed + count > 24 {
                        break;
                    }
                    consumed += count;
                    probe += 1;
                    if consumed == 12 || consumed == 24 {
                        break;
                    }
                }
                index = probe;
                continue;
            }
            index += 1;
            continue;
        }

        out.push(sanitize_line_words(line));
        index += 1;
    }

    out.join("\n")
}

/// Crude IP-address detector for sanitization.
fn is_ip_address(s: &str) -> bool {
    // IPv4: 4 octets separated by dots
    if s.chars().filter(|&c| c == '.').count() == 3
        && s.split('.').all(|octet| octet.parse::<u8>().is_ok())
    {
        return true;
    }
    // IPv6: contains at least two colons and only hex-ish chars + colons
    if s.contains("::") || s.chars().filter(|&c| c == ':').count() >= 2 {
        let hex_colon: Vec<char> = "0123456789abcdefABCDEF:".chars().collect();
        if s.chars().all(|c| hex_colon.contains(&c)) && s.len() >= 3 {
            return true;
        }
    }
    false
}

/// Percent-encode a string for use in a URL query parameter.
fn urlencoding(input: &str) -> String {
    let mut result = String::with_capacity(input.len() * 3 / 2);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                result.push(byte as char);
            }
            b' ' => result.push_str("%20"),
            other => {
                result.push_str(&format!("%{other:02X}"));
            }
        }
    }
    result
}

// ── Vault File Management ───────────────────────────────────────────────

/// Replace the active vault with a newly imported instance and rebind the IPC
/// server to it. Replacing `vs.vault` WITHOUT restarting the server leaves the
/// old IPC handler map pointing at the previous vault's Arcs (split brain);
/// this helper stops the old server first and relaunches it against the new
/// shared vault when it was running.
async fn install_imported_vault(vs: &VaultState, vault: Vault) -> Result<(), String> {
    let agent_path = agent_capability_path_in(&token_base_dir_for(vs));
    {
        let old_guard = vs.vault.read().await;
        if let Some(old) = old_guard.as_ref() {
            let _ = clear_agent_capability(old, &vs.agent_capability, &agent_path);
            old.capabilities.revoke_all();
        }
    }
    let was_running = vs.ipc_handle.read().await.is_some();
    if let Some(handle) = vs.ipc_handle.write().await.take() {
        handle.abort();
        // Let the aborted server task drop its listener/token before rebinding
        // the same fixed port for the newly installed vault.
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    *vs.vault.write().await = Some(vault);
    if was_running {
        let mut guard = vs.vault.write().await;
        let active = guard.as_mut().ok_or("Vault not available")?;
        active
            .launch_with_token_dir(vs.ipc_port, None, vs.token_base_dir.clone())
            .await
            .map_err(|e| format!("Failed to rebind IPC server: {e}"))?;
        let handle = active.take_ipc_handle();
        *vs.ipc_handle.write().await = handle;
    }
    Ok(())
}

/// Human-approval gate for replacing an existing (initialized) vault with an
/// imported keystore. A fresh/uninitialized vault is the pre-unlock onboarding
/// import path and needs no existing-session consent; replacing a live vault
/// requires the vault to be unlocked and a digest-bound approval.
async fn approve_keystore_replacement_with(
    initialized: bool,
    approval_queue: &Arc<RwLock<vault_core::approval::ApprovalQueue>>,
    auth_manager: &Arc<auth_core::AuthManager>,
    method: &str,
    source: &str,
) -> Result<(), String> {
    if !initialized {
        return Ok(());
    }
    require_unlocked_auth(auth_manager)?;
    let mut summary = std::collections::HashMap::new();
    summary.insert(
        "purpose".into(),
        "Replace the active vault with an imported keystore".into(),
    );
    summary.insert("method".into(), method.into());
    summary.insert("source".into(), source.into());
    let params = json!({ "method": method, "source": source });
    vault_core::approval::request_and_wait(
        approval_queue,
        auth_manager,
        DESKTOP_ORIGIN,
        method,
        "Approve replacing the active vault with an imported keystore",
        summary,
        &params,
    )
    .await
    .map(|_| ())
    .map_err(|e| format!("{}: {}", e.code, e.message))
}

#[cfg(test)]
async fn approve_keystore_replacement(
    vault: &Vault,
    method: &str,
    source: &str,
) -> Result<(), String> {
    approve_keystore_replacement_with(
        vault.initialized.load(Ordering::SeqCst),
        &vault.approval_queue,
        &vault.auth_manager,
        method,
        source,
    )
    .await
}

/// Open a vault from a custom keystore file path.
/// Restores the imported keystore and replaces the active vault, rebinding the
/// IPC server when it was running.
#[tauri::command]
pub async fn open_vault_from_path(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
    path: String,
) -> Result<(), String> {
    let vs = vault_state.read().await;
    // Auth gate FIRST: a locked caller must not be able to probe path
    // existence or trigger disk reads before the unlock check runs.
    {
        let existing_guard = vs.vault.read().await;
        if let Some(existing) = existing_guard.as_ref()
            && existing.initialized.load(Ordering::SeqCst)
        {
            require_unlocked(existing)?;
        }
    }
    let path_buf = std::path::PathBuf::from(&path);
    if !path_buf.exists() {
        return Err(format!("Keystore file not found: {path}"));
    }
    // Load the keystore from the file and restore vault state
    let encrypted =
        std::fs::read(&path_buf).map_err(|e| format!("Failed to read keystore: {e}"))?;
    let mut vault = vault_core::Vault::new();
    // Copy the encrypted seed into vault so try_restore decrypts THAT blob
    // (C-2/H24: try_restore honors encrypted_seed when present).
    vault.set_encrypted_seed(encrypted);
    vault
        .try_restore()
        .await
        .map_err(|e| format!("Failed to open vault: {e}"))?;
    if !vault.initialized.load(Ordering::SeqCst) {
        return Err("Failed to open vault: keystore did not produce an initialized vault".into());
    }
    let source = path_buf
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("keystore file")
        .to_string();
    // Drop the vault read guard before awaiting approval (up to 120 s) so a
    // pending prompt never blocks `vs.vault.write()`; only cloned Arcs cross
    // the await.
    let pending = {
        let existing_guard = vs.vault.read().await;
        existing_guard.as_ref().map(|existing| {
            (
                existing.initialized.load(Ordering::SeqCst),
                Arc::clone(&existing.approval_queue),
                Arc::clone(&existing.auth_manager),
            )
        })
    };
    if let Some((initialized, approval_queue, auth_manager)) = pending {
        approve_keystore_replacement_with(
            initialized,
            &approval_queue,
            &auth_manager,
            "open_vault_from_path",
            &source,
        )
        .await?;
    }
    install_imported_vault(&vs, vault).await?;
    tracing::info!("Vault opened from a custom keystore file");
    Ok(())
}

/// Open a vault from raw encrypted keystore bytes (content:// URI compatible).
/// Frontend reads the file content and passes bytes here — avoids Android
/// filesystem path issues with content:// URIs.
#[tauri::command]
pub async fn open_vault_from_bytes(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
    data: Vec<u8>,
) -> Result<(), String> {
    let vs = vault_state.read().await;
    // Auth gate FIRST (see open_vault_from_path).
    {
        let existing_guard = vs.vault.read().await;
        if let Some(existing) = existing_guard.as_ref()
            && existing.initialized.load(Ordering::SeqCst)
        {
            require_unlocked(existing)?;
        }
    }
    if data.is_empty() {
        return Err("Keystore data is empty".into());
    }
    let size = data.len();
    let mut vault = vault_core::Vault::new();
    vault.set_encrypted_seed(data);
    vault
        .try_restore()
        .await
        .map_err(|e| format!("Failed to open vault: {e}"))?;
    if !vault.initialized.load(Ordering::SeqCst) {
        return Err("Failed to open vault: keystore did not produce an initialized vault".into());
    }
    let source = format!("{size} bytes");
    let pending = {
        let existing_guard = vs.vault.read().await;
        existing_guard.as_ref().map(|existing| {
            (
                existing.initialized.load(Ordering::SeqCst),
                Arc::clone(&existing.approval_queue),
                Arc::clone(&existing.auth_manager),
            )
        })
    };
    if let Some((initialized, approval_queue, auth_manager)) = pending {
        approve_keystore_replacement_with(
            initialized,
            &approval_queue,
            &auth_manager,
            "open_vault_from_bytes",
            &source,
        )
        .await?;
    }
    install_imported_vault(&vs, vault).await?;
    tracing::info!("Vault opened from raw keystore bytes ({size} bytes)");
    Ok(())
}

async fn get_keystore_bytes_for(vault: &Vault) -> Result<Vec<u8>, String> {
    require_unlocked(vault)?;
    let dir = vault
        .data_dir()
        .ok_or("Cannot resolve vault data directory")?;
    vault_core::Vault::load_persisted_seed_in(&dir)
        .map_err(|e| format!("Failed to read keystore: {e}"))?
        .ok_or_else(|| "No persisted keystore found — vault may not be initialized".to_string())
}

#[tauri::command]
pub async fn get_keystore_bytes(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<Vec<u8>, String> {
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    get_keystore_bytes_for(vault).await
}

/// Validate a caller-supplied export destination: it must be a single plain
/// filename (no path separators, no `.`/`..`, not absolute). The file is always
/// written inside `<vault data dir>/exports/` — an arbitrary caller path is
/// rejected (audit H24).
fn export_destination_filename(destination: &str) -> Result<String, String> {
    let trimmed = destination.trim();
    if trimmed.is_empty() {
        return Err("export destination filename is required".into());
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(
            "export destination must be a plain filename inside the app data exports directory"
                .into(),
        );
    }
    let mut components = std::path::Path::new(trimmed).components();
    let name = match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(name)), None) => name.to_string_lossy().to_string(),
        _ => {
            return Err(
                "export destination must be a plain filename inside the app data exports directory"
                    .into(),
            );
        }
    };
    if name == "." || name == ".." || name.is_empty() {
        return Err(
            "export destination must be a plain filename inside the app data exports directory"
                .into(),
        );
    }
    Ok(name)
}

/// Atomically write `blob` to `path` with owner-only (0600) permissions from
/// creation (temp file in the same directory → fsync → rename).
fn write_private_file_atomic(path: &std::path::Path, blob: &[u8]) -> Result<(), String> {
    use std::io::Write;

    let parent = path.parent().ok_or("export path has no parent directory")?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("Failed to create export directory: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid export filename")?;
    let tmp = parent.join(format!(".{file_name}.tmp"));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp).map_err(|e| format!("Write failed: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Write failed: {e}"))?;
    }
    file.write_all(blob)
        .map_err(|e| format!("Write failed: {e}"))?;
    file.sync_all().map_err(|e| format!("Write failed: {e}"))?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("Write failed: {e}")
    })?;
    Ok(())
}

/// Export the current vault's encrypted keystore into the app data directory.
///
/// The destination is a filename only: the blob is always written to
/// `<vault data dir>/exports/<destination>` with 0600 permissions and an atomic
/// rename. Absolute paths, `..`, and subdirectories are rejected (audit H24).
/// Returns the number of bytes written on success.
async fn export_current_keystore_for(vault: &Vault, destination: &str) -> Result<usize, String> {
    require_unlocked(vault)?;
    let data_dir = vault
        .data_dir()
        .ok_or("Cannot resolve vault data directory")?;

    let seed_data = vault_core::Vault::load_persisted_seed_in(&data_dir)
        .map_err(|e| format!("Failed to read keystore: {e}"))?
        .ok_or("No persisted keystore found — vault may not be initialized")?;

    let filename = export_destination_filename(destination)?;
    let dest = data_dir.join("exports").join(&filename);
    write_private_file_atomic(&dest, &seed_data)?;
    tracing::info!(
        "Keystore exported to app exports directory ({} bytes)",
        seed_data.len()
    );
    Ok(seed_data.len())
}

#[tauri::command]
pub async fn export_current_keystore(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
    destination: String,
) -> Result<usize, String> {
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    export_current_keystore_for(vault, &destination).await
}

// ── Update Checker ─────────────────────────────────────────────────────

/// Check the GitHub releases API for a newer version of Gullbúr Enclave.
#[derive(Debug, serde::Serialize)]
pub struct UpdateCheckResult {
    pub local_version: String,
    pub latest_version: String,
    pub up_to_date: bool,
    pub release_url: Option<String>,
    pub release_notes: Option<String>,
    pub prerelease: bool,
    pub error: Option<String>,
}

#[tauri::command]
pub async fn check_for_updates(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<UpdateCheckResult, String> {
    let token = std::env::var("GULLBUR_UPDATE_TOKEN").ok();
    // Honour the Tor preference: when Tor is enabled, route the GitHub API
    // check through the vault's socks5h proxy (remote DNS) instead of direct.
    let proxy = {
        let vs = vault_state.read().await;
        let vault_guard = vs.vault.read().await;
        vault_guard.as_ref().and_then(|vault| {
            if vault.tor_enabled() {
                vault.tor.proxy_url()
            } else {
                None
            }
        })
    };
    Ok(
        match update_checker::check_for_updates_with_proxy(
            "MarcusBrammeier/gullbur-enclave",
            token.as_deref(),
            proxy.as_deref(),
        )
        .await
        {
            // query the confirmed repo for the latest published release
            Ok(Some(info)) => UpdateCheckResult {
                local_version: info.local_version,
                latest_version: info.release.tag_name.clone(),
                up_to_date: info.up_to_date,
                release_url: Some(info.release.html_url),
                release_notes: info.release.body,
                prerelease: info.release.prerelease,
                error: None,
            },
            Ok(None) => UpdateCheckResult {
                local_version: update_checker::CURRENT_VERSION.to_string(),
                latest_version: update_checker::CURRENT_VERSION.to_string(),
                up_to_date: true,
                release_url: None,
                release_notes: None,
                prerelease: false,
                error: Some("No releases found on GitHub".into()),
            },
            Err(e) => UpdateCheckResult {
                local_version: update_checker::CURRENT_VERSION.to_string(),
                latest_version: "unknown".into(),
                up_to_date: true,
                release_url: None,
                release_notes: None,
                prerelease: false,
                error: Some(e.to_string()),
            },
        },
    )
}

// ── Debug Report ──────────────────────────────────────────────────────

/// Generate a privacy-safe debug report for bug triage.
///
/// Contents:
/// - Version info (commit, build date, OS)
/// - Loaded plugins and their config (networks — NO API keys)
/// - Account list (addresses only — NO seeds, NO private keys)
/// - Last N errors from the internal error log
/// - Plugin manifest versions
/// - Config state (non-sensitive sections)
///
/// This report is designed to be safe for sharing on GitHub issues.
/// NO seed phrases, private keys, or balances are included.
#[derive(Debug, serde::Serialize)]
pub struct DebugReport {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub build_date: String,
    pub plugins: Vec<DebugPluginInfo>,
    pub accounts: Vec<DebugAccountInfo>,
    pub env_config: DebugConfigInfo,
    pub recent_crashes: Vec<serde_json::Value>,
}

#[derive(Debug, serde::Serialize)]
pub struct DebugPluginInfo {
    pub id: String,
    pub name: String,
    pub networks: Vec<String>,
    pub capabilities: Vec<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct DebugAccountInfo {
    pub network: String,
    pub address: String,
    pub path: Option<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct DebugConfigInfo {
    pub testnet_only: bool,
    pub tor_enabled: bool,
    pub auto_lock_seconds: u32,
}

#[tauri::command]
pub async fn generate_debug_report(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<DebugReport, String> {
    {
        let vs = vault_state.read().await;
        let vault_guard = vs.vault.read().await;
        let vault = vault_guard.as_ref().ok_or("Vault not available")?;
        require_unlocked(vault)?;
    }
    let version = env!("CARGO_PKG_VERSION").to_string();
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    use std::time::SystemTime;
    let build_date = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .to_string();

    // Collect plugin info
    let mut plugins = Vec::new();
    {
        let vs = vault_state.read().await;
        let vault_guard = vs.vault.read().await;
        if let Some(ref vault) = *vault_guard {
            let host = vault.plugin_host.read().await;
            for pid in host.plugin_ids() {
                if let Some(plugin) = host.get(&pid) {
                    let networks: Vec<String> = plugin
                        .supported_networks()
                        .iter()
                        .map(|n| n.id.clone())
                        .collect();
                    let caps: Vec<String> = plugin
                        .capabilities()
                        .iter()
                        .map(|c| format!("{c:?}"))
                        .collect();
                    plugins.push(DebugPluginInfo {
                        id: pid,
                        name: plugin.name().to_string(),
                        networks,
                        capabilities: caps,
                    });
                }
            }
        }
    }

    // Collect account info (addresses only — no balances, no keys)
    let mut accounts = Vec::new();
    {
        let vs = vault_state.read().await;
        let vault_guard = vs.vault.read().await;
        if let Some(ref vault) = *vault_guard {
            let host = vault.plugin_host.read().await;
            for acct in host.list_accounts() {
                accounts.push(DebugAccountInfo {
                    network: acct.network,
                    address: acct.address,
                    path: acct.path,
                });
            }
        }
    }

    // Read crash reports from disk
    let mut recent_crashes: Vec<serde_json::Value> = Vec::new();
    if let Some(home) = gullbur_homedir::home_dir() {
        let crash_dir = home.join(".gullbur").join("crashes");
        if let Ok(entries) = std::fs::read_dir(&crash_dir) {
            let mut crash_files: Vec<_> = entries
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                .collect();
            crash_files.sort_by_key(|e| e.path());
            // Take up to 3 most recent crashes
            for entry in crash_files.iter().rev().take(3) {
                if let Ok(raw) = std::fs::read_to_string(entry.path())
                    && let Ok(crash) = serde_json::from_str::<serde_json::Value>(&raw)
                {
                    let sanitized = sanitize_crash_report(&crash);
                    recent_crashes.push(sanitized);
                }
            }
        }
    }

    let tor_enabled = {
        let vs = vault_state.read().await;
        let vault_guard = vs.vault.read().await;
        vault_guard
            .as_ref()
            .is_some_and(|vault| vault.tor_enabled())
    };

    Ok(DebugReport {
        version,
        os,
        arch,
        build_date,
        plugins,
        accounts,
        env_config: DebugConfigInfo {
            testnet_only: false,
            tor_enabled,
            auto_lock_seconds: 30,
        },
        recent_crashes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Initialize + unlock a vault through the registry itself, returning the capability
    /// token a Tauri command call would pass back as its `capability` parameter.
    ///
    /// Uses an isolated data directory (which also isolates the beta-gate file)
    /// and acknowledges the beta warning so mainnet handler paths stay reachable
    /// in these command-level tests.
    async fn unlocked_vault() -> (Vault, String) {
        let data_dir = test_temp_dir("unlocked-vault");
        let vault = Vault::new().with_data_dir(&data_dir);
        vault
            .dispatch_registered(
                "vault.initialize",
                json!({ "seed_phrase": "", "passphrase": "test-passphrase" }),
            )
            .await
            .expect("vault.initialize through the registry");
        let unlocked = vault
            .dispatch_registered("vault.unlock", json!({ "passphrase": "test-passphrase" }))
            .await
            .expect("vault.unlock through the registry");
        let token = unlocked
            .get("capability")
            .and_then(|v| v.as_str())
            .expect("vault.unlock mints a capability token")
            .to_string();
        let ack = vault_core::beta_gate::BetaGate::new(&data_dir)
            .set_acknowledged(true)
            .expect("persist beta-gate acknowledgement");
        let _ = ack;
        assert_eq!(
            vault_core::beta_gate::BetaGate::new(&data_dir).acknowledged(),
            true
        );
        (vault, token)
    }

    #[test]
    fn isolation_bridge_only_reaches_registered_methods() {
        // The 13-method registry (plus legacy bare aliases) is the whole bridge surface.
        assert_eq!(
            isolation_registry_method("vault.get_balance"),
            Some("vault.get_balance")
        );
        assert_eq!(
            isolation_registry_method("get_balance"),
            Some("vault.get_balance")
        );
        assert_eq!(
            isolation_registry_method("vault.send_transaction"),
            Some("vault.send_transaction")
        );
        // Methods that are not in the registry (the old launch arm included) are gone.
        assert_eq!(isolation_registry_method("launch_ipc_server"), None);
        assert_eq!(isolation_registry_method("vault.unlisted"), None);
    }

    #[tokio::test]
    async fn tauri_surface_call_without_capability_is_rejected_by_auth_guard() {
        let (vault, _token) = unlocked_vault().await;
        let err = broadcast_transaction_on(&vault, "ethereum", "not-hex", None)
            .await
            .expect_err("a Tauri command without capability must be refused");
        assert!(
            err.contains("-32002"),
            "expected the auth_guard -32002 refusal, got: {err}"
        );
        assert!(
            err.contains("Capability token required"),
            "expected the capability error, got: {err}"
        );
    }

    #[tokio::test]
    async fn tauri_surface_call_with_valid_capability_reaches_the_handler() {
        let (vault, token) = unlocked_vault().await;
        let err = broadcast_transaction_on(&vault, "ethereum", "not-hex", Some(token))
            .await
            .expect_err("the handler rejects malformed hex");
        // The guard accepted the token and the shared handler body ran: this is the
        // handler's own -32000 invalid-hex error, not the guard's -32002.
        assert!(
            err.contains("Invalid hex"),
            "guard must have passed into the handler, got: {err}"
        );
        assert!(
            !err.contains("-32002"),
            "capability must be accepted: {err}"
        );
    }

    #[tokio::test]
    async fn tauri_approval_gated_command_is_capability_checked_before_approval() {
        let (vault, _token) = unlocked_vault().await;
        let err = create_account_on(&vault, "ethereum", 0, None)
            .await
            .expect_err("missing capability must be refused before any approval");
        assert!(err.contains("-32002"), "got: {err}");
        assert!(
            vault.approval_queue.read().await.list_pending().is_empty(),
            "an unauthorized call must not queue an approval prompt"
        );
    }

    fn test_temp_dir(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "gullbur-agent-capability-{name}-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn agent_capability_path_follows_token_base_dir_order() {
        let xdg = std::ffi::OsString::from("/run/user/1000");
        let tmp = std::ffi::OsString::from("/tmp");
        let home = std::ffi::OsString::from("/home/me");
        let suffix = current_uid()
            .map(|uid| format!("gullbur-{uid}"))
            .unwrap_or_else(|| "gullbur".to_string());

        let with_xdg = resolve_token_base_dir(Some(xdg), Some(tmp.clone()), Some(home.clone()));
        assert_eq!(
            agent_capability_path_in(&with_xdg),
            std::path::PathBuf::from("/run/user/1000/agent-capability.token")
        );

        // TMPDIR gets a dedicated per-user subdirectory (never the shared /tmp root).
        let with_tmp = resolve_token_base_dir(None, Some(tmp), Some(home.clone()));
        assert_eq!(
            agent_capability_path_in(&with_tmp),
            std::path::PathBuf::from("/tmp")
                .join(&suffix)
                .join("agent-capability.token")
        );

        let with_home = resolve_token_base_dir(None, None, Some(home));
        assert_eq!(
            agent_capability_path_in(&with_home),
            std::path::PathBuf::from("/home/me/.gullbur/ipc-tokens/agent-capability.token")
        );

        let fallback = resolve_token_base_dir(None, None, None);
        assert_eq!(
            agent_capability_path_in(&fallback),
            dedicated_temp_dir().join("agent-capability.token")
        );
    }

    #[test]
    fn write_agent_capability_file_refuses_shared_temp_root() {
        let path = std::env::temp_dir().join("agent-capability.token");
        let err = write_agent_capability_file(&path, "secret")
            .expect_err("must refuse to store a capability directly in the shared temp root");
        assert!(err.contains("shared directory"), "got: {err}");
    }

    #[test]
    fn require_unlocked_enforces_session_state() {
        let locked = Vault::new();
        assert_eq!(
            require_unlocked(&locked).expect_err("locked vault must be refused"),
            "Unlock the wallet first"
        );
    }

    #[tokio::test]
    async fn require_unlocked_accepts_unlocked_vault() {
        let (vault, _token) = unlocked_vault().await;
        assert!(require_unlocked(&vault).is_ok());
    }

    #[test]
    fn sanitize_crash_report_redacts_paths_tokens_and_secrets() {
        let home = gullbur_homedir::home_dir().unwrap_or_default();
        let raw = serde_json::json!({
            "panic": format!(
                "failed at {}/secret/file.rs:42 token=abc123456789 passphrase: hunter2",
                home.to_string_lossy()
            ),
            "backtrace": "at /home/alice/project/src/main.rs:10:5 seed_hex=deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig 192.168.1.20",
            "passphrase": "correct horse battery staple",
            "seed_hex": "ab".repeat(64),
            "capability": "cap-token",
        });
        let sanitized = sanitize_crash_report(&raw);
        let text = serde_json::to_string(&sanitized).unwrap();
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("abc123456789"));
        assert!(!text.contains(&"ab".repeat(64)));
        assert!(!text.contains("cap-token"));
        assert!(!text.contains("correct horse"));
        assert!(!text.contains("/home/alice"));
        assert!(!text.contains("192.168.1.20"));
        assert!(!text.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(text.contains("[REDACTED]"));
        // Source locations keep only filename:line, never absolute prefixes.
        assert!(text.contains("file.rs:42"));
        assert!(text.contains("main.rs"));
        assert_eq!(sanitized["passphrase"], "[REDACTED]");
        assert_eq!(sanitized["seed_hex"], "[REDACTED]");
    }

    #[test]
    fn sanitize_crash_report_masks_entire_secret_line_tail() {
        let raw = serde_json::json!({
            "panic": "failed while signing\nmnemonic: alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima\nprivate key: 0xdeadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef\npassphrase: correct horse battery staple\nkeystore: /home/alice/.gullbur/keystore.json\nseed_hex=deadbeefcafebabe0123456789abcdef",
        });
        let sanitized = sanitize_crash_report(&raw);
        let text = sanitized["panic"].as_str().expect("panic string");
        assert!(
            text.contains("failed while signing"),
            "normal prefix preserved: {text}"
        );
        for secret in [
            "alpha bravo",
            "charlie delta",
            "0xdeadbeef",
            "deadbeefcafebabe",
            "correct horse battery staple",
            "/home/alice",
            "keystore.json",
        ] {
            assert!(
                !text.contains(secret),
                "secret fragment leaked: {secret} in {text}"
            );
        }
        assert_eq!(
            text.matches("[REDACTED]").count(),
            5,
            "each marker line redacted: {text}"
        );
    }

    #[test]
    fn sanitize_crash_report_drops_multiline_mnemonic_sequences() {
        let phrase =
            "abandon ability able about above absent absorb abstract absurd abuse access accident";
        let words: Vec<&str> = phrase.split(' ').collect();
        let wrapped_two_lines = format!("{}\n{}", words[..6].join(" "), words[6..].join(" "));
        let raw = serde_json::json!({
            "wrapper": format!("before crash\n{wrapped_two_lines}\nafter crash"),
            "bare_marker": format!("mnemonic:\n{}\n{}\nnormal line after", words[..6].join(" "), words[6..].join(" ")),
            "one_per_line": format!("{}\nend", words.join("\n")),
        });
        let sanitized = sanitize_crash_report(&raw);
        let text = serde_json::to_string(&sanitized).expect("json");
        for word in &words {
            assert!(!text.contains(word), "mnemonic word leaked: {word}");
        }
        assert!(
            sanitized["wrapper"]
                .as_str()
                .expect("wrapper")
                .contains("before crash")
        );
        assert!(
            sanitized["wrapper"]
                .as_str()
                .expect("wrapper")
                .contains("after crash")
        );
        assert!(
            sanitized["bare_marker"]
                .as_str()
                .expect("marker")
                .contains("normal line after")
        );
        assert!(
            sanitized["one_per_line"]
                .as_str()
                .expect("one per line")
                .contains("end")
        );
    }

    #[test]
    fn sanitize_crash_report_preserves_normal_crash_text() {
        let raw = serde_json::json!({
            "panic": "thread 'main' panicked at src/lib.rs:42:10: assertion failed: left == right",
            "backtrace": "at src/engine.rs:17:5\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace",
            "timestamp": 1_700_000_000,
        });
        let sanitized = sanitize_crash_report(&raw);
        assert_eq!(sanitized["panic"], raw["panic"]);
        assert_eq!(sanitized["backtrace"], raw["backtrace"]);
        assert_eq!(sanitized["timestamp"], raw["timestamp"]);
    }

    #[test]
    fn write_agent_capability_file_is_private_and_truncates_on_rewrite() {
        use std::os::unix::fs::PermissionsExt;

        let root = test_temp_dir("write");
        let dir = root.join("nested");
        let path = dir.join("agent-capability.token");
        let long = "a".repeat(64);
        write_agent_capability_file(&path, &long).expect("first write");
        assert_eq!(
            std::fs::metadata(&dir)
                .expect("dir metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "capability dir must be 0700"
        );
        assert_eq!(
            std::fs::metadata(&path)
                .expect("file metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "capability file must be 0600"
        );
        assert_eq!(std::fs::read_to_string(&path).expect("read"), long);

        write_agent_capability_file(&path, "bb").expect("rewrite");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read rewritten file"),
            "bb",
            "rewrite must truncate the previous token"
        );
        assert_eq!(
            std::fs::metadata(&path)
                .expect("file metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "rewritten capability file stays 0600"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn grant_agent_capability_refuses_when_locked() {
        let vault = Vault::new();
        let root = test_temp_dir("locked");
        let path = agent_capability_path_in(&root);
        let remembered = std::sync::Mutex::new(None);
        let err = grant_agent_capability_in(&vault, &remembered, &path)
            .expect_err("a locked vault must refuse a grant");
        assert_eq!(err, "Unlock the wallet first");
        assert!(!path.exists(), "refused grant must not write a file");
        assert!(remembered.lock().expect("lock").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn grant_agent_capability_writes_private_file_and_returns_path() {
        use std::os::unix::fs::PermissionsExt;

        let (vault, _token) = unlocked_vault().await;
        let root = test_temp_dir("grant");
        let path = agent_capability_path_in(&root);
        let remembered = std::sync::Mutex::new(None);

        let grant = grant_agent_capability_in(&vault, &remembered, &path).expect("grant succeeds");
        assert_eq!(grant.path, path.display().to_string());
        let written = std::fs::read_to_string(&path).expect("capability file written");
        assert_eq!(written.len(), 64);
        assert!(written.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(
            !grant.path.contains(&written),
            "the grant returns the path only, never the token"
        );
        assert_eq!(
            std::fs::metadata(&root)
                .expect("dir metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&path)
                .expect("file metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(
            vault
                .capabilities
                .verify(&written, auth_core::AuthStatus::BiometricUnlocked)
        );
        assert!(
            vault.capabilities.verify_for_method(
                &written,
                auth_core::AuthStatus::BiometricUnlocked,
                "vault.get_balance"
            ),
            "agent grant must authorize its scoped read method"
        );
        assert!(
            !vault.capabilities.verify_for_method(
                &written,
                auth_core::AuthStatus::BiometricUnlocked,
                "vault.send_transaction"
            ),
            "agent grant must not authorize value-moving methods (H-9)"
        );
        assert_eq!(
            remembered.lock().expect("lock").as_deref(),
            Some(written.as_str()),
            "grant remembers the minted token for revoke/lock"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn revoke_agent_capability_deletes_file_and_token() {
        let (vault, _token) = unlocked_vault().await;
        let root = test_temp_dir("revoke");
        let path = agent_capability_path_in(&root);
        let remembered = std::sync::Mutex::new(None);

        grant_agent_capability_in(&vault, &remembered, &path).expect("grant succeeds");
        let token = std::fs::read_to_string(&path).expect("token written");
        assert!(
            vault
                .capabilities
                .verify(&token, auth_core::AuthStatus::BiometricUnlocked)
        );

        revoke_agent_capability_in(&vault, &remembered, &path).expect("revoke succeeds");
        assert!(!path.exists(), "revoke must delete the capability file");
        assert!(
            !vault
                .capabilities
                .verify(&token, auth_core::AuthStatus::BiometricUnlocked),
            "revoke must invalidate the remembered token"
        );
        assert!(remembered.lock().expect("lock").is_none());

        // A second revoke (nothing remembered, file already gone) is a no-op.
        revoke_agent_capability_in(&vault, &remembered, &path).expect("second revoke is a no-op");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn lock_vault_deletes_agent_capability_file() {
        let (vault, _token) = unlocked_vault().await;
        let root = test_temp_dir("lock");
        let path = agent_capability_path_in(&root);
        let state = VaultState::default();
        *state.vault.write().await = Some(vault);

        let token = {
            let vault_guard = state.vault.read().await;
            let vault = vault_guard.as_ref().expect("vault installed");
            grant_agent_capability_in(vault, &state.agent_capability, &path)
                .expect("grant succeeds");
            let token = std::fs::read_to_string(&path).expect("token written");
            assert!(
                vault
                    .capabilities
                    .verify(&token, auth_core::AuthStatus::BiometricUnlocked)
            );
            token
        };

        lock_vault_inner(&state, &path)
            .await
            .expect("lock succeeds");
        assert!(!path.exists(), "lock must delete the agent capability file");
        assert!(state.agent_capability.lock().expect("lock").is_none());

        let vault_guard = state.vault.read().await;
        let vault = vault_guard.as_ref().expect("vault installed");
        assert_eq!(
            vault.auth_manager.status(),
            auth_core::AuthStatus::Unauthenticated
        );
        assert!(
            !vault
                .capabilities
                .verify(&token, auth_core::AuthStatus::BiometricUnlocked)
        );
        assert!(
            vault.seed.read().await.is_none(),
            "lock must wipe the plaintext seed"
        );
        assert!(
            vault.get_mnemonic().await.is_none(),
            "lock must wipe the plaintext mnemonic"
        );
        drop(vault_guard);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn default_vault_state_uses_fail_closed_auth_engines() {
        let state = VaultState::default();
        assert!(
            state
                .biometric_engine
                .verify(auth_core::AuthStatus::BiometricUnlocked)
                .is_err(),
            "default biometric engine must fail closed"
        );
        assert_eq!(
            state.fido2_authenticator.probe(),
            auth_core::Fido2Status::DeviceNotFound,
            "default FIDO2 authenticator must report no device"
        );
        assert!(
            state
                .fido2_authenticator
                .authenticate(&[1u8; 32], 1_000)
                .is_err(),
            "default FIDO2 authenticator must fail closed"
        );
    }

    #[test]
    fn export_destination_accepts_only_plain_filenames() {
        assert_eq!(
            export_destination_filename("keystore-backup.bin").expect("plain filename"),
            "keystore-backup.bin"
        );
        for bad in [
            "",
            "  ",
            "/tmp/keystore",
            "../keystore",
            "sub/keystore",
            "sub\\keystore",
            "..",
            ".",
        ] {
            assert!(
                export_destination_filename(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn private_export_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let root = test_temp_dir("export-file");
        let path = root.join("exports").join("keystore.bin");
        write_private_file_atomic(&path, b"blob").expect("write export");
        assert_eq!(std::fs::read(&path).expect("read export"), b"blob");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "exported keystore must be 0600");
        assert!(
            !root.join("exports").join(".keystore.bin.tmp").exists(),
            "temp file must be renamed away"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_simulate_value_rejects_empty_and_non_numeric_values() {
        assert_eq!(parse_simulate_value(" 42 ").expect("valid decimal"), 42);
        assert_eq!(parse_simulate_value("0").expect("zero is valid"), 0);
        for bad in [
            "",
            "   ",
            "-1",
            "0x10",
            "1.5",
            "abc",
            "340282366920938463463374607431768211456",
        ] {
            assert!(
                parse_simulate_value(bad).is_err(),
                "{bad:?} must not silently coerce to 0"
            );
        }
    }

    #[test]
    fn simulate_network_map_marks_only_sepolia_as_testnet() {
        assert!(simulate_network("sepolia").expect("sepolia").is_testnet);
        for mainnet in ["ethereum", "arbitrum", "base", "polygon", "optimism", "bnb"] {
            assert!(
                !simulate_network(mainnet).expect("known network").is_testnet,
                "{mainnet} must be mainnet"
            );
        }
        assert!(simulate_network("unknown-chain").is_none());
    }

    #[tokio::test]
    async fn simulate_transfer_requires_unlocked_vault() {
        let locked = Vault::new();
        let err = simulate_transfer_on(&locked, "sepolia", "0x1", "0x2", "1")
            .await
            .expect_err("locked vault must be refused");
        assert_eq!(err, "Unlock the wallet first");
    }

    #[tokio::test]
    async fn simulate_transfer_rejects_mainnet_under_testnet_only() {
        let (vault, _token) = unlocked_vault().await;
        let err = simulate_transfer_on(&vault, "ethereum", "0x1", "0x2", "1")
            .await
            .expect_err("mainnet must be blocked while testnet-only is on");
        assert!(err.contains("testnet-only"), "got: {err}");
    }

    #[tokio::test]
    async fn simulate_transfer_rejects_mainnet_without_beta_ack() {
        let data_dir = test_temp_dir("simulate-beta-gate");
        let vault = Vault::new().with_data_dir(&data_dir);
        vault
            .dispatch_registered(
                "vault.initialize",
                json!({ "seed_phrase": "", "passphrase": "test-passphrase" }),
            )
            .await
            .expect("vault.initialize through the registry");
        vault
            .dispatch_registered("vault.unlock", json!({ "passphrase": "test-passphrase" }))
            .await
            .expect("vault.unlock through the registry");
        vault
            .set_testnet_only(false)
            .await
            .expect("disable testnet-only");
        let err = simulate_transfer_on(&vault, "ethereum", "0x1", "0x2", "1")
            .await
            .expect_err("mainnet must be blocked while beta gate is unacknowledged");
        assert!(
            err.to_lowercase().contains("beta") || err.to_lowercase().contains("mainnet"),
            "got: {err}"
        );
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn keystore_exports_require_unlocked_vault() {
        let locked = Vault::new();
        assert_eq!(
            get_keystore_bytes_for(&locked)
                .await
                .expect_err("locked keystore read must be refused"),
            "Unlock the wallet first"
        );
        assert_eq!(
            export_current_keystore_for(&locked, "backup.bin")
                .await
                .expect_err("locked keystore export must be refused"),
            "Unlock the wallet first"
        );
    }

    #[tokio::test]
    async fn replacing_an_existing_vault_requires_unlock_and_approval() {
        let locked = Vault::new();
        locked.initialized.store(true, Ordering::SeqCst);
        let err = approve_keystore_replacement(&locked, "open_vault_from_bytes", "10 bytes")
            .await
            .expect_err("replacing a locked initialized vault must be refused");
        assert_eq!(err, "Unlock the wallet first");

        // A fresh (uninitialized) vault is the pre-unlock import path.
        let fresh = Vault::new();
        assert!(
            approve_keystore_replacement(&fresh, "open_vault_from_bytes", "10 bytes")
                .await
                .is_ok()
        );
    }
}
