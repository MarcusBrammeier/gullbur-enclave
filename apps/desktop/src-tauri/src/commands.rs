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
            biometric_engine: Arc::new(auth_core::MockEngine),
            native_biometry_enabled: std::sync::atomic::AtomicBool::new(true),
            biometric_failures: std::sync::atomic::AtomicU8::new(0),
            fido2_authenticator: Arc::new(auth_core::MockFido2Authenticator),
            agent_capability: std::sync::Mutex::new(None),
        }
    }
}

impl VaultState {
    /// Builder: inject a real biometric engine (desktop Touch ID / Android
    /// BiometricPrompt). Defaults to `MockEngine`. Mirrors the `Vault`
    /// key-provider seam so Android wires a Tauri-plugin-backed engine here.
    // #[allow(dead_code)] — consumed by the Android Tauri setup (not the desktop
    // build path, so the Rust compiler flags it unused here).
    #[allow(dead_code)]
    pub fn with_biometric_engine(mut self, engine: Arc<dyn auth_core::BiometricEngine>) -> Self {
        self.biometric_engine = engine;
        self
    }

    /// Builder: inject a real FIDO2 authenticator (YubiKey / Android FIDO2).
    /// Defaults to `MockFido2Authenticator`.
    #[allow(dead_code)]
    pub fn with_fido2_authenticator(
        mut self,
        auth: Arc<dyn auth_core::Fido2Authenticator>,
    ) -> Self {
        self.fido2_authenticator = auth;
        self
    }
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
    let queue = vault.approval_queue.read().await;
    Ok(queue.list_pending())
}

/// Respond to a pending approval request. `approved=true` grants the
/// operation; `approved=false` denies it (an optional `reason` is shown to
/// the caller). Returns `false` if the request no longer exists.
#[tauri::command]
pub async fn approval_respond(
    id: String,
    approved: bool,
    reason: Option<String>,
    state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<bool, String> {
    let vs = state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    let mut queue = vault.approval_queue.write().await;
    Ok(queue.respond(&id, approved, reason))
}

/// Biometric unlock — attempts to restore the vault from persisted keystore,
/// then prompts for biometric verification before revealing the dashboard.
/// On Android this bridges to the OS biometric prompt via the Tauri plugin.
#[tauri::command]
pub async fn biometric_unlock_vault(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<VaultStatus, String> {
    let vs = vault_state.read().await;
    let mut vault_guard = vs.vault.write().await;

    if vault_guard.is_some() {
        // Vault already loaded — just verify biometric
        let vault = vault_guard
            .as_ref()
            .expect("vault_guard.is_some() just checked");
        if vault.initialized.load(std::sync::atomic::Ordering::SeqCst) {
            // Prompt biometric auth
            match vs
                .biometric_engine
                .verify(auth_core::AuthStatus::BiometricUnlocked)
            {
                Ok(()) => {
                    vault
                        .auth_manager
                        .try_biometric()
                        .map_err(|e| format!("Auth error: {e}"))?;
                    vault.auth_manager.touch();
                    let capability = vault.capabilities.issue(vault.auth_manager.status());
                    return Ok(VaultStatus {
                        initialized: true,
                        connected: vs.ipc_handle.read().await.is_some(),
                        tor_enabled: vault.tor_enabled(),
                        active_plugins: vec!["btc".into(), "evm".into(), "xmr".into()],
                        capability: Some(capability),
                    });
                }
                Err(auth_core::AuthError::NotSupported) => {
                    // No biometric hardware — still allow access (fallback to no auth).
                    // F8: the fallback does NOT mint a capability token.
                    return Ok(VaultStatus {
                        initialized: true,
                        connected: vs.ipc_handle.read().await.is_some(),
                        tor_enabled: vault.tor_enabled(),
                        active_plugins: vec!["btc".into(), "evm".into(), "xmr".into()],
                        capability: None,
                    });
                }
                Err(e) => return Err(format!("Biometric verification failed: {e}")),
            }
        }
    }

    // No vault loaded — try restoring from persisted keystore
    let mut vault = vault_core::Vault::new();
    vault
        .try_restore()
        .await
        .map_err(|e| format!("Failed to restore vault: {e}"))?;

    if vault.initialized.load(std::sync::atomic::Ordering::SeqCst) {
        // Prompt biometric before releasing the dashboard
        match vs
            .biometric_engine
            .verify(auth_core::AuthStatus::BiometricUnlocked)
        {
            Ok(()) => {
                vault
                    .auth_manager
                    .try_biometric()
                    .map_err(|e| format!("Auth error: {e}"))?;
                vault.auth_manager.touch();
                let capability = vault.capabilities.issue(vault.auth_manager.status());
                *vault_guard = Some(vault);
                Ok(VaultStatus {
                    initialized: true,
                    connected: vs.ipc_handle.read().await.is_some(),
                    tor_enabled: vault_guard
                        .as_ref()
                        .is_some_and(|vault| vault.tor_enabled()),
                    active_plugins: vec!["btc".into(), "evm".into(), "xmr".into()],
                    capability: Some(capability),
                })
            }
            Err(auth_core::AuthError::NotSupported) => {
                // F8: the fallback does NOT mint a capability token.
                *vault_guard = Some(vault);
                Ok(VaultStatus {
                    initialized: true,
                    connected: vs.ipc_handle.read().await.is_some(),
                    tor_enabled: vault_guard
                        .as_ref()
                        .is_some_and(|vault| vault.tor_enabled()),
                    active_plugins: vec!["btc".into(), "evm".into(), "xmr".into()],
                    capability: None,
                })
            }
            Err(e) => Err(format!("Biometric verification failed: {e}")),
        }
    } else {
        Err("No persisted vault found — please create or restore a wallet".into())
    }
}

#[tauri::command]
pub async fn password_unlock_vault(
    passphrase: String,
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<VaultStatus, String> {
    let vs = vault_state.read().await;
    let mut vault_guard = vs.vault.write().await;

    // No initialized vault loaded — restore from the persisted keystore first.
    // Loading vault state is lifecycle, not authorization; the unlock itself goes
    // through the registered `vault.unlock` handler below.
    if !vault_guard
        .as_ref()
        .map(|v| v.initialized.load(Ordering::SeqCst))
        .unwrap_or(false)
    {
        let mut vault = Vault::new();
        vault
            .try_restore()
            .await
            .map_err(|e| format!("Failed to restore vault: {e}"))?;
        if !vault.initialized.load(Ordering::SeqCst) {
            return Err("No persisted vault found — please create or restore a wallet".into());
        }
        *vault_guard = Some(vault);
    }

    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    let result = dispatch_vault(vault, "vault.unlock", json!({ "passphrase": passphrase })).await?;
    let capability = result
        .get("capability")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    Ok(VaultStatus {
        initialized: true,
        connected: vs.ipc_handle.read().await.is_some(),
        tor_enabled: vault.tor_enabled(),
        active_plugins: vec!["btc".into(), "evm".into(), "xmr".into()],
        capability,
    })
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
    let _vault_guard = vs.vault.read().await;

    // Map network id to chain_id + RPC endpoint
    let (rpc_url, _chain_id) = match network.as_str() {
        "ethereum" => ("https://ethereum-rpc.publicnode.com", 1u64),
        "arbitrum" => ("https://arbitrum-one-rpc.publicnode.com", 42161),
        "base" => ("https://base-rpc.publicnode.com", 8453),
        "polygon" => ("https://polygon-bor-rpc.publicnode.com", 137),
        "optimism" => ("https://optimism-rpc.publicnode.com", 10),
        "bnb" => ("https://bsc-rpc.publicnode.com", 56),
        "sepolia" => ("https://ethereum-sepolia-rpc.publicnode.com", 11155111),
        _ => return Err(format!("Unsupported network for simulation: {network}")),
    };

    // Build eth_call params
    let tx_obj = serde_json::json!({
        "from": from,
        "to": to,
        "value": format!("0x{:x}", value.parse::<u128>().unwrap_or(0)),
    });

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))?;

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
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("Gas estimation response invalid: {e}"))?;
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
            .unwrap_or("0x5208");
        u64::from_str_radix(hex.trim_start_matches("0x"), 16).unwrap_or(21000)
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
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("eth_call response invalid: {e}"))?;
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

#[tauri::command]
pub fn list_accounts() -> Vec<AccountInfo> {
    // Accounts are managed client-side in the Svelte store.
    // The vault-core backend is the source of truth for derivation.
    vec![]
}

#[tauri::command]
pub async fn launch_ipc_server(state: State<'_, Arc<RwLock<VaultState>>>) -> Result<u16, String> {
    let vs = state.read().await;
    let handle_guard = vs.ipc_handle.write().await;
    if handle_guard.is_some() {
        return Ok(vs.ipc_port); // already running
    }
    drop(handle_guard);

    let mut vault_guard = vs.vault.write().await;
    let vault = vault_guard.as_mut().ok_or("Vault not available")?;
    let port = vs.ipc_port;
    vault.launch(port, None).await.map_err(|e| e.to_string())?;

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
    let base = ipc_token_base_dir();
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

/// Resolve the base directory for IPC token files.
///
/// Mirrors `ipc-core::server` and the extension relay / MCP client:
/// `$XDG_RUNTIME_DIR` → `$TMPDIR` → `~/.gullbur/ipc-tokens` → cwd.
fn resolve_token_base_dir(
    xdg_runtime_dir: Option<std::ffi::OsString>,
    tmpdir: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> std::path::PathBuf {
    xdg_runtime_dir
        .or(tmpdir)
        .map(std::path::PathBuf::from)
        .or_else(|| {
            home.map(|h| {
                std::path::PathBuf::from(h)
                    .join(".gullbur")
                    .join("ipc-tokens")
            })
        })
        .unwrap_or_else(|| std::path::PathBuf::from("."))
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

fn agent_capability_path() -> std::path::PathBuf {
    agent_capability_path_in(&ipc_token_base_dir())
}

/// Write `token` to `path` with owner-only permissions: parent directory `0700`
/// (created if needed), file `0600`, truncated on rewrite.
fn write_agent_capability_file(path: &std::path::Path, token: &str) -> Result<(), String> {
    use std::io::Write;

    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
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
    let token = vault.capabilities.issue(status);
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
    grant_agent_capability_in(vault, &vs.agent_capability, &agent_capability_path())
}

#[tauri::command]
pub async fn revoke_agent_capability(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<(), String> {
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    revoke_agent_capability_in(vault, &vs.agent_capability, &agent_capability_path())
}

/// Discovery-only re-export name kept private to this module; the extension
/// relay maintains its own copy. This resolves identically to the server.
// ── Isolation Pattern Commands ──────────────────────────────────────────────
/// One-time key exchange for the isolation iframe.
/// Called once by the isolation iframe to obtain the per-session AES-GCM key.
/// After this call, `key_sent` is set to true and subsequent calls returns empty.
#[tauri::command]
pub async fn __get_isolation_key(
    isolation: State<'_, Arc<isolation::IsolationState>>,
) -> Result<String, String> {
    if isolation.key_sent.swap(true, Ordering::SeqCst) {
        return Err("Isolation key already delivered".into());
    }
    Ok(isolation.key_hex.clone())
}

/// Encrypted dispatch — the isolation iframe calls this for ALL vault operations.
///
/// Receives an encrypted payload, decrypts it, extracts the method name and
/// args, dispatches through the vault-core handler registry (so the same
/// `auth_rule` / `auth_guard` capability check as the WS server applies), then
/// encrypts the response.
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

    // Encrypt the response
    Ok(isolation::maybe_encrypt_response(&isolation, &result).await)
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
    lock_vault_inner(&vs, &agent_capability_path()).await?;
    let _ = app_handle.emit("security-lock", serde_json::json!({"reason": "user"}));
    Ok(())
}

/// Lock the vault and drop everything tied to the unlocked window.
async fn lock_vault_inner(
    vs: &VaultState,
    capability_path: &std::path::Path,
) -> Result<(), String> {
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    vault.auth_manager.lock();
    // F8: a lock kills every capability token minted for the unlocked window.
    vault.capabilities.revoke_all();
    // Pending approvals belong to the unlocked window; closing it cancels them.
    let cancelled = vault.approval_queue.write().await.cancel_all();
    if cancelled > 0 {
        tracing::info!("[auth] lock_vault cancelled {cancelled} pending approval(s)");
    }
    // The agent capability file must not outlive the unlock.
    if let Err(e) = clear_agent_capability(vault, &vs.agent_capability, capability_path) {
        tracing::warn!("[auth] lock_vault failed to remove agent capability: {e}");
    }
    tracing::info!("[auth] Vault locked by user");
    Ok(())
}

/// Confirm hardware authentication — routes through the BiometricEngine.
///
/// If the engine returns NotSupported, falls back to SoftwareAuth.
/// If PermissionDenied 5 times, disables native biometry for the session.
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
            // Not FIDO2 tier — fall through to biometric/software path
        } else {
            let fido2 = Arc::clone(&vs.fido2_authenticator);

            // Probe first (non-blocking)
            match fido2.probe() {
                auth_core::Fido2Status::DeviceNotFound => {
                    return Err("FIDO2_DEVICE_NOT_FOUND".into());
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
                    .map_err(|e| format!("FIDO2 error: {e}"))?;

            match result {
                auth_core::Fido2Status::AssertionReceived(_sig) => {
                    // Need to re-acquire vault reference
                    drop(vault_guard);
                    let vault_guard = vs.vault.read().await;
                    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
                    vault
                        .auth_manager
                        .confirm_hardware()
                        .map_err(|e| format!("Auth error: {e}"))?;
                    vault.auth_manager.touch();
                    let capability = vault
                        .capabilities
                        .issue(auth_core::AuthStatus::BiometricUnlocked);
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
                    vault.auth_manager.lock();
                    vault.capabilities.revoke_all();
                    if let Err(e) = clear_agent_capability(
                        vault,
                        &vs.agent_capability,
                        &agent_capability_path(),
                    ) {
                        tracing::warn!(
                            "[auth] fido2 timeout failed to remove agent capability: {e}"
                        );
                    }
                    let _ = app_handle.emit(
                        "security-lock",
                        serde_json::json!({"reason": "fido2_timeout"}),
                    );
                    return Err("FIDO2 authentication timed out".into());
                }
                _ => return Err("FIDO2 authentication failed".into()),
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
                    .auth_manager
                    .try_biometric()
                    .map_err(|e| format!("Auth error: {e}"))?;
                vault.auth_manager.touch();
                let capability = vault.capabilities.issue(vault.auth_manager.status());
                tracing::info!("[auth] Biometric authentication succeeded");
                return Ok(HardwareConfirmation {
                    confirmed: true,
                    capability: Some(capability),
                });
            }
            Err(auth_core::AuthError::NotSupported) => {
                // Engine can't handle this — fall back to SoftwareAuth.
                // NotSupported does NOT count as a user denial (policy rule).
                vs.native_biometry_enabled
                    .store(false, std::sync::atomic::Ordering::Release);
                tracing::warn!(
                    "[auth] Biometric engine not supported — falling back to SoftwareAuth"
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
                        return Err("Biometric authentication failed 5 times. Falling back to manual confirmation.".into());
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

    // Fallback path: SoftwareAuth (no hardware needed)
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    vault
        .auth_manager
        .confirm_hardware()
        .map_err(|e| format!("Hardware confirmation failed: {e}"))?;
    vault.auth_manager.touch();
    let capability = vault.capabilities.issue(vault.auth_manager.status());
    tracing::info!("[auth] Software confirmation — vault unlocked");
    Ok(HardwareConfirmation {
        confirmed: true,
        capability: Some(capability),
    })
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

/// Rename an account (label is stored client-side in localStorage).
/// This is a convenience command — the vault backend doesn't store labels.
#[tauri::command]
pub async fn rename_account(
    _vault_state: State<'_, Arc<RwLock<VaultState>>>,
    _network: String,
    _address: String,
    _label: String,
) -> Result<(), String> {
    Ok(())
}

/// Get the BIP-39 mnemonic phrase (for seed re-export in Settings).
/// Requires wallet to be initialized. Returns the full phrase.
#[tauri::command]
pub async fn get_seed_phrase(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<String, String> {
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let vault = vault_guard.as_ref().ok_or("Vault not available")?;
    vault
        .get_mnemonic()
        .await
        .ok_or("Vault not initialized".into())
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

/// Sanitize PII from a crash report JSON value.
/// Strips: local filesystem paths, IP addresses, hex key material (64+ chars).
fn sanitize_crash_report(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => {
            let mut s = s.clone();
            // Remove home directory paths
            if let Some(home) = gullbur_homedir::home_dir() {
                let home_str = home.to_string_lossy();
                s = s.replace(&*home_str, "$HOME");
            }
            // Remove /tmp paths
            let cleaned: String = s
                .split_whitespace()
                .map(|word| {
                    if word.starts_with('/') || word.starts_with("./") || word.starts_with("../") {
                        // Keep filename:line but strip absolute prefixes
                        if word.contains(':') && word.contains(".rs") {
                            // It's a source location — keep relative form
                            let rel = word.rsplit('/').next().unwrap_or(word);
                            rel.to_string()
                        } else {
                            // It's a raw path — mask it
                            "$PATH".to_string()
                        }
                    } else if word.len() >= 64 && word.chars().all(|c| c.is_ascii_hexdigit()) {
                        // Looks like key material
                        let (prefix, _) = word.split_at(8);
                        format!("{prefix}...")
                    } else if is_ip_address(word) {
                        "[REDACTED]".to_string()
                    } else {
                        word.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            serde_json::Value::String(cleaned)
        }
        serde_json::Value::Object(map) => {
            let sanitized: serde_json::Map<_, _> = map
                .iter()
                .map(|(k, v)| (k.clone(), sanitize_crash_report(v)))
                .collect();
            serde_json::Value::Object(sanitized)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(sanitize_crash_report).collect())
        }
        other => other.clone(),
    }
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

/// Open a vault from a custom keystore file path.
/// Replaces the current vault instance with one loaded from the given file.
#[tauri::command]
pub async fn open_vault_from_path(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
    path: String,
) -> Result<(), String> {
    let path_buf = std::path::PathBuf::from(&path);
    if !path_buf.exists() {
        return Err(format!("Keystore file not found: {path}"));
    }
    // Load the keystore from the file and restore vault state
    let encrypted =
        std::fs::read(&path_buf).map_err(|e| format!("Failed to read keystore: {e}"))?;
    let vs = vault_state.write().await;
    let mut vault = vault_core::Vault::new();
    // Copy the encrypted seed into vault so try_restore can decrypt it
    vault.set_encrypted_seed(encrypted);
    vault
        .try_restore()
        .await
        .map_err(|e| format!("Failed to open vault: {e}"))?;
    *vs.vault.write().await = Some(vault);
    tracing::info!("Vault opened from custom path: {path}");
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
    if data.is_empty() {
        return Err("Keystore data is empty".into());
    }
    let vs = vault_state.write().await;
    let mut vault = vault_core::Vault::new();
    vault.set_encrypted_seed(data.clone());
    vault
        .try_restore()
        .await
        .map_err(|e| format!("Failed to open vault: {e}"))?;
    *vs.vault.write().await = Some(vault);
    tracing::info!("Vault opened from raw bytes ({} bytes)", data.len());
    Ok(())
}

#[tauri::command]
pub async fn get_keystore_bytes(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<Vec<u8>, String> {
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let _vault = vault_guard.as_ref().ok_or("Vault not available")?;
    vault_core::Vault::load_persisted_seed()
        .ok_or_else(|| "No persisted keystore found — vault may not be initialized".to_string())
}

/// Export the current vault's encrypted keystore to a custom file path.
/// Returns the number of bytes written on success.
#[tauri::command]
pub async fn export_current_keystore(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
    destination: String,
) -> Result<usize, String> {
    let vs = vault_state.read().await;
    let vault_guard = vs.vault.read().await;
    let _vault = vault_guard.as_ref().ok_or("Vault not available")?;

    let seed_data = vault_core::Vault::load_persisted_seed()
        .ok_or("No persisted keystore found — vault may not be initialized")?;

    let dest = std::path::Path::new(&destination);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("Failed to create directory: {e}"))?;
    }
    std::fs::write(dest, &seed_data).map_err(|e| format!("Write failed: {e}"))?;
    tracing::info!("Keystore exported to: {destination} ({})", seed_data.len());
    Ok(seed_data.len())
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
pub async fn check_for_updates() -> UpdateCheckResult {
    let token = std::env::var("GULLBUR_UPDATE_TOKEN").ok();
    match update_checker::check_for_updates("MarcusBrammeier/gullbur-enclave", token.as_deref())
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
    }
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
                json!({ "seed_phrase": "", "passphrase": "" }),
            )
            .await
            .expect("vault.initialize through the registry");
        let unlocked = vault
            .dispatch_registered("vault.unlock", json!({ "passphrase": "" }))
            .await
            .expect("vault.unlock through the registry");
        let token = unlocked
            .get("capability")
            .and_then(|v| v.as_str())
            .expect("vault.unlock mints a capability token")
            .to_string();
        let ack = vault
            .dispatch_registered(
                "vault.set_beta_gate",
                json!({ "acknowledged": true, "__capability": &token }),
            )
            .await
            .expect("vault.set_beta_gate through the registry");
        assert_eq!(ack["mainnet_acknowledged"], true);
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

        let with_xdg = resolve_token_base_dir(Some(xdg), Some(tmp.clone()), Some(home.clone()));
        assert_eq!(
            agent_capability_path_in(&with_xdg),
            std::path::PathBuf::from("/run/user/1000/agent-capability.token")
        );

        let with_tmp = resolve_token_base_dir(None, Some(tmp), Some(home.clone()));
        assert_eq!(
            agent_capability_path_in(&with_tmp),
            std::path::PathBuf::from("/tmp/agent-capability.token")
        );

        let with_home = resolve_token_base_dir(None, None, Some(home));
        assert_eq!(
            agent_capability_path_in(&with_home),
            std::path::PathBuf::from("/home/me/.gullbur/ipc-tokens/agent-capability.token")
        );

        let fallback = resolve_token_base_dir(None, None, None);
        assert_eq!(
            agent_capability_path_in(&fallback),
            std::path::PathBuf::from(".").join("agent-capability.token")
        );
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
        drop(vault_guard);
        let _ = std::fs::remove_dir_all(&root);
    }
}
