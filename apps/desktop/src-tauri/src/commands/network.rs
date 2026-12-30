//! Network/account Tauri commands: status, accounts, balances, signing, broadcast, history, simulation, Tor, testnet-only, update check.
//!
//! Split out of the original monolithic `commands.rs`; every item is re-exported
//! from `commands` so existing `commands::*` paths keep working.

use super::state::*;
use serde_json::json;
use std::sync::Arc;
use tauri::State;
use tokio::sync::RwLock;
use vault_core::Vault;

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

/// Desktop adapter for `vault.create_account`: passes the desktop pseudo-origin so the
/// registered handler still runs the H4-A approval gate, then maps the handler's Account
/// JSON to the Tauri `AccountInfo` return shape.
pub(super) async fn create_account_on(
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

pub(super) async fn get_balance_on(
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
pub(super) async fn sign_transaction_on(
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

pub(super) async fn broadcast_transaction_on(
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

pub(super) async fn get_transaction_history_on(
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

pub(super) const SIMULATE_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Hard cap on a simulation RPC response body (256 KiB).
pub(super) const SIMULATE_MAX_RESPONSE_BYTES: usize = 256 * 1024;

pub(super) struct SimulateNetwork {
    pub(super) rpc_url: &'static str,
    #[allow(dead_code)]
    pub(super) chain_id: u64,
    pub(super) is_testnet: bool,
}

pub(super) fn simulate_network(network: &str) -> Option<SimulateNetwork> {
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
pub(super) fn parse_simulate_value(value: &str) -> Result<u128, String> {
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
pub(super) fn build_simulate_client(proxy: Option<&str>) -> Result<reqwest::Client, String> {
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
pub(super) async fn read_simulate_json(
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

pub(super) async fn simulate_transfer_on(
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
