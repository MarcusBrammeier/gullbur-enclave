//! IPC server launch, token/agent-capability handling, and the isolation bridge commands.
//!
//! Split out of the original monolithic `commands.rs`; every item is re-exported
//! from `commands` so existing `commands::*` paths keep working.

use super::state::*;
use crate::isolation;
use std::sync::Arc;
use tauri::State;
use tokio::sync::RwLock;
use vault_core::Vault;
use vault_core::ipc_handlers::auth_rule;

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
pub(super) fn current_uid() -> Option<u32> {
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
pub(super) fn dedicated_temp_dir() -> std::path::PathBuf {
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
pub(super) fn resolve_token_base_dir(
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

pub(super) fn ipc_token_base_dir() -> std::path::PathBuf {
    resolve_token_base_dir(
        std::env::var_os("XDG_RUNTIME_DIR"),
        std::env::var_os("TMPDIR"),
        std::env::var_os("HOME"),
    )
}

/// Name of the agent capability file, placed next to the `gullbur-auth-*.token`
/// files so the MCP server can be pointed at it with `--capability-file`.
pub(super) const AGENT_CAPABILITY_FILE: &str = "agent-capability.token";

pub(super) fn agent_capability_path_in(base: &std::path::Path) -> std::path::PathBuf {
    base.join(AGENT_CAPABILITY_FILE)
}

/// Write `token` to `path` with owner-only permissions: parent directory `0700`
/// (created if needed), file `0600`, truncated on rewrite.
pub(super) fn write_agent_capability_file(
    path: &std::path::Path,
    token: &str,
) -> Result<(), String> {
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
pub(super) fn remove_agent_capability_file(path: &std::path::Path) -> Result<(), String> {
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
pub(super) fn clear_agent_capability(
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
pub(super) fn grant_agent_capability_in(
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

pub(super) fn revoke_agent_capability_in(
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
pub(super) fn isolation_registry_method(method: &str) -> Option<&str> {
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
pub(super) async fn dispatch_method(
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
