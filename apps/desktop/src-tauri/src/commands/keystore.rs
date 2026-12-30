//! Keystore import/export Tauri commands and private-file helpers.
//!
//! Split out of the original monolithic `commands.rs`; every item is re-exported
//! from `commands` so existing `commands::*` paths keep working.

use super::ipc::{agent_capability_path_in, clear_agent_capability};
use super::state::*;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tauri::State;
use tokio::sync::RwLock;
use vault_core::Vault;

// ── Vault File Management ───────────────────────────────────────────────

/// Replace the active vault with a newly imported instance and rebind the IPC
/// server to it. Replacing `vs.vault` WITHOUT restarting the server leaves the
/// old IPC handler map pointing at the previous vault's Arcs (split brain);
/// this helper stops the old server first and relaunches it against the new
/// shared vault when it was running.
pub(super) async fn install_imported_vault(vs: &VaultState, vault: Vault) -> Result<(), String> {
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
pub(super) async fn approve_keystore_replacement_with(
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
pub(super) async fn approve_keystore_replacement(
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
    vault.set_encrypted_seed(encrypted).await;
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
    vault.set_encrypted_seed(data).await;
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

pub(super) async fn get_keystore_bytes_for(vault: &Vault) -> Result<Vec<u8>, String> {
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
pub(super) fn export_destination_filename(destination: &str) -> Result<String, String> {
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
pub(super) fn write_private_file_atomic(path: &std::path::Path, blob: &[u8]) -> Result<(), String> {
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
pub(super) async fn export_current_keystore_for(
    vault: &Vault,
    destination: &str,
) -> Result<usize, String> {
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
