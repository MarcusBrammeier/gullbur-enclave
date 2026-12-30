//! Approval-queue Tauri commands (`approval_list`, `approval_respond`).
//!
//! Split out of the original monolithic `commands.rs`; every item is re-exported
//! from `commands` so existing `commands::*` paths keep working.

use super::state::*;
use std::sync::Arc;
use tauri::State;
use tokio::sync::RwLock;
use vault_core::approval::ApprovalRequest;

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
