/// Gullbúr Enclave — Tauri v2 desktop shell library.
///
/// This module serves as the bridge between the Svelte 5 frontend and
/// the Rust vault-core engine. All cryptographic operations happen
/// exclusively in the Rust memory heap behind Tauri command handlers.
///
/// SECURITY: The isolation pattern creates a sandboxed iframe that
/// encrypts ALL IPC payloads with SubtleCrypto AES-GCM before they
/// reach the Rust backend. The main window's Svelte code never has
/// access to the encryption key.
///
/// SAFETY: The crash reporter writes panic info to disk. It captures
/// ONLY version string, panic message, and file:line backtrace.
/// NO seed data, keys, transactions, or addresses are ever included.
mod commands;
mod isolation;

use std::sync::Arc;
use tauri::Manager;
use tokio::sync::RwLock;

/// Write a sanitized crash report with owner-only permissions (dir 0700, file
/// 0600). Never overwrites another user's file; truncates its own target.
fn write_crash_report(
    crash_dir: &std::path::Path,
    timestamp: u128,
    payload: &serde_json::Value,
) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write;

    std::fs::create_dir_all(crash_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(crash_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let path = crash_dir.join(format!("crash-{timestamp}.json"));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    let body = serde_json::to_string_pretty(payload).unwrap_or_default();
    file.write_all(body.as_bytes())?;
    Ok(path)
}

/// Install a privacy-safe panic hook that writes crash reports to disk.
/// Captures only version, panic message, file:line location and a backtrace,
/// then runs the shared sanitizer (paths, tokens, secrets redacted) before
/// writing a 0600 file into a 0700 directory.
fn install_crash_reporter() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        let version = env!("CARGO_PKG_VERSION");
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let panic_msg = panic_info
            .to_string()
            .lines()
            .next()
            .unwrap_or("unknown panic")
            .to_string();
        let location = panic_info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "unknown".into());

        // Capture a backtrace string (non-verbose to avoid PII leaks in log)
        let backtrace = std::backtrace::Backtrace::capture();
        let backtrace_str = format!("{backtrace}");

        let payload = commands::sanitize_crash_report(&serde_json::json!({
            "version": version,
            "timestamp": timestamp,
            "panic": panic_msg,
            "location": location,
            "backtrace": backtrace_str,
        }));

        let crash_dir = gullbur_homedir::home_dir()
            .unwrap_or_default()
            .join(".gullbur")
            .join("crashes");
        let _ = write_crash_report(&crash_dir, timestamp, &payload);
        // Still call the default hook so the user sees the panic too
        default_hook(panic_info);
    }));
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Copy the legacy pre-rename data dir once, before any ~/.gullbur path is opened.
    vault_core::migrate::migrate_legacy_home();
    install_crash_reporter();
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_biometric::init());

    let builder = if cfg!(debug_assertions) {
        let builder = builder;
        #[cfg(feature = "dev-mcp")]
        let builder = builder.plugin(tauri_mcp::init());
        builder
    } else {
        builder
    };

    builder
        .setup(|app| {
            let mut vault_state = commands::VaultState::default();
            // Pass the app cache dir explicitly for IPC token / agent-capability
            // files instead of mutating the process-global TMPDIR env var (UB in
            // a multi-threaded process — audit H23).
            if let Ok(cache_dir) = app.path().app_cache_dir() {
                tracing::info!("IPC token dir: {}", cache_dir.display());
                vault_state.token_base_dir = Some(cache_dir);
            }
            // Cold start: restore the shared vault IN PLACE before managing
            // state so returning users see initialized=true (redirect to /lock,
            // not /onboarding) and the IPC server later binds to this same
            // vault's shared Arcs.
            if let Err(e) = tauri::async_runtime::block_on(async {
                let mut guard = vault_state.vault.write().await;
                if let Some(vault) = guard.as_mut() {
                    vault.try_restore().await
                } else {
                    Ok(())
                }
            }) {
                tracing::error!("Vault restore on startup failed: {e}");
            }

            let vault_state = Arc::new(RwLock::new(vault_state));
            let isolation_state = Arc::new(isolation::IsolationState::new());

            // The per-session isolation key is intentionally NOT logged (audit H24).
            tracing::info!("[isolation] session key generated");

            // Auto-launch IPC server on startup. The launch_ipc_server command
            // handler also checks ipc_handle before re-launching, so a second
            // call from the frontend is safe (no-op if already running).
            // NOTE: do NOT spawn the launch here — the frontend calls
            // invoke('launch_ipc_server') via connect(), and both paths need
            // vault.write(). Running them concurrently causes a deadlock
            // on startup, especially on slower devices / Android emulator.

            // Force window to configured size on first paint.
            // Tauri v2 on X11 starts webviews at 10×10 on headless Xvfb;
            // setup() runs too early so we defer via async_runtime::spawn.
            if let Some(window) = app.get_webview_window("main") {
                let win = window.clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    let _ = win
                        .set_size(tauri::LogicalSize::new(1200.0, 800.0))
                        .inspect_err(|e| tracing::warn!("set_size: {e}"));
                });
            }

            app.manage(vault_state);
            app.manage(isolation_state);

            #[cfg(debug_assertions)]
            if let Some(window) = app.get_webview_window("main") {
                window.open_devtools();
            }
            tracing::info!("Gullbúr Enclave vault initialized");
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_vault_status,
            commands::initialize_vault,
            commands::biometric_unlock_vault,
            commands::password_unlock_vault,
            commands::create_account,
            commands::get_balance,
            commands::sign_transaction,
            commands::broadcast_transaction,
            commands::get_transaction_history,
            commands::list_accounts,
            // Phase 2
            commands::simulate_transfer,
            commands::launch_ipc_server,
            commands::get_ipc_auth_token,
            // Isolation Pattern (key-exchange command intentionally not registered — H24)
            commands::isolation_invoke,
            // Auth
            commands::lock_vault,
            commands::confirm_hardware,
            commands::get_security_stats,
            // Tor
            commands::toggle_tor,
            // Testnet-only enforcement
            commands::set_testnet_only,
            // Account management
            commands::rename_account,
            // Vault file management
            commands::open_vault_from_path,
            commands::open_vault_from_bytes,
            // Console bridge (WebView -> Rust logs)
            commands::webview_log,
            commands::export_current_keystore,
            commands::get_keystore_bytes,
            // Bug Reporter
            commands::report_bug,
            // Update Checker
            commands::check_for_updates,
            // Debug Report
            commands::generate_debug_report,
            // H4-A Approval gating
            commands::approval_list,
            commands::approval_respond,
            // Agent MCP capability grant (M6b-2)
            commands::grant_agent_capability,
            commands::revoke_agent_capability,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_report_file_and_dir_are_owner_only() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir()
                .join(format!("gullbur-crash-test-{}-{nanos}", std::process::id()));
            let payload = serde_json::json!({ "panic": "test" });
            let path = write_crash_report(&dir, 123, &payload).expect("write crash report");
            assert_eq!(
                std::fs::metadata(&dir)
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
                std::fs::read_to_string(&path)
                    .expect("read crash")
                    .contains("\"panic\"")
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
