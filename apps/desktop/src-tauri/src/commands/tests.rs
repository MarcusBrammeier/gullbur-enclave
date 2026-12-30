//! Command-level tests for the Tauri shell commands.
//!
//! Split out of the original monolithic `commands.rs`; every item is re-exported
//! from `commands` so existing `commands::*` paths keep working.

use super::diagnostics::*;
use super::ipc::*;
use super::keystore::*;
use super::network::*;
use super::state::*;
use super::*;
use serde_json::json;
use std::sync::atomic::Ordering;
use vault_core::Vault;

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
        grant_agent_capability_in(vault, &state.agent_capability, &path).expect("grant succeeds");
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
