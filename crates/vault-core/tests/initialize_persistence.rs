#![allow(unsafe_code)]
// Test-only binary: process-global env overrides for isolated integration runs.
//! `vault.initialize` through the IPC handler must persist the sealed
//! seed exactly like `Vault::initialize`, so a fresh vault/lifecycle on the
//! same data directory can restore, unlock with the same mnemonic+passphrase,
//! and see the accounts created before restart.

mod common;

use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::JsonRpcRequest;
use serde_json::json;
use serial_test::serial;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use vault_core::Vault;
use vault_core::approval::ApprovalQueue;
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;

const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "correct horse battery staple";

fn temp_home() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "gullbur-init-persist-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp home");
    dir
}

#[tokio::test]
#[serial]
async fn initialize_through_ipc_persists_sealed_seed_and_survives_restart() {
    let tmp = temp_home();
    let original_home = std::env::var_os("HOME");
    unsafe {
        std::env::set_var("HOME", &tmp);
    }
    // Default data dir under the temp HOME (accounts.json lives here too).
    let data_dir = tmp.join(".gullbur");

    let created_address: String;
    {
        let vault = Vault::new().with_data_dir(&data_dir);
        let init = vault
            .dispatch_registered(
                "vault.initialize",
                json!({ "seed_phrase": TEST_MNEMONIC, "passphrase": PASSPHRASE }),
            )
            .await
            .expect("vault.initialize through the IPC handler");
        assert_eq!(init["initialized"], json!(true));

        // Sealed keystore exists, is owner-only, carries the v2 magic, and
        // never contains plaintext mnemonic/seed material.
        let keystore = data_dir.join("keystore");
        assert!(
            keystore.exists(),
            "keystore must be persisted by initialize"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&keystore)
                .expect("keystore metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "keystore must be 0600");
        }
        let raw = std::fs::read(&keystore).expect("read sealed keystore");
        assert!(
            raw.starts_with(b"GBKF"),
            "keystore must be an Argon2id v2 sealed blob"
        );
        assert!(
            !raw.windows(TEST_MNEMONIC.len())
                .any(|window| window == TEST_MNEMONIC.as_bytes()),
            "plaintext mnemonic must never appear on disk"
        );
        let phrase = crypto_core::keys::mnemonic_from_string(TEST_MNEMONIC).expect("mnemonic");
        let seed = crypto_core::keys::mnemonic_to_seed(phrase.as_words(), PASSPHRASE)
            .expect("derive seed");
        let seed_hex = hex::encode(&seed[..]);
        assert!(
            !raw.windows(seed_hex.len())
                .any(|window| window == seed_hex.as_bytes()),
            "plaintext seed hex must never appear on disk"
        );

        // Wrong passphrase does not unlock or mint a capability.
        let err = vault
            .dispatch_registered("vault.unlock", json!({ "passphrase": "wrong-passphrase" }))
            .await
            .expect_err("wrong passphrase must fail");
        assert_eq!(err.code, -32002);

        // Correct passphrase unlocks and mints a capability.
        let unlocked = vault
            .dispatch_registered("vault.unlock", json!({ "passphrase": PASSPHRASE }))
            .await
            .expect("vault.unlock with the right passphrase");
        let capability = unlocked["capability"]
            .as_str()
            .expect("unlock returns a capability")
            .to_string();

        // Create an account through the IPC handler; it persists to accounts.json.
        let approver = common::spawn_one_approver(Arc::clone(&vault.approval_queue));
        let account = vault
            .dispatch_registered(
                "vault.create_account",
                json!({
                    "network": "sepolia",
                    "index": 0,
                    "__capability": capability,
                }),
            )
            .await
            .expect("vault.create_account");
        approver.await.expect("create_account approver");
        created_address = account["address"]
            .as_str()
            .expect("account address")
            .to_string();
    } // first host/vault dropped — simulates process exit

    // Fresh host/vault on the same data directory (simulates restart).
    let mut fresh = Vault::new().with_data_dir(&data_dir);
    fresh.try_restore().await.expect("try_restore from disk");
    assert!(
        fresh.initialized.load(Ordering::SeqCst),
        "fresh vault must be initialized after restore"
    );
    // C-2: a restored-but-locked vault must not keep plaintext seed/mnemonic
    // resident; only the sealed blob is restored until unlock.
    assert_eq!(
        fresh.get_mnemonic().await,
        None,
        "locked restored vault must not hold the plaintext mnemonic"
    );
    assert!(
        fresh.seed.read().await.is_none(),
        "locked restored vault must not hold the plaintext seed"
    );

    // Accounts created before the restart are listed by the fresh host.
    // Locked restored status strips account metadata: minimal envelope only.
    let status = fresh
        .dispatch_registered("vault.status", json!({}))
        .await
        .expect("vault.status after restore");
    assert_eq!(status["initialized"], json!(true));
    assert_eq!(status["locked"], json!(true));
    assert!(
        status.get("accounts").is_none(),
        "locked status must not list accounts: {status}"
    );

    // Wrong passphrase fails on the restored vault and leaves it locked.
    let err = fresh
        .dispatch_registered("vault.unlock", json!({ "passphrase": "still-wrong" }))
        .await
        .expect_err("wrong passphrase must fail after restore");
    assert_eq!(err.code, -32002);
    assert!(
        fresh.auth_manager.status().is_locked(),
        "wrong passphrase must leave the vault locked"
    );

    // Correct passphrase unlocks the restored vault and accounts remain visible.
    let unlocked = fresh
        .dispatch_registered("vault.unlock", json!({ "passphrase": PASSPHRASE }))
        .await
        .expect("unlock after restore");
    assert_eq!(
        fresh.get_mnemonic().await.as_deref(),
        Some(TEST_MNEMONIC),
        "unlocked vault must hydrate the restored mnemonic"
    );
    assert!(
        fresh.seed.read().await.is_some(),
        "unlocked vault must hydrate the restored seed"
    );
    let capability = unlocked["capability"]
        .as_str()
        .expect("unlock capability")
        .to_string();
    let status = fresh
        .dispatch_registered("vault.status", json!({ "__capability": capability }))
        .await
        .expect("vault.status after unlock");
    assert!(
        status["accounts"]
            .as_array()
            .expect("accounts array")
            .iter()
            .any(|account| account["address"] == json!(created_address)),
        "unlocked restored host must list the account: {status}"
    );

    if let Some(home) = original_home {
        unsafe {
            std::env::set_var("HOME", home);
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn fresh_dispatcher_reports_initialized_and_locked_with_keystore_on_disk() {
    let tmp = temp_home();
    let data_dir = tmp.join(".gullbur");
    let persistence = vault_core::SeedPersistence::for_data_dir(&data_dir);
    let phrase = crypto_core::keys::mnemonic_from_string(TEST_MNEMONIC).expect("mnemonic");
    let seed = crypto_core::keys::mnemonic_to_seed(phrase.as_words(), PASSPHRASE).expect("seed");
    persistence
        .persist(&seed, TEST_MNEMONIC, true)
        .expect("persist sealed keystore");
    assert!(
        persistence.keystore_exists().expect("keystore check"),
        "keystore must exist on disk for this test"
    );

    // Fresh process state: in-memory init flag false, locked auth, no plaintext.
    let mut handler = MessageHandler::new();
    let plugin_host = Arc::new(RwLock::new(PluginHost::new_ephemeral()));
    let seed_slot: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(None));
    let mnemonic_slot: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(auth_core::AuthManager::new());
    ipc_handlers::register_vault_handlers_with_persistence(
        &mut handler,
        plugin_host,
        seed_slot,
        mnemonic_slot,
        Arc::clone(&initialized),
        approval_queue,
        Arc::clone(&auth),
        Arc::new(CapabilityAuthority::new()),
        Arc::new(BetaGate::new(tmp.join("beta"))),
        persistence.clone(),
    );

    let status = match handler
        .dispatch(JsonRpcRequest::new("vault.status", Some(json!({})), 1))
        .await
    {
        DispatchResult::Success(resp) => resp.result,
        DispatchResult::Error(err) => panic!("vault.status must answer: {err:?}"),
    };
    assert_eq!(
        status["initialized"],
        json!(true),
        "existing keystore on disk must report initialized=true: {status}"
    );
    assert_eq!(
        status["locked"],
        json!(true),
        "fresh dispatcher must report locked=true: {status}"
    );
    assert!(status.get("plugin_ids").is_none());
    assert!(status.get("networks").is_none());
    assert!(status.get("accounts").is_none());

    // The existing keystore is never overwritten by a re-initialize call.
    let reinit = handler
        .dispatch(JsonRpcRequest::new(
            "vault.initialize",
            Some(json!({ "seed_phrase": TEST_MNEMONIC, "passphrase": PASSPHRASE })),
            2,
        ))
        .await;
    match reinit {
        DispatchResult::Error(err) => assert_eq!(err.error.code, -32000),
        DispatchResult::Success(v) => panic!("initialize must reject existing keystore: {v:?}"),
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
