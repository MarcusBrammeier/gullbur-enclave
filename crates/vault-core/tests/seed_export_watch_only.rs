#![allow(unsafe_code)]
// Test-only binary: process-global env overrides for isolated integration runs.
//! Seed export (`vault.export_seed`) and watch-only account
//! (`vault.add_watch_only_account`) tests.
//!
//! Covers:
//! - locked vault refuses `vault.export_seed` with -32002;
//! - unlocked + initialized vault returns the mnemonic and the 64-byte seed hex;
//! - unlocked but uninitialized vault answers -32000 "Vault is not initialized";
//! - watch-only add rejects unknown networks and invalid addresses with -32602;
//! - a valid watch-only account is stored with `watch_only: true`, listed by
//!   `vault.status`, persisted to `accounts.json`, and survives a host reload;
//! - send/sign from a watch-only address is refused with -32000;
//! - normally derived accounts keep the old JSON shape and are not flagged.

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

use auth_core::AuthManager;
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::{JsonRpcRequest, RpcError};
use serde_json::{Value, json};
use serial_test::serial;
use tokio::sync::RwLock;
use vault_core::approval::ApprovalQueue;
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;

const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const WATCH_ADDRESS: &str = "0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B";
const OTHER_ADDRESS: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";

struct Fixture {
    handler: MessageHandler,
    auth: Arc<AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    plugin_host: Arc<RwLock<PluginHost>>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
    seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    mnemonic: Arc<RwLock<Option<String>>>,
    beta_dir: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.beta_dir);
    }
}

fn temp_home(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("gullbur-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp home");
    dir
}

fn fixture_with_host(plugin_host: PluginHost) -> Fixture {
    let mut handler = MessageHandler::new();
    let plugin_host = Arc::new(RwLock::new(plugin_host));
    let seed = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
    let capabilities = Arc::new(CapabilityAuthority::new());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let beta_dir = std::env::temp_dir().join(format!(
        "gullbur-watchonly-beta-{}-{nanos}",
        std::process::id()
    ));
    let beta_gate = BetaGate::new(&beta_dir);
    beta_gate
        .set_acknowledged(true)
        .expect("acknowledge isolated beta gate");
    ipc_handlers::register_vault_handlers_with(
        &mut handler,
        Arc::clone(&plugin_host),
        Arc::clone(&seed),
        Arc::clone(&mnemonic),
        initialized,
        Arc::clone(&approval_queue),
        Arc::clone(&auth),
        Arc::clone(&capabilities),
        Arc::new(beta_gate),
    );
    Fixture {
        handler,
        auth,
        capabilities,
        plugin_host,
        approval_queue,
        seed,
        mnemonic,
        beta_dir,
    }
}

async fn dispatch(handler: &MessageHandler, method: &str, params: Value) -> DispatchResult {
    handler
        .dispatch(JsonRpcRequest::new(method, Some(params), 1))
        .await
}

fn expect_success(outcome: DispatchResult, context: &str) -> Value {
    match outcome {
        DispatchResult::Success(v) => v.result,
        DispatchResult::Error(e) => panic!("{context}: expected success, got error: {:?}", e.error),
    }
}

fn expect_error(outcome: DispatchResult, context: &str) -> RpcError {
    match outcome {
        DispatchResult::Error(e) => e.error,
        DispatchResult::Success(v) => {
            panic!("{context}: expected error, got success: {:?}", v.result)
        }
    }
}

fn unlock(fixture: &Fixture) -> String {
    fixture
        .auth
        .try_biometric()
        .expect("test invariant: biometric unlock");
    fixture.capabilities.issue(fixture.auth.status())
}

#[tokio::test]
#[serial]
async fn export_seed_is_locked_then_returns_mnemonic_and_seed_hex() {
    let tmp = temp_home("export-seed");
    let original_home = std::env::var_os("HOME");
    unsafe {
        std::env::set_var("HOME", &tmp);
    }
    let fixture = fixture_with_host(PluginHost::new());

    // Initialize from a known mnemonic through the real IPC handler.
    let init = expect_success(
        dispatch(
            &fixture.handler,
            "vault.initialize",
            json!({ "seed_phrase": TEST_MNEMONIC, "passphrase": "test-passphrase" }),
        )
        .await,
        "vault.initialize",
    );
    assert_eq!(init["success"], true);

    // Locked (unauthenticated) -> auth-required -32002.
    let locked = expect_error(
        dispatch(&fixture.handler, "vault.export_seed", json!({})).await,
        "export_seed while locked",
    );
    assert_eq!(locked.code, -32002);
    assert_eq!(
        locked
            .data
            .as_ref()
            .and_then(|d| d.get("required_level"))
            .and_then(|v| v.as_str()),
        Some("biometric_unlocked")
    );

    // Unlock and export.
    let capability = unlock(&fixture);

    // C-2(c): export_seed requires explicit human approval via the queue.
    {
        let queue = Arc::clone(&fixture.approval_queue);
        tokio::spawn(async move {
            for _ in 0..100 {
                let pending = queue.read().await.list_pending();
                if let Some(req) = pending.first() {
                    assert_eq!(req.method, "vault.export_seed");
                    assert!(
                        req.description.contains("Export recovery seed phrase"),
                        "unexpected description: {}",
                        req.description
                    );
                    queue.write().await.respond(&req.id, true, None);
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
    }

    let exported = expect_success(
        dispatch(
            &fixture.handler,
            "vault.export_seed",
            json!({ "__capability": capability }),
        )
        .await,
        "export_seed while unlocked",
    );
    assert_eq!(
        exported["mnemonic"].as_str(),
        Some(TEST_MNEMONIC),
        "export must return the stored mnemonic"
    );
    let seed_hex = exported["seed_hex"].as_str().expect("seed_hex string");
    assert_eq!(seed_hex.len(), 128, "64-byte seed must be 128 hex chars");
    let phrase = crypto_core::keys::mnemonic_from_string(TEST_MNEMONIC).expect("valid mnemonic");
    let expected_seed = crypto_core::keys::mnemonic_to_seed(phrase.as_words(), "test-passphrase")
        .expect("derive seed");
    assert_eq!(seed_hex, hex::encode(&expected_seed[..]));

    if let Some(home) = original_home {
        unsafe {
            std::env::set_var("HOME", home);
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn export_seed_uninitialized_vault_is_an_error() {
    let fixture = fixture_with_host(PluginHost::new_ephemeral());
    let capability = unlock(&fixture);
    {
        let queue = Arc::clone(&fixture.approval_queue);
        tokio::spawn(async move {
            for _ in 0..100 {
                let pending = queue.read().await.list_pending();
                if let Some(req) = pending.first() {
                    queue.write().await.respond(&req.id, true, None);
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
    }
    let err = expect_error(
        dispatch(
            &fixture.handler,
            "vault.export_seed",
            json!({ "__capability": capability }),
        )
        .await,
        "export_seed without a seed",
    );
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("Vault is not initialized"),
        "unexpected message: {}",
        err.message
    );
}

#[tokio::test]
async fn export_seed_denied_by_approval_does_not_reveal_secret() {
    let fixture = fixture_with_host(PluginHost::new_ephemeral());
    let capability = unlock(&fixture);
    {
        let queue = Arc::clone(&fixture.approval_queue);
        tokio::spawn(async move {
            for _ in 0..100 {
                let pending = queue.read().await.list_pending();
                if let Some(req) = pending.first() {
                    queue
                        .write()
                        .await
                        .respond(&req.id, false, Some("no".into()));
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
    }
    let err = expect_error(
        dispatch(
            &fixture.handler,
            "vault.export_seed",
            json!({ "__capability": capability }),
        )
        .await,
        "export_seed denied",
    );
    assert_eq!(err.code, -32001);
    assert!(err.message.contains("User denied"), "got: {}", err.message);
}

#[tokio::test]
#[serial]
async fn export_seed_locked_while_waiting_for_approval_fails_closed() {
    let tmp = temp_home("export-seed-lock-midwait");
    let original_home = std::env::var_os("HOME");
    unsafe {
        std::env::set_var("HOME", &tmp);
    }
    let fixture = fixture_with_host(PluginHost::new());
    expect_success(
        dispatch(
            &fixture.handler,
            "vault.initialize",
            json!({ "seed_phrase": TEST_MNEMONIC, "passphrase": "test-passphrase" }),
        )
        .await,
        "vault.initialize",
    );
    let capability = unlock(&fixture);

    // The UI waits for approval; while it is pending the vault locks (which
    // clears the in-memory plaintext). The user still clicks "approve".
    {
        let queue = Arc::clone(&fixture.approval_queue);
        let auth = Arc::clone(&fixture.auth);
        let seed = Arc::clone(&fixture.seed);
        let mnemonic = Arc::clone(&fixture.mnemonic);
        tokio::spawn(async move {
            for _ in 0..100 {
                let pending = queue.read().await.list_pending();
                if let Some(req) = pending.first() {
                    *seed.write().await = None;
                    *mnemonic.write().await = None;
                    auth.lock();
                    queue.write().await.respond(&req.id, true, None);
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
    }

    let err = expect_error(
        dispatch(
            &fixture.handler,
            "vault.export_seed",
            json!({ "__capability": capability }),
        )
        .await,
        "export_seed after lock mid-wait",
    );
    assert_eq!(
        err.code, -32003,
        "approval must be cancelled: {}",
        err.message
    );
    let rendered = format!("{:?} {:?}", err, err.data);
    assert!(
        !rendered.contains(TEST_MNEMONIC),
        "locked export must never return the mnemonic"
    );
    assert!(!fixture.auth.status().can_sign());
    // The sealed keystore is still on disk but must not have been unsealed.
    assert!(tmp.join(".gullbur").join("keystore").exists());

    if let Some(home) = original_home {
        unsafe {
            std::env::set_var("HOME", home);
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[serial]
async fn export_seed_never_unseals_disk_when_memory_plaintext_is_wiped() {
    let tmp = temp_home("export-seed-no-disk-fallback");
    let original_home = std::env::var_os("HOME");
    unsafe {
        std::env::set_var("HOME", &tmp);
    }
    let fixture = fixture_with_host(PluginHost::new());
    expect_success(
        dispatch(
            &fixture.handler,
            "vault.initialize",
            json!({ "seed_phrase": TEST_MNEMONIC, "passphrase": "test-passphrase" }),
        )
        .await,
        "vault.initialize",
    );
    let capability = unlock(&fixture);

    // Simulate a race where the vault's in-memory plaintext was wiped but the
    // auth flag has not flipped yet: the handler must fail closed instead of
    // falling back to unsealing the persisted keystore from disk.
    *fixture.seed.write().await = None;
    *fixture.mnemonic.write().await = None;
    {
        let queue = Arc::clone(&fixture.approval_queue);
        tokio::spawn(async move {
            for _ in 0..100 {
                let pending = queue.read().await.list_pending();
                if let Some(req) = pending.first() {
                    queue.write().await.respond(&req.id, true, None);
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
    }

    let err = expect_error(
        dispatch(
            &fixture.handler,
            "vault.export_seed",
            json!({ "__capability": capability }),
        )
        .await,
        "export_seed with wiped memory",
    );
    assert_eq!(err.code, -32002, "expected locked error: {}", err.message);
    assert!(
        err.message.contains("locked"),
        "unexpected message: {}",
        err.message
    );
    assert!(!format!("{:?} {:?}", err, err.data).contains(TEST_MNEMONIC));
    assert!(tmp.join(".gullbur").join("keystore").exists());

    if let Some(home) = original_home {
        unsafe {
            std::env::set_var("HOME", home);
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[serial]
async fn watch_only_account_validates_persists_lists_and_blocks_send() {
    let tmp = temp_home("watch-only");
    let original_home = std::env::var_os("HOME");
    unsafe {
        std::env::set_var("HOME", &tmp);
    }
    let fixture = fixture_with_host(PluginHost::new());

    // Initialize the wallet so plugins are registered and a normal account can
    // be derived alongside the watch-only one.
    expect_success(
        dispatch(
            &fixture.handler,
            "vault.initialize",
            json!({ "seed_phrase": TEST_MNEMONIC, "passphrase": "test-passphrase" }),
        )
        .await,
        "vault.initialize",
    );
    let capability = unlock(&fixture);

    // Unknown network -> -32602.
    let bad_network = expect_error(
        dispatch(
            &fixture.handler,
            "vault.add_watch_only_account",
            json!({
                "network": "not-a-network",
                "address": WATCH_ADDRESS,
                "__capability": capability,
            }),
        )
        .await,
        "add watch-only on unknown network",
    );
    assert_eq!(bad_network.code, -32602);

    // Bad address -> -32602.
    let bad_address = expect_error(
        dispatch(
            &fixture.handler,
            "vault.add_watch_only_account",
            json!({
                "network": "sepolia",
                "address": "definitely-not-an-address",
                "__capability": capability,
            }),
        )
        .await,
        "add watch-only with invalid address",
    );
    assert_eq!(bad_address.code, -32602);

    // Good address -> stored as watch-only.
    let added = expect_success(
        dispatch(
            &fixture.handler,
            "vault.add_watch_only_account",
            json!({
                "network": "sepolia",
                "address": WATCH_ADDRESS,
                "label": "Cold storage",
                "__capability": capability,
            }),
        )
        .await,
        "add watch-only account",
    );
    assert_eq!(added["watch_only"], true);
    assert_eq!(added["network"], "sepolia");
    assert_eq!(added["address"], WATCH_ADDRESS);
    assert_eq!(added["label"], "Cold storage");
    assert!(
        added["id"]
            .as_str()
            .is_some_and(|id| id.starts_with("watch-only:"))
    );

    // A normal account derived from the seed keeps the old JSON shape (no
    // watch_only field) and is not flagged as watch-only.
    let approver = common::spawn_one_approver(Arc::clone(&fixture.approval_queue));
    let normal = expect_success(
        dispatch(
            &fixture.handler,
            "vault.create_account",
            json!({ "network": "sepolia", "index": 0, "__capability": capability }),
        )
        .await,
        "vault.create_account",
    );
    approver.await.expect("create_account approver");
    let normal_address = normal["address"].as_str().expect("normal address");
    assert_eq!(normal.get("watch_only"), None);

    // vault.status lists both accounts, with watch_only true only for the
    // watch-only entry.
    let status = expect_success(
        dispatch(&fixture.handler, "vault.status", json!({})).await,
        "vault.status",
    );
    let accounts = status["accounts"].as_array().expect("accounts array");
    let listed_normal = accounts
        .iter()
        .find(|a| a["address"] == normal_address)
        .expect("normal account listed");
    assert_eq!(listed_normal.get("watch_only"), None);
    let listed_watch = accounts
        .iter()
        .find(|a| a["address"] == WATCH_ADDRESS)
        .expect("watch-only account listed");
    assert_eq!(listed_watch["watch_only"], true);

    // Persisted to accounts.json, encrypted at rest (not plaintext JSON).
    let accounts_file = tmp.join(".gullbur").join("accounts.json");
    let raw = std::fs::read(&accounts_file).expect("accounts.json persisted");
    assert!(
        serde_json::from_slice::<Value>(&raw).is_err(),
        "accounts.json must be encrypted at rest"
    );

    // Reloading a fresh host from the same HOME restores the watch-only entry.
    {
        let fresh = PluginHost::new();
        let reloaded = fresh
            .list_accounts()
            .into_iter()
            .find(|a| a.network == "sepolia" && a.address == WATCH_ADDRESS)
            .expect("watch-only account reloaded from accounts.json");
        assert!(reloaded.watch_only);
        assert_eq!(reloaded.label.as_deref(), Some("Cold storage"));
        assert!(fresh.is_watch_only_address(WATCH_ADDRESS));
        assert!(!fresh.is_watch_only_address(normal_address));
    }

    // Sending from the watch-only address is rejected with -32000.
    let send_err = expect_error(
        dispatch(
            &fixture.handler,
            "vault.send_transaction",
            json!({
                "network": "sepolia",
                "from": WATCH_ADDRESS,
                "to": OTHER_ADDRESS,
                "amount": "1",
                "__capability": capability,
            }),
        )
        .await,
        "send from watch-only account",
    );
    assert_eq!(send_err.code, -32000);
    assert_eq!(send_err.message, "watch-only account cannot send");

    // Signing that names the watch-only address as the source is also refused.
    let sign_err = expect_error(
        dispatch(
            &fixture.handler,
            "vault.sign_transaction",
            json!({
                "network": "sepolia",
                "tx_hex": "00",
                "key_id": "x",
                "from": WATCH_ADDRESS,
                "__capability": capability,
            }),
        )
        .await,
        "sign from watch-only account",
    );
    assert_eq!(sign_err.code, -32000);
    assert_eq!(sign_err.message, "watch-only account cannot send");

    // Host-level guard: build_transaction (defense in depth) refuses too.
    {
        let host = fixture.plugin_host.read().await;
        let request = wallet_plugin::TxRequest {
            from: WATCH_ADDRESS.to_string(),
            to: OTHER_ADDRESS.to_string(),
            amount: 1,
            fee_rate: None,
            fee_level: None,
        };
        let err = host
            .build_transaction(&request, "sepolia")
            .await
            .expect_err("host build must refuse watch-only source");
        assert!(
            err.to_string().contains("watch-only account cannot send"),
            "unexpected host error: {err}"
        );
    }

    if let Some(home) = original_home {
        unsafe {
            std::env::set_var("HOME", home);
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}
