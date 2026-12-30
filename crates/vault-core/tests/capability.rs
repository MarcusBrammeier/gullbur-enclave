//! E4 / F8: per-call capability tokens at the dispatch boundary.
//!
//! Authorization is a token minted after unlock and presented on every protected call
//! (`params.__capability`), checked by the AUTH_TABLE dispatch guard. These tests pin the
//! contract:
//!   (a) unlocked + no token            → -32002, data.capability == "missing"
//!   (b) unlocked + bogus token         → -32002, data.capability == "invalid"
//!   (c) valid token                    → the handler runs
//!   (d) after auth.lock()              → the previously valid token is rejected
//!   (e) vault.unlock wrong passphrase  → error, no token, auth unchanged
//!   (f) vault.unlock right passphrase  → {"unlocked": true, "capability": ...} and it works
//!   (g) vault.unlock missing passphrase→ -32602
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use auth_core::{AuthManager, AuthStatus};
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::{JsonRpcRequest, RpcError};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use vault_core::approval::ApprovalQueue;
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;

struct Fixture {
    handler: MessageHandler,
    auth: Arc<AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    mnemonic: Arc<RwLock<Option<String>>>,
    beta_dir: std::path::PathBuf,
    persist_dir: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.beta_dir);
        let _ = std::fs::remove_dir_all(&self.persist_dir);
    }
}

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

/// Unique per-fixture temp directory: pid + monotonic counter + timestamp so
/// concurrently running tests (threads or separate cargo test processes) can
/// never collide on a path and delete each other's state.
fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-capability-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create isolated temp dir");
    dir
}

fn fixture() -> Fixture {
    let mut handler = MessageHandler::new();
    let plugin_host = Arc::new(RwLock::new(PluginHost::new()));
    let seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(None));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    common::spawn_auto_approver(Arc::clone(&approval_queue));
    let auth = Arc::new(AuthManager::new());
    let capabilities = Arc::new(CapabilityAuthority::new());
    // Isolated beta-gate state, acknowledged: these tests pin the F8
    // capability-token contract, not the beta gate (pinned in beta_gate.rs).
    let beta_dir = temp_dir("beta");
    let persist_dir = temp_dir("seed");
    let beta_gate = BetaGate::new(&beta_dir);
    beta_gate
        .set_acknowledged(true)
        .expect("acknowledge isolated beta gate");
    ipc_handlers::register_vault_handlers_with_persistence(
        &mut handler,
        plugin_host,
        Arc::clone(&seed),
        Arc::clone(&mnemonic),
        initialized,
        approval_queue,
        Arc::clone(&auth),
        Arc::clone(&capabilities),
        Arc::new(beta_gate),
        vault_core::SeedPersistence::for_data_dir(&persist_dir),
    );
    Fixture {
        handler,
        auth,
        capabilities,
        seed,
        mnemonic,
        beta_dir,
        persist_dir,
    }
}

async fn dispatch(handler: &MessageHandler, method: &str, params: Value) -> DispatchResult {
    handler
        .dispatch(JsonRpcRequest::new(method, Some(params), 1))
        .await
}

fn expect_error(outcome: DispatchResult, context: &str) -> RpcError {
    match outcome {
        DispatchResult::Error(e) => e.error,
        DispatchResult::Success(v) => panic!("{context}: expected error, got success: {v:?}"),
    }
}

fn capability_flag(err: &RpcError) -> Option<String> {
    err.data
        .as_ref()
        .and_then(|d| d.get("capability"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

fn required_level(err: &RpcError) -> Option<String> {
    err.data
        .as_ref()
        .and_then(|d| d.get("required_level"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// The protected call used throughout: with a valid capability it reaches the handler,
/// which fails with -32000 ("Vault is not initialized") because no seed is stored.
const PROTECTED: &str = "vault.create_account";

fn protected_params(capability: Option<&str>) -> Value {
    match capability {
        Some(token) => json!({ "network": "bitcoin", "index": 0, "__capability": token }),
        None => json!({ "network": "bitcoin", "index": 0 }),
    }
}

pub const TEST_PASSPHRASE: &str = "test-passphrase";

/// Initialize the vault through the handler with a thrown-away mnemonic + passphrase,
/// leaving the vault initialized but locked.
async fn initialize_vault(f: &Fixture, passphrase: &str) {
    let mnemonic = crypto_core::keys::generate_mnemonic(crypto_core::MnemonicStrength::TwelveWords)
        .expect("test invariant: mnemonic");
    let outcome = dispatch(
        &f.handler,
        "vault.initialize",
        json!({ "seed_phrase": mnemonic.to_string(), "passphrase": passphrase }),
    )
    .await;
    match outcome {
        DispatchResult::Success(resp) => {
            assert_eq!(resp.result["initialized"], true);
        }
        DispatchResult::Error(e) => panic!("vault.initialize failed: {e:?}"),
    }
    assert!(f.seed.read().await.is_some(), "seed stored after init");
    assert!(
        f.mnemonic.read().await.is_some(),
        "mnemonic stored after init"
    );
    assert!(
        f.auth.status().is_locked(),
        "init must not auto-unlock (H1)"
    );
}

#[tokio::test]
async fn unlocked_without_capability_is_rejected_as_missing() {
    let f = fixture();
    f.auth.try_biometric().expect("test invariant: unlock");

    let err = expect_error(
        dispatch(&f.handler, PROTECTED, protected_params(None)).await,
        "missing capability",
    );
    assert_eq!(err.code, -32002);
    assert_eq!(capability_flag(&err).as_deref(), Some("missing"));
    assert_eq!(required_level(&err).as_deref(), Some("biometric_unlocked"));
    assert_eq!(err.message, "Capability token required: biometric_unlocked");
}

#[tokio::test]
async fn unlocked_with_bogus_capability_is_rejected_as_invalid() {
    let f = fixture();
    f.auth.try_biometric().expect("test invariant: unlock");

    let err = expect_error(
        dispatch(&f.handler, PROTECTED, protected_params(Some("deadbeef"))).await,
        "bogus capability",
    );
    assert_eq!(err.code, -32002);
    assert_eq!(capability_flag(&err).as_deref(), Some("invalid"));
    assert_eq!(required_level(&err).as_deref(), Some("biometric_unlocked"));
}

#[tokio::test]
async fn valid_capability_lets_the_handler_run() {
    let f = fixture();
    f.auth.try_biometric().expect("test invariant: unlock");
    let token = f.capabilities.issue(AuthStatus::BiometricUnlocked);

    // No seed is stored, so the handler itself fails with -32000 — the point is that the
    // guard passed and the handler body ran (not -32002 capability/auth rejection).
    let err = expect_error(
        dispatch(&f.handler, PROTECTED, protected_params(Some(&token))).await,
        "valid capability",
    );
    assert_eq!(
        err.code, -32000,
        "handler body must run: expected -32000 vault-not-initialized, got {err:?}"
    );
    assert!(
        err.message.contains("not initialized"),
        "expected the handler's own error, got: {}",
        err.message
    );
}

#[tokio::test]
async fn lock_rejects_a_previously_valid_capability() {
    let f = fixture();
    f.auth.try_biometric().expect("test invariant: unlock");
    let token = f.capabilities.issue(AuthStatus::BiometricUnlocked);

    // Sanity: the token works while unlocked.
    let err = expect_error(
        dispatch(&f.handler, PROTECTED, protected_params(Some(&token))).await,
        "before lock",
    );
    assert_eq!(err.code, -32000, "handler ran before lock");

    f.auth.lock();

    let err = expect_error(
        dispatch(&f.handler, PROTECTED, protected_params(Some(&token))).await,
        "after lock",
    );
    assert_eq!(err.code, -32002);
    assert_eq!(
        required_level(&err).as_deref(),
        Some("biometric_unlocked"),
        "a locked vault must reject on the ambient auth check"
    );
    assert!(
        capability_flag(&err).is_none(),
        "the lock rejection is the ambient auth error, not a capability verdict"
    );
}

#[tokio::test]
async fn unlock_with_wrong_passphrase_errors_and_mints_nothing() {
    let f = fixture();
    initialize_vault(&f, TEST_PASSPHRASE).await;

    let err = expect_error(
        dispatch(
            &f.handler,
            "vault.unlock",
            json!({ "passphrase": "wrong-passphrase" }),
        )
        .await,
        "wrong passphrase",
    );
    assert_eq!(err.code, -32002);
    assert_eq!(err.message, "Incorrect passphrase");
    assert!(
        f.auth.status().is_locked(),
        "a wrong passphrase must not change auth state"
    );
    assert!(
        f.capabilities.is_empty(),
        "a wrong passphrase must not mint a capability"
    );
}

#[tokio::test]
async fn unlock_with_right_passphrase_returns_a_working_capability() {
    let f = fixture();
    initialize_vault(&f, TEST_PASSPHRASE).await;

    let outcome = dispatch(
        &f.handler,
        "vault.unlock",
        json!({ "passphrase": TEST_PASSPHRASE }),
    )
    .await;
    let result = match outcome {
        DispatchResult::Success(resp) => resp.result,
        DispatchResult::Error(e) => panic!("vault.unlock failed: {e:?}"),
    };
    assert_eq!(result["unlocked"], true);
    let token = result["capability"]
        .as_str()
        .expect("vault.unlock must return a capability token")
        .to_string();
    assert_eq!(token.len(), 64, "32 random bytes as 64 hex chars");
    assert_eq!(f.auth.status(), AuthStatus::PasswordUnlocked);

    // The minted token passes the guard and the protected handler runs.
    let err = expect_error(
        dispatch(&f.handler, PROTECTED, protected_params(Some(&token))).await,
        "protected call with unlock token",
    );
    assert_ne!(
        err.code, -32002,
        "the capability minted by vault.unlock must satisfy the guard"
    );
}

#[tokio::test]
async fn unlock_while_already_unlocked_still_mints_a_fresh_capability() {
    let f = fixture();
    initialize_vault(&f, TEST_PASSPHRASE).await;

    let first = match dispatch(
        &f.handler,
        "vault.unlock",
        json!({ "passphrase": TEST_PASSPHRASE }),
    )
    .await
    {
        DispatchResult::Success(resp) => resp.result["capability"]
            .as_str()
            .expect("first capability")
            .to_string(),
        DispatchResult::Error(e) => panic!("first unlock failed: {e:?}"),
    };
    assert!(f.auth.status().can_sign());

    let second = match dispatch(
        &f.handler,
        "vault.unlock",
        json!({ "passphrase": TEST_PASSPHRASE }),
    )
    .await
    {
        DispatchResult::Success(resp) => resp.result["capability"]
            .as_str()
            .expect("second capability")
            .to_string(),
        DispatchResult::Error(e) => panic!("second unlock failed: {e:?}"),
    };
    assert_ne!(first, second, "a fresh token is minted on every unlock");

    // Both tokens remain live for the unlocked window.
    assert!(f.capabilities.verify(&first, AuthStatus::BiometricUnlocked));
    assert!(
        f.capabilities
            .verify(&second, AuthStatus::BiometricUnlocked)
    );
}

#[tokio::test]
async fn unlock_without_passphrase_is_invalid_params() {
    let f = fixture();
    initialize_vault(&f, TEST_PASSPHRASE).await;

    let err = expect_error(
        dispatch(&f.handler, "vault.unlock", json!({})).await,
        "missing passphrase",
    );
    assert_eq!(err.code, -32602);
    assert!(f.auth.status().is_locked());
    assert!(f.capabilities.is_empty());
}

#[tokio::test]
async fn unlock_with_non_string_passphrase_is_invalid_params() {
    let f = fixture();
    initialize_vault(&f, TEST_PASSPHRASE).await;

    let err = expect_error(
        dispatch(&f.handler, "vault.unlock", json!({ "passphrase": 123 })).await,
        "non-string passphrase",
    );
    assert_eq!(err.code, -32602);
    assert!(f.auth.status().is_locked());
    assert!(f.capabilities.is_empty());
}

#[tokio::test]
async fn unlock_before_initialization_errors_without_minting() {
    let f = fixture();
    // No mnemonic/seed stored: a syntactically valid passphrase cannot unlock.
    let err = expect_error(
        dispatch(&f.handler, "vault.unlock", json!({ "passphrase": "" })).await,
        "unlock before init",
    );
    assert_eq!(err.code, -32000);
    assert!(f.capabilities.is_empty());
}

#[tokio::test]
async fn initialize_rejects_passphrase_shorter_than_minimum() {
    let f = fixture();
    for weak in ["", "short", "1234567"] {
        let err = expect_error(
            dispatch(
                &f.handler,
                "vault.initialize",
                json!({ "seed_phrase": "", "passphrase": weak }),
            )
            .await,
            "weak passphrase",
        );
        assert_eq!(err.code, -32602, "weak passphrase {weak:?} must be -32602");
        assert_eq!(err.message, "passphrase too short");
    }
    assert!(f.auth.status().is_locked());
    assert!(f.capabilities.is_empty());
}

#[tokio::test]
async fn unlock_rejects_empty_passphrase_for_protected_wallet() {
    let f = fixture();
    initialize_vault(&f, TEST_PASSPHRASE).await;

    let err = expect_error(
        dispatch(&f.handler, "vault.unlock", json!({ "passphrase": "" })).await,
        "empty passphrase",
    );
    assert_eq!(err.code, -32602);
    assert_eq!(err.message, "Passphrase required");
    assert!(f.auth.status().is_locked());
    assert!(f.capabilities.is_empty());
    assert_eq!(
        f.auth.unlock_failure_count(),
        0,
        "a missing passphrase is not counted as a wrong-passphrase guess"
    );
}

#[tokio::test]
async fn unlock_throttles_after_three_failed_attempts() {
    let f = fixture();
    initialize_vault(&f, TEST_PASSPHRASE).await;

    for attempt in 1..=3 {
        let err = expect_error(
            dispatch(
                &f.handler,
                "vault.unlock",
                json!({ "passphrase": "wrong-passphrase" }),
            )
            .await,
            "wrong passphrase",
        );
        assert_eq!(err.code, -32002, "attempt {attempt}");
        assert_eq!(err.message, "Incorrect passphrase");
    }

    // The next attempt is rejected by the backoff before verification — even
    // with the correct passphrase.
    let throttled = expect_error(
        dispatch(
            &f.handler,
            "vault.unlock",
            json!({ "passphrase": TEST_PASSPHRASE }),
        )
        .await,
        "throttled attempt",
    );
    assert_eq!(throttled.code, -32000);
    assert!(
        throttled.message.contains("Too many attempts, retry in"),
        "unexpected throttle message: {}",
        throttled.message
    );
    assert!(f.auth.status().is_locked());
    assert!(f.capabilities.is_empty());

    // Clearing the throttle (and a successful unlock) resets the counter.
    f.auth.reset_unlock_failures();
    let ok = dispatch(
        &f.handler,
        "vault.unlock",
        json!({ "passphrase": TEST_PASSPHRASE }),
    )
    .await;
    assert!(matches!(ok, DispatchResult::Success(_)));
    assert_eq!(f.auth.unlock_failure_count(), 0);
}
