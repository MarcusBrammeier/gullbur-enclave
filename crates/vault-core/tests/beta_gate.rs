//! Beta gate IPC tests: `vault.get_beta_gate` / `vault.set_beta_gate` and the
//! dispatch-guard enforcement of mainnet network calls.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use auth_core::{AuthManager, AuthStatus};
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::{JsonRpcRequest, RpcError};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use vault_core::approval::ApprovalQueue;
use vault_core::beta_gate::{BetaGate, beta_notice, mainnet_locked_message};
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-beta-gate-ipc-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct Fixture {
    handler: MessageHandler,
    auth: Arc<AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    gate: Arc<BetaGate>,
    dir: PathBuf,
}

fn fixture(tag: &str) -> Fixture {
    let dir = temp_dir(tag);
    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    let plugin_host = Arc::new(RwLock::new(host));
    let seed = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    common::spawn_auto_approver(Arc::clone(&approval_queue));
    let auth = Arc::new(AuthManager::new());
    let capabilities = Arc::new(CapabilityAuthority::new());
    let gate = Arc::new(BetaGate::new(&dir));
    let mut handler = MessageHandler::new();
    ipc_handlers::register_vault_handlers_with(
        &mut handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        approval_queue,
        Arc::clone(&auth),
        Arc::clone(&capabilities),
        Arc::clone(&gate),
    );
    Fixture {
        handler,
        auth,
        capabilities,
        gate,
        dir,
    }
}

fn unlock(f: &Fixture) -> String {
    f.auth.try_biometric().expect("test unlock");
    f.capabilities.issue(AuthStatus::BiometricUnlocked)
}

async fn dispatch(handler: &MessageHandler, method: &str, params: Value) -> DispatchResult {
    handler
        .dispatch(JsonRpcRequest::new(method, Some(params), 1))
        .await
}

fn expect_success(outcome: DispatchResult, context: &str) -> Value {
    match outcome {
        DispatchResult::Success(resp) => resp.result,
        DispatchResult::Error(err) => panic!("{context}: expected success, got {err:?}"),
    }
}

fn expect_error(outcome: DispatchResult, context: &str) -> RpcError {
    match outcome {
        DispatchResult::Error(err) => err.error,
        DispatchResult::Success(value) => panic!("{context}: expected error, got {value:?}"),
    }
}

fn assert_beta_gate_error(err: &RpcError) {
    assert_eq!(err.code, -32001, "beta gate error code: {err:?}");
    assert_eq!(
        err.message,
        mainnet_locked_message(),
        "beta gate message must be the shared notice plus the mainnet suffix"
    );
    assert!(err.message.starts_with(beta_notice()));
    assert!(err.message.contains("To use mainnet"));
    let data = err.data.as_ref().expect("beta gate error data");
    assert_eq!(data["beta_gate"], "mainnet_locked");
}

#[tokio::test]
async fn get_beta_gate_defaults_to_not_acknowledged_and_is_open() {
    let f = fixture("default");
    let result = expect_success(
        dispatch(
            &f.handler,
            "vault.get_beta_gate",
            json!({ "ignored": true }),
        )
        .await,
        "vault.get_beta_gate while locked",
    );
    assert_eq!(result["mainnet_acknowledged"], false);
    assert_eq!(result["notice"], beta_notice());
    assert!(
        !f.dir.join("beta-gate.json").exists(),
        "reading the gate must not create a state file"
    );
    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn mainnet_call_refused_with_beta_gate_error_until_acknowledged() {
    let f = fixture("refused");
    let token = unlock(&f);

    let err = expect_error(
        dispatch(
            &f.handler,
            "vault.get_balance",
            json!({
                "network": "bitcoin",
                "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                "__capability": &token,
            }),
        )
        .await,
        "bitcoin get_balance before ack",
    );
    assert_beta_gate_error(&err);

    let err = expect_error(
        dispatch(
            &f.handler,
            "vault.create_account",
            json!({ "network": "ethereum", "index": 0, "__capability": &token }),
        )
        .await,
        "ethereum create_account before ack",
    );
    assert_beta_gate_error(&err);

    // Open methods are gated too: validate_address on a mainnet network is refused
    // by the guard before the handler runs (no capability needed for Open).
    let err = expect_error(
        dispatch(
            &f.handler,
            "vault.validate_address",
            json!({
                "network": "bitcoin",
                "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            }),
        )
        .await,
        "bitcoin validate_address before ack",
    );
    assert_beta_gate_error(&err);

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn testnet_and_regtest_networks_pass_the_gate() {
    let f = fixture("testnets");
    for network in [
        "bitcoin-testnet",
        "bitcoin-regtest",
        "sepolia",
        "monero-stagenet",
        "litecoin-testnet4",
    ] {
        let outcome = dispatch(
            &f.handler,
            "vault.validate_address",
            json!({ "network": network, "address": "not-a-real-address" }),
        )
        .await;
        if let DispatchResult::Error(err) = &outcome {
            assert_ne!(
                err.error.code, -32001,
                "{network} is a testnet and must pass the beta gate: {err:?}"
            );
            assert_ne!(
                err.error.data.as_ref().and_then(|d| d.get("beta_gate")),
                Some(&json!("mainnet_locked")),
                "{network} must not be reported as mainnet-locked"
            );
        }
    }

    // Unknown network ids pass through so the handler keeps answering its own
    // unsupported-network error.
    let outcome = dispatch(
        &f.handler,
        "vault.validate_address",
        json!({ "network": "totally-unknown", "address": "x" }),
    )
    .await;
    if let DispatchResult::Error(err) = &outcome {
        assert_ne!(err.error.code, -32001, "unknown network must pass the gate");
    }
    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn acknowledging_beta_gate_allows_mainnet_to_reach_the_handler() {
    let f = fixture("ack");
    let token = unlock(&f);

    let result = expect_success(
        dispatch(
            &f.handler,
            "vault.set_beta_gate",
            json!({ "acknowledged": true, "__capability": &token }),
        )
        .await,
        "vault.set_beta_gate true",
    );
    assert_eq!(result["mainnet_acknowledged"], true);
    assert_eq!(result["notice"], beta_notice());
    assert_eq!(
        serde_json::from_slice::<Value>(
            &std::fs::read(f.dir.join("beta-gate.json")).expect("state file")
        )
        .expect("state json"),
        json!({ "mainnet_acknowledged": true })
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(f.dir.join("beta-gate.json"))
            .expect("state meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "beta-gate.json must be owner-only");
    }

    let got = expect_success(
        dispatch(&f.handler, "vault.get_beta_gate", json!({})).await,
        "get after ack",
    );
    assert_eq!(got["mainnet_acknowledged"], true);

    // Mainnet call now reaches the handler: it either succeeds (balance fetched) or
    // fails with the handler's own error — never the beta-gate refusal.
    match dispatch(
        &f.handler,
        "vault.get_balance",
        json!({
            "network": "bitcoin",
            "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "__capability": &token,
        }),
    )
    .await
    {
        DispatchResult::Success(resp) => {
            assert!(
                resp.result.get("confirmed").is_some(),
                "handler result: {:?}",
                resp.result
            );
        }
        DispatchResult::Error(err) => {
            let err = err.error;
            assert_ne!(
                err.code, -32001,
                "acknowledged mainnet must not be beta-gate refused: {err:?}"
            );
            assert_ne!(
                err.data.as_ref().and_then(|d| d.get("beta_gate")),
                Some(&json!("mainnet_locked"))
            );
            assert_eq!(
                err.code, -32000,
                "expected the handler's own error: {err:?}"
            );
            assert!(
                !err.message.contains("beta"),
                "error must come from the handler, not the gate: {}",
                err.message
            );
        }
    }

    // Turning the acknowledgement back off re-locks mainnet.
    let result = expect_success(
        dispatch(
            &f.handler,
            "vault.set_beta_gate",
            json!({ "acknowledged": false, "__capability": &token }),
        )
        .await,
        "vault.set_beta_gate false",
    );
    assert_eq!(result["mainnet_acknowledged"], false);
    let err = expect_error(
        dispatch(
            &f.handler,
            "vault.validate_address",
            json!({ "network": "bitcoin", "address": "bc1qtest" }),
        )
        .await,
        "bitcoin after re-lock",
    );
    assert_beta_gate_error(&err);

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn set_beta_gate_requires_unlock_and_capability() {
    let f = fixture("locked");

    // Locked vault: refused by the auth table before the handler runs.
    let err = expect_error(
        dispatch(
            &f.handler,
            "vault.set_beta_gate",
            json!({ "acknowledged": true }),
        )
        .await,
        "locked set_beta_gate",
    );
    assert_eq!(err.code, -32002);
    let data = err.data.as_ref().expect("auth error data");
    assert_eq!(data["required_level"], "biometric_unlocked");
    assert!(
        !f.gate.acknowledged(),
        "a refused call must not persist the acknowledgement"
    );

    // Unlocked but no per-call capability token.
    f.auth.try_biometric().expect("test unlock");
    let err = expect_error(
        dispatch(
            &f.handler,
            "vault.set_beta_gate",
            json!({ "acknowledged": true }),
        )
        .await,
        "set_beta_gate without capability",
    );
    assert_eq!(err.code, -32002);
    assert_eq!(err.data.as_ref().expect("data")["capability"], "missing");
    assert!(!f.gate.acknowledged());

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn set_beta_gate_rejects_invalid_params() {
    let f = fixture("invalid-params");
    let token = unlock(&f);

    for params in [
        json!({ "__capability": &token }),
        json!({ "acknowledged": "yes", "__capability": &token }),
        json!({ "acknowledged": 1, "__capability": &token }),
    ] {
        let err = expect_error(
            dispatch(&f.handler, "vault.set_beta_gate", params).await,
            "invalid set_beta_gate params",
        );
        assert_eq!(err.code, -32602, "invalid params must be -32602: {err:?}");
        assert!(!f.gate.acknowledged());
    }
    let _ = std::fs::remove_dir_all(&f.dir);
}
