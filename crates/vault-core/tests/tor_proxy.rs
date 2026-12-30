//! Integration tests for truthful Tor SOCKS5 proxy wiring:
//! `vault.get_tor_status`, `vault.set_tor_enabled`, persistence (`tor.json`),
//! plugin proxy propagation and auth levels.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use auth_core::{AuthManager, AuthStatus};
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::{JsonRpcRequest, RpcError};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use vault_core::SeedPersistence;
use vault_core::approval::ApprovalQueue;
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;
use vault_core::tor::{TorController, load_tor_preference, tor_state_path};

const TEST_SOCKS_PORT: u16 = 19994;
const TEST_PROXY: &str = "socks5h://127.0.0.1:19994";

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-tor-proxy-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

struct Fixture {
    handler: MessageHandler,
    auth: Arc<AuthManager>,
    caps: Arc<CapabilityAuthority>,
    host: Arc<RwLock<PluginHost>>,
    controller: Arc<TorController>,
    dir: PathBuf,
}

async fn fixture(tag: &str) -> Fixture {
    let dir = temp_root(tag);
    let mut host = PluginHost::new_ephemeral();
    host.initialize_default_plugins();
    let plugin_host = Arc::new(RwLock::new(host));

    let seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(None));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    common::spawn_auto_approver(Arc::clone(&approval_queue));
    let auth = Arc::new(AuthManager::new());
    let caps = Arc::new(CapabilityAuthority::new());
    let controller = Arc::new(TorController::new(Some(dir.clone()), TEST_SOCKS_PORT));

    let mut handler = MessageHandler::new();
    ipc_handlers::register_vault_handlers_with_tor_persistence(
        &mut handler,
        Arc::clone(&plugin_host),
        seed,
        mnemonic,
        initialized,
        approval_queue,
        Arc::clone(&auth),
        Arc::clone(&caps),
        Arc::new(BetaGate::new(&dir)),
        SeedPersistence::for_data_dir(&dir),
        Arc::clone(&controller),
    );

    Fixture {
        handler,
        auth,
        caps,
        host: plugin_host,
        controller,
        dir,
    }
}

fn unlock(f: &Fixture) -> String {
    f.auth.try_biometric().expect("test biometric unlock");
    f.caps.issue(AuthStatus::BiometricUnlocked)
}

async fn dispatch(handler: &MessageHandler, method: &str, params: Value) -> DispatchResult {
    handler
        .dispatch(JsonRpcRequest::new(method, Some(params), 1))
        .await
}

fn expect_success(outcome: DispatchResult, context: &str) -> Value {
    match outcome {
        DispatchResult::Success(response) => response.result,
        DispatchResult::Error(error) => panic!("{context}: expected success, got {error:?}"),
    }
}

fn expect_error(outcome: DispatchResult, context: &str) -> RpcError {
    match outcome {
        DispatchResult::Error(error) => error.error,
        DispatchResult::Success(value) => panic!("{context}: expected error, got {value:?}"),
    }
}

async fn assert_all_plugins_proxy(host: &Arc<RwLock<PluginHost>>, expected: Option<&str>) {
    let host = host.read().await;
    for id in ["btc", "ltc", "evm", "xmr"] {
        let plugin = host.get(id).unwrap_or_else(|| panic!("{id} registered"));
        assert_eq!(
            plugin.socks5_proxy().as_deref(),
            expected,
            "{id} plugin SOCKS5 proxy"
        );
    }
    assert_eq!(host.tor_proxy().as_deref(), expected, "host tor_proxy");
}

#[tokio::test]
async fn get_tor_status_defaults_disabled_wired_true_proxy_none_and_is_open() {
    let f = fixture("default").await;
    // Open: no unlock and no capability token.
    let status = expect_success(
        dispatch(&f.handler, "vault.get_tor_status", json!({})).await,
        "vault.get_tor_status",
    );
    assert_eq!(status["enabled"], false);
    assert_eq!(status["wired"], true);
    assert!(status["proxy"].is_null());
    assert_eq!(status["daemon_running"], false);
    assert!(status.get("last_error").is_none());
    assert_all_plugins_proxy(&f.host, None).await;
    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn set_tor_enabled_requires_unlock_and_capability() {
    let f = fixture("locked").await;
    let err = expect_error(
        dispatch(
            &f.handler,
            "vault.set_tor_enabled",
            json!({ "enabled": true }),
        )
        .await,
        "locked set_tor_enabled",
    );
    assert_eq!(err.code, -32002);
    let data = err.data.expect("auth error data");
    assert_eq!(data["required_level"], "biometric_unlocked");
    assert!(
        !tor_state_path(&f.dir).exists(),
        "locked call must not write tor.json"
    );
    assert_all_plugins_proxy(&f.host, None).await;
    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn set_tor_enabled_applies_proxy_persists_and_toggle_off_clears() {
    let f = fixture("toggle").await;
    let token = unlock(&f);

    let status = expect_success(
        dispatch(
            &f.handler,
            "vault.set_tor_enabled",
            json!({ "enabled": true, "__capability": &token }),
        )
        .await,
        "enable tor",
    );
    assert_eq!(status["enabled"], true);
    assert_eq!(status["wired"], true);
    assert_eq!(status["proxy"], TEST_PROXY);
    assert_eq!(status["daemon_running"], false);
    assert_all_plugins_proxy(&f.host, Some(TEST_PROXY)).await;

    // Persisted preference on disk.
    assert!(load_tor_preference(&f.dir).enabled);
    let raw = std::fs::read_to_string(tor_state_path(&f.dir)).expect("tor.json");
    assert_eq!(raw.trim(), r#"{"enabled":true}"#);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(tor_state_path(&f.dir))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "tor.json must be owner-only");
    }

    // Status reflects the enabled preference + applied proxy.
    let observed = expect_success(
        dispatch(&f.handler, "vault.get_tor_status", json!({})).await,
        "status after enable",
    );
    assert_eq!(observed["enabled"], true);
    assert_eq!(observed["proxy"], TEST_PROXY);

    // A fresh controller reading the same data dir sees the persisted preference.
    let reloaded = TorController::new(Some(f.dir.clone()), TEST_SOCKS_PORT);
    assert!(reloaded.status().enabled);
    assert_eq!(reloaded.status().proxy.as_deref(), Some(TEST_PROXY));

    // Toggle off clears the proxy on every plugin and persists false.
    let status = expect_success(
        dispatch(
            &f.handler,
            "vault.set_tor_enabled",
            json!({ "enabled": false, "__capability": &token }),
        )
        .await,
        "disable tor",
    );
    assert_eq!(status["enabled"], false);
    assert!(status["proxy"].is_null());
    assert_all_plugins_proxy(&f.host, None).await;
    assert!(!load_tor_preference(&f.dir).enabled);
    let raw = std::fs::read_to_string(tor_state_path(&f.dir)).expect("tor.json");
    assert_eq!(raw.trim(), r#"{"enabled":false}"#);

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn set_tor_enabled_rejects_non_bool_params() {
    let f = fixture("params").await;
    let token = unlock(&f);
    for params in [
        json!({ "__capability": &token }),
        json!({ "enabled": "yes", "__capability": &token }),
        json!({ "enabled": 1, "__capability": &token }),
    ] {
        let err = expect_error(
            dispatch(&f.handler, "vault.set_tor_enabled", params.clone()).await,
            &format!("invalid params {params}"),
        );
        assert_eq!(err.code, -32602, "params {params}: {err:?}");
    }
    assert!(!tor_state_path(&f.dir).exists());
    assert!(!f.controller.status().enabled);
    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn persisted_enabled_preference_is_applied_at_registration() {
    let dir = temp_root("persisted");
    vault_core::tor::save_tor_preference(&dir, true).expect("persist enabled");

    let mut host = PluginHost::new_ephemeral();
    host.initialize_default_plugins();
    let plugin_host = Arc::new(RwLock::new(host));
    let controller = Arc::new(TorController::new(Some(dir.clone()), TEST_SOCKS_PORT));

    let seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(None));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
    let caps = Arc::new(CapabilityAuthority::new());
    let mut handler = MessageHandler::new();
    ipc_handlers::register_vault_handlers_with_tor_persistence(
        &mut handler,
        Arc::clone(&plugin_host),
        seed,
        mnemonic,
        initialized,
        approval_queue,
        Arc::clone(&auth),
        Arc::clone(&caps),
        Arc::new(BetaGate::new(&dir)),
        SeedPersistence::for_data_dir(&dir),
        Arc::clone(&controller),
    );

    let status = expect_success(
        dispatch(&handler, "vault.get_tor_status", json!({})).await,
        "status after persisted enable",
    );
    assert_eq!(status["enabled"], true);
    assert_eq!(status["proxy"], TEST_PROXY);
    assert_all_plugins_proxy(&plugin_host, Some(TEST_PROXY)).await;

    let _ = std::fs::remove_dir_all(&dir);
}
