//! IPC tests for the external-plugin management surface
//! (`vault.list_plugins`, `vault.set_plugin_enabled`).

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use auth_core::{AuthManager, AuthStatus};
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::{JsonRpcRequest, RpcError};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use vault_core::approval::ApprovalQueue;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-plugins-ipc-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

/// Write a minimal sha256-pinned fake binary plugin at
/// `<plugins_dir>/ext-plugin/plugin.toml`.
fn write_fake_external_plugin(plugins_dir: &Path) {
    let dir = plugins_dir.join("ext-plugin");
    std::fs::create_dir_all(&dir).expect("create external plugin dir");
    let bytes = b"pinned fake external plugin bytes, never executed";
    std::fs::write(dir.join("plugin.bin"), bytes).expect("write dummy executable");
    let sha = hex::encode(Sha256::digest(bytes));
    let manifest = format!(
        r#"
id = "ext-plugin"
name = "External Plugin"
version = "0.2.0"
sandbox = "binary"

[binary]
executable = "plugin.bin"
sha256 = "{sha}"

[[chains]]
id = "extnet"
name = "Extnet"
symbol = "EXT"
decimals = 8
rpc_urls = ["http://127.0.0.1:1"]
is_testnet = true
"#
    );
    std::fs::write(dir.join("plugin.toml"), manifest).expect("write external manifest");
}

struct Fixture {
    handler: MessageHandler,
    auth: Arc<AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    host: Arc<RwLock<PluginHost>>,
    root: PathBuf,
    plugins_dir: PathBuf,
}

async fn fixture() -> Fixture {
    let root = temp_root("fixture");
    let plugins_dir = root.join("plugins");
    std::fs::create_dir_all(&plugins_dir).expect("create plugins dir");
    write_fake_external_plugin(&plugins_dir);

    // Build the host (built-ins + the external plugin on the temp dir) BEFORE
    // wrapping it in the Arc handed to `register_vault_handlers`.
    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    let warnings = host.register_external_plugins(&plugins_dir);
    assert!(warnings.is_empty(), "warnings: {warnings:?}");
    assert!(host.is_external_plugin("ext-plugin"));
    let host = Arc::new(RwLock::new(host));

    let mut handler = MessageHandler::new();
    let seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(None));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    common::spawn_auto_approver(Arc::clone(&approval_queue));
    let auth = Arc::new(AuthManager::new());
    let capabilities = ipc_handlers::register_vault_handlers(
        &mut handler,
        Arc::clone(&host),
        seed,
        mnemonic,
        initialized,
        approval_queue,
        Arc::clone(&auth),
    );

    Fixture {
        handler,
        auth,
        capabilities,
        host,
        root,
        plugins_dir,
    }
}

fn unlock(f: &Fixture) -> String {
    f.auth
        .try_biometric()
        .expect("test invariant: biometric unlock");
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
        DispatchResult::Error(e) => panic!("{context}: expected success, got {e:?}"),
    }
}

fn expect_error(outcome: DispatchResult, context: &str) -> RpcError {
    match outcome {
        DispatchResult::Error(e) => e.error,
        DispatchResult::Success(v) => panic!("{context}: expected error, got success: {v:?}"),
    }
}

#[tokio::test]
async fn list_plugins_reports_builtins_and_external_plugin() {
    let f = fixture().await;

    // Open method: no unlock and no capability token needed, params ignored.
    let result = expect_success(
        dispatch(&f.handler, "vault.list_plugins", json!({})).await,
        "vault.list_plugins",
    );
    assert!(
        result["disabled_external"]
            .as_array()
            .expect("disabled_external array")
            .is_empty(),
        "no plugin is disabled yet: {result}"
    );
    let plugins = result["plugins"].as_array().expect("plugins array");

    let btc = plugins
        .iter()
        .find(|p| p["id"] == "btc")
        .expect("built-in btc listed");
    assert!(
        btc["name"].as_str().is_some_and(|s| !s.is_empty()),
        "built-in must carry a name: {btc}"
    );
    assert!(
        btc["plugin_version"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(btc["fpi_version"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(btc["external"], false);
    assert!(
        btc["signature"].is_null(),
        "built-ins must have a null signature: {btc}"
    );
    assert_eq!(btc["builds_transactions"], true);
    assert!(
        btc["networks"]
            .as_array()
            .expect("btc networks")
            .iter()
            .any(|n| n == "bitcoin"),
        "btc networks should include bitcoin: {btc}"
    );
    assert!(
        btc["capabilities"]
            .as_array()
            .expect("btc capabilities")
            .contains(&json!("Signing")),
        "btc capabilities should include Signing: {btc}"
    );

    let ext = plugins
        .iter()
        .find(|p| p["id"] == "ext-plugin")
        .expect("external plugin listed");
    assert_eq!(ext["name"], "External Plugin");
    assert_eq!(ext["plugin_version"], "0.2.0");
    assert_eq!(ext["fpi_version"], "0.1.0");
    assert_eq!(ext["external"], true);
    assert_eq!(ext["signature"], "unverified");
    assert_eq!(ext["builds_transactions"], false);
    assert_eq!(ext["networks"], json!(["extnet"]));
    let caps = ext["capabilities"].as_array().expect("ext capabilities");
    assert!(caps.contains(&json!("Balance")));
    assert!(caps.contains(&json!("FeeEstimation")));
    assert!(caps.contains(&json!("AddressValidation")));
    assert!(!caps.contains(&json!("Signing")));
    assert!(!caps.contains(&json!("AccountCreation")));

    // Array order follows host.plugin_ids().
    let listed_ids: Vec<&str> = plugins
        .iter()
        .map(|p| p["id"].as_str().expect("plugin id"))
        .collect();
    let expected_ids = f.host.read().await.plugin_ids();
    assert_eq!(
        listed_ids,
        expected_ids.iter().map(String::as_str).collect::<Vec<_>>()
    );

    // Params are ignored entirely: arbitrary keys and Null still succeed.
    let with_extra = expect_success(
        dispatch(
            &f.handler,
            "vault.list_plugins",
            json!({ "unexpected": true }),
        )
        .await,
        "vault.list_plugins with extra params",
    );
    assert_eq!(with_extra, result);

    let _ = std::fs::remove_dir_all(&f.root);
}

#[tokio::test]
async fn set_plugin_enabled_rejects_missing_and_invalid_params() {
    let f = fixture().await;
    let token = unlock(&f);

    let cases = [
        json!({ "__capability": &token }),
        json!({ "id": "ext-plugin", "__capability": &token }),
        json!({ "enabled": false, "__capability": &token }),
        json!({ "id": "", "enabled": false, "__capability": &token }),
        json!({ "id": 42, "enabled": false, "__capability": &token }),
        json!({ "id": "ext-plugin", "enabled": "no", "__capability": &token }),
        json!({ "id": "ext-plugin", "enabled": 1, "__capability": &token }),
    ];
    for params in cases {
        let err = expect_error(
            dispatch(&f.handler, "vault.set_plugin_enabled", params.clone()).await,
            &format!("invalid params {params}"),
        );
        assert_eq!(
            err.code, -32602,
            "params {params}: unexpected error {err:?}"
        );
    }
    assert!(
        !f.plugins_dir.join("disabled.txt").exists(),
        "rejected calls must not write disabled.txt"
    );

    let _ = std::fs::remove_dir_all(&f.root);
}

#[tokio::test]
async fn set_plugin_enabled_rejects_unknown_and_builtin_ids() {
    let f = fixture().await;
    let token = unlock(&f);

    for id in ["no-such-plugin", "btc"] {
        let err = expect_error(
            dispatch(
                &f.handler,
                "vault.set_plugin_enabled",
                json!({ "id": id, "enabled": false, "__capability": &token }),
            )
            .await,
            &format!("unknown id {id}"),
        );
        assert_eq!(err.code, -32602, "id {id}: unexpected error {err:?}");
        assert!(
            err.message.contains("unknown external plugin"),
            "id {id}: message should explain the rejection: {}",
            err.message
        );
        assert!(
            err.message.contains(id),
            "id {id}: message should name the id: {}",
            err.message
        );
    }
    assert!(!f.plugins_dir.join("disabled.txt").exists());

    let _ = std::fs::remove_dir_all(&f.root);
}

#[tokio::test]
async fn set_plugin_enabled_persists_external_plugin_toggle() {
    let f = fixture().await;
    let token = unlock(&f);

    let result = expect_success(
        dispatch(
            &f.handler,
            "vault.set_plugin_enabled",
            json!({ "id": "ext-plugin", "enabled": false, "__capability": &token }),
        )
        .await,
        "disable ext-plugin",
    );
    assert_eq!(
        result,
        json!({ "id": "ext-plugin", "enabled": false, "effective": "next_start" })
    );
    let path = f.plugins_dir.join("disabled.txt");
    let content = std::fs::read_to_string(&path).expect("disabled.txt written");
    assert_eq!(content.lines().collect::<Vec<_>>(), vec!["ext-plugin"]);

    // Still listed while loaded; disabled_external reflects the persisted choice.
    let listed = expect_success(
        dispatch(&f.handler, "vault.list_plugins", json!({})).await,
        "list after disable",
    );
    assert_eq!(listed["disabled_external"], json!(["ext-plugin"]));
    assert!(
        listed["plugins"]
            .as_array()
            .expect("plugins array")
            .iter()
            .any(|p| p["id"] == "ext-plugin")
    );

    let result = expect_success(
        dispatch(
            &f.handler,
            "vault.set_plugin_enabled",
            json!({ "id": "ext-plugin", "enabled": true, "__capability": &token }),
        )
        .await,
        "enable ext-plugin",
    );
    assert_eq!(
        result,
        json!({ "id": "ext-plugin", "enabled": true, "effective": "next_start" })
    );
    let content = std::fs::read_to_string(&path).expect("disabled.txt rewritten");
    assert!(
        !content.contains("ext-plugin"),
        "id must be removed from disabled.txt: {content:?}"
    );
    let listed = expect_success(
        dispatch(&f.handler, "vault.list_plugins", json!({})).await,
        "list after enable",
    );
    assert!(
        listed["disabled_external"]
            .as_array()
            .expect("disabled_external array")
            .is_empty()
    );

    let _ = std::fs::remove_dir_all(&f.root);
}

#[tokio::test]
async fn set_plugin_enabled_requires_unlock_and_capability() {
    let f = fixture().await;

    let err = expect_error(
        dispatch(
            &f.handler,
            "vault.set_plugin_enabled",
            json!({ "id": "ext-plugin", "enabled": false }),
        )
        .await,
        "locked call",
    );
    assert_eq!(err.code, -32002);
    assert!(
        !f.plugins_dir.join("disabled.txt").exists(),
        "a rejected call must not persist anything"
    );

    let _ = std::fs::remove_dir_all(&f.root);
}
