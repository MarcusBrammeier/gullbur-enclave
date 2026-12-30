//! End-to-end tests for `plugin-remote` against the real `fpi-mock-plugin`
//! binary, spawned over stdio.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ed25519_dalek::{Signer as _, SigningKey};
use plugin_remote::{
    HostCallContext, HostCallError, HostCallHandler, HostCallSlot, MAX_HOST_CALLS_PER_REQUEST,
    RemoteError, RemotePlugin, SignatureStatus, discover_external_plugins,
    discover_external_plugins_with_handler,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wallet_plugin::{Account, Capability, PluginError, TxRequest, WalletPlugin};

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-remote-it-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp root");
    dir
}

fn sha256_hex(path: &Path) -> String {
    let bytes = fs::read(path).expect("read executable bytes");
    hex::encode(Sha256::digest(&bytes))
}

fn write_manifest(dir: &Path, id: &str, sandbox: &str, executable: &str, sha256: &str) {
    write_manifest_with_capabilities(dir, id, sandbox, executable, sha256, &[]);
}

fn write_manifest_with_capabilities(
    dir: &Path,
    id: &str,
    sandbox: &str,
    executable: &str,
    sha256: &str,
    capabilities: &[&str],
) {
    let capabilities_line = if capabilities.is_empty() {
        String::new()
    } else {
        let entries = capabilities
            .iter()
            .map(|capability| format!("\"{capability}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!("capabilities = [{entries}]\n")
    };
    let toml = format!(
        r#"
id = "{id}"
name = "Mock Chain"
version = "0.2.0"
fpi_version = "0.1.0"
min_wallet_version = "0.1.0"
author = "Test Author"
description = "Mock external plugin"
homepage = "https://example.invalid"
repository = "https://example.invalid/repo"
tags = ["mock", "test"]
sandbox = "{sandbox}"

[binary]
executable = "{executable}"
sha256 = "{sha256}"
{capabilities_line}
[[chains]]
id = "{id}-testnet"
name = "Mock Testnet"
symbol = "MOCK"
decimals = 6
rpc_urls = ["http://127.0.0.1:1"]
is_testnet = true

[[chains]]
id = "{id}-mainnet"
name = "Mock Mainnet"
symbol = "MOCK"
decimals = 6
rpc_urls = ["http://127.0.0.1:2"]
"#
    );
    fs::write(dir.join("plugin.toml"), toml).expect("write plugin.toml");
}

/// Create a plugin directory containing a copy of the mock plugin binary and
/// a manifest pinning that copy's sha256.
fn setup_plugin(root: &Path, id: &str, pin_override: Option<&str>) -> PathBuf {
    setup_plugin_with_capabilities(root, id, pin_override, &[])
}

fn setup_plugin_with_capabilities(
    root: &Path,
    id: &str,
    pin_override: Option<&str>,
    capabilities: &[&str],
) -> PathBuf {
    let dir = root.join(id);
    fs::create_dir_all(&dir).expect("create plugin dir");
    let dest = dir.join("fpi-mock-plugin");
    fs::copy(env!("CARGO_BIN_EXE_fpi-mock-plugin"), &dest).expect("copy mock plugin binary");
    let sha = pin_override
        .map(|s| s.to_string())
        .unwrap_or_else(|| sha256_hex(&dest));
    write_manifest_with_capabilities(&dir, id, "binary", "fpi-mock-plugin", &sha, capabilities);
    dir
}

fn sign_manifest(dir: &Path, key: &SigningKey) {
    let bytes = fs::read(dir.join("plugin.toml")).expect("read manifest bytes");
    let signature = key.sign(&bytes);
    fs::write(
        dir.join("plugin.toml.sig"),
        hex::encode(signature.to_bytes()),
    )
    .expect("write plugin.toml.sig");
}

#[tokio::test]
async fn remote_plugin_proxies_read_only_surface() {
    let root = temp_root("proxy");
    let dir = setup_plugin(&root, "mock", None);
    let plugin = RemotePlugin::load(&dir).expect("load mock remote plugin");

    assert_eq!(plugin.id(), "mock");
    assert_eq!(plugin.name(), "Mock Chain");
    assert_eq!(plugin.plugin_version(), "0.2.0");
    assert_eq!(plugin.fpi_version(), "0.1.0");

    let metadata = plugin.plugin_metadata();
    assert_eq!(metadata.author, "Test Author");
    assert_eq!(metadata.description, "Mock external plugin");
    assert_eq!(metadata.homepage, "https://example.invalid");
    assert_eq!(metadata.repository, "https://example.invalid/repo");
    assert_eq!(metadata.min_wallet_version, "0.1.0");
    assert_eq!(metadata.tags, &["mock", "test"]);

    let networks = plugin.supported_networks();
    assert_eq!(networks.len(), 2);
    assert_eq!(networks[0].id, "mock-testnet");
    assert!(networks[0].is_testnet);
    assert_eq!(networks[1].id, "mock-mainnet");
    assert!(!networks[1].is_testnet);

    assert_eq!(
        plugin.capabilities(),
        vec![
            Capability::Balance,
            Capability::FeeEstimation,
            Capability::AddressValidation,
        ],
        "external plugins must advertise the read-only rows only"
    );
    assert!(!plugin.builds_transactions());
    assert!(!plugin.signs_through_handle());

    let account = Account {
        id: "mock-0".into(),
        network: "mock-testnet".into(),
        address: "valid".into(),
        path: None,
        label: None,
        index: 0,
        watch_only: false,
        multisig: None,
        hardware: None,
    };

    let balance = plugin
        .get_balance(&account, "mock-testnet")
        .await
        .expect("get_balance");
    assert_eq!(balance.confirmed, "42");
    assert_eq!(balance.unconfirmed, "0");
    assert_eq!(balance.unit, "MOCK");

    let history = plugin
        .get_transaction_history(&account, "mock-testnet", 25)
        .await
        .expect("get_transaction_history");
    assert!(history.is_empty());

    let fee = plugin
        .estimate_fee(&[1, 2, 3], "mock-testnet")
        .await
        .expect("estimate_fee");
    assert_eq!(fee.fast, "3");
    assert_eq!(fee.medium, "2");
    assert_eq!(fee.slow, "1");
    assert_eq!(fee.unit, "sat/vB");

    assert!(
        plugin
            .validate_address("valid", "mock-testnet")
            .await
            .expect("validate_address")
    );
    assert!(
        !plugin
            .validate_address("not-valid", "mock-testnet")
            .await
            .expect("validate_address")
    );

    let broadcast = plugin
        .broadcast_transaction(&[1, 2, 3], "mock-testnet")
        .await;
    match broadcast {
        Err(PluginError::Unsupported(message)) => {
            assert_eq!(
                message, "external plugin did not declare the broadcast capability",
                "without the manifest opt-in broadcast must fail with the opt-in message"
            );
        }
        other => panic!("expected Unsupported for broadcast, got {other:?}"),
    }

    let request = TxRequest {
        from: "valid".into(),
        to: "valid".into(),
        amount: 1,
        fee_rate: None,
        fee_level: None,
    };
    let built = plugin.build_transaction(&request, "mock-testnet").await;
    assert!(
        matches!(built, Err(PluginError::Unsupported(_))),
        "expected Unsupported for build_transaction, got {built:?}"
    );

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn remote_plugin_refuses_to_spawn_binary_swapped_after_load() {
    let root = temp_root("swap-after-load");
    let dir = setup_plugin(&root, "mock", None);
    let plugin = RemotePlugin::load(&dir).expect("load mock remote plugin");

    // First call spawns the pinned binary normally.
    let account = mock_account();
    let balance = plugin
        .get_balance(&account, "mock-testnet")
        .await
        .expect("first call spawns pinned binary");
    assert_eq!(balance.confirmed, "42");

    // Drop the running child so the next call must respawn.
    let flood = plugin.call_raw("test_host_flood", json!({})).await;
    assert!(flood.is_err(), "host-call flood must drop the child");

    // Swap the binary atomically (rename works even while an old inode is
    // still mapped). The respawn must re-hash and fail closed.
    let exe = dir.join("fpi-mock-plugin");
    let replacement = dir.join("fpi-mock-plugin.swapped");
    fs::write(&replacement, b"#!/bin/sh\necho swapped\n").expect("write replacement binary");
    fs::rename(&replacement, &exe).expect("swap binary");

    let err = plugin
        .get_balance(&account, "mock-testnet")
        .await
        .expect_err("swapped binary must be refused");
    match &err {
        PluginError::NetworkError(message) => {
            assert!(
                message.contains("refusing to spawn") && message.contains("sha256 mismatch"),
                "error should explain the failed re-hash: {message}"
            );
        }
        other => panic!("expected NetworkError, got {other:?}"),
    }

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn remote_plugin_refuses_lazy_first_spawn_after_binary_swap() {
    let root = temp_root("swap-before-first-spawn");
    let dir = setup_plugin(&root, "mock", None);
    let plugin = RemotePlugin::load(&dir).expect("load mock remote plugin");

    // Swap before the lazy first spawn: no child has run yet.
    let exe = dir.join("fpi-mock-plugin");
    let replacement = dir.join("fpi-mock-plugin.swapped");
    fs::write(&replacement, b"#!/bin/sh\necho swapped\n").expect("write replacement binary");
    fs::rename(&replacement, &exe).expect("swap binary");

    let err = plugin
        .get_balance(&mock_account(), "mock-testnet")
        .await
        .expect_err("swapped binary must be refused on lazy first spawn");
    match &err {
        PluginError::NetworkError(message) => {
            assert!(
                message.contains("refusing to spawn") && message.contains("sha256 mismatch"),
                "error should explain the failed re-hash: {message}"
            );
        }
        other => panic!("expected NetworkError, got {other:?}"),
    }

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn spawned_plugin_receives_cleared_allowlisted_environment() {
    let root = temp_root("child-env");
    let dir = setup_plugin(&root, "mock", None);
    let plugin = RemotePlugin::load(&dir).expect("load mock remote plugin");

    let keys = plugin
        .call_raw("test_env", json!({}))
        .await
        .expect("test_env returns child env keys");
    let keys: Vec<String> = serde_json::from_value(keys).expect("env key list");
    assert!(
        !keys.iter().any(|key| key == "HOME"),
        "HOME must not leak into the child: {keys:?}"
    );
    for key in &keys {
        assert_eq!(
            key, "PATH",
            "only the allowlisted PATH variable may reach the child: {keys:?}"
        );
    }

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn discover_skips_symlinked_plugin_entries() {
    let root = temp_root("discover-symlink");
    let plugins = root.join("plugins");
    fs::create_dir_all(&plugins).expect("create plugins dir");
    let outside = root.join("outside");
    fs::create_dir_all(&outside).expect("create outside dir");
    let dir = setup_plugin(&outside, "mock", None);

    std::os::unix::fs::symlink(&dir, plugins.join("linked")).expect("symlink plugin dir");
    let linked_manifest = plugins.join("manifest-link");
    fs::create_dir_all(&linked_manifest).expect("create dir");
    fs::copy(
        dir.join("fpi-mock-plugin"),
        linked_manifest.join("fpi-mock-plugin"),
    )
    .expect("copy binary");
    std::os::unix::fs::symlink(dir.join("plugin.toml"), linked_manifest.join("plugin.toml"))
        .expect("symlink manifest");

    assert!(
        discover_external_plugins(&plugins).is_empty(),
        "symlinked plugin dir and manifest must be skipped"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn remote_plugin_rejects_wrong_pin() {
    let root = temp_root("pin");
    let dir = setup_plugin(&root, "mock", Some(&"0".repeat(64)));
    let err = match RemotePlugin::load(&dir) {
        Ok(_) => panic!("wrong pin must be rejected"),
        Err(e) => e,
    };
    assert!(
        matches!(err, RemoteError::Sha256Mismatch { .. }),
        "expected Sha256Mismatch, got: {err}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn discover_finds_binary_plugins_and_reports_bad_dirs() {
    let root = temp_root("discover");
    let plugins = root.join("plugins");
    fs::create_dir_all(&plugins).expect("create plugins dir");

    // Good binary plugin.
    setup_plugin(&plugins, "good", None);

    // Broken binary plugin: manifest pins a hash that matches nothing.
    let broken_dir = plugins.join("broken");
    fs::create_dir_all(&broken_dir).expect("create broken dir");
    fs::write(broken_dir.join("fpi-mock-plugin"), b"not the pinned bytes")
        .expect("write broken binary");
    write_manifest(
        &broken_dir,
        "broken",
        "binary",
        "fpi-mock-plugin",
        &"f".repeat(64),
    );

    // Non-binary manifest: skipped silently.
    let native_dir = plugins.join("native");
    fs::create_dir_all(&native_dir).expect("create native dir");
    fs::write(
        native_dir.join("plugin.toml"),
        "id = \"native\"\nname = \"Native\"\nversion = \"0.2.0\"\nsandbox = \"native\"\n",
    )
    .expect("write native manifest");

    // A directory without plugin.toml is ignored.
    fs::create_dir_all(plugins.join("not-a-plugin")).expect("create empty dir");

    let results = discover_external_plugins(&plugins);
    assert_eq!(results.len(), 2, "one good + one broken; native skipped");

    let mut loaded = Vec::new();
    let mut errors = Vec::new();
    for result in results {
        match result {
            Ok(plugin) => loaded.push(plugin),
            Err(e) => errors.push(e),
        }
    }
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id(), "good");
    assert_eq!(errors.len(), 1);
    assert!(
        errors[0].contains("broken"),
        "error should name the plugin dir: {}",
        errors[0]
    );

    drop(loaded);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn discover_missing_plugins_dir_is_empty() {
    let root = temp_root("discover-missing");
    let missing = root.join("no-such-plugins-dir");
    assert!(discover_external_plugins(&missing).is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn remote_plugin_broadcasts_only_when_manifest_opts_in() {
    let root = temp_root("broadcast");
    let dir = setup_plugin_with_capabilities(&root, "bcast", None, &["broadcast"]);
    let plugin = RemotePlugin::load(&dir).expect("load broadcast-capable plugin");

    let capabilities = plugin.capabilities();
    assert!(
        capabilities.contains(&Capability::Broadcast),
        "capabilities = [\"broadcast\"] must advertise Broadcast: {capabilities:?}"
    );
    assert!(capabilities.contains(&Capability::Balance));
    assert!(capabilities.contains(&Capability::FeeEstimation));
    assert!(capabilities.contains(&Capability::AddressValidation));
    assert!(
        !plugin.builds_transactions(),
        "external plugins never build transactions even when opted into broadcast"
    );
    assert!(!plugin.signs_through_handle());

    let txid = plugin
        .broadcast_transaction(&[1, 2, 3], "mock-testnet")
        .await
        .expect("broadcast proxied to mock plugin");
    assert_eq!(txid, "ab".repeat(32));
    assert_eq!(txid.len(), 64);
    assert!(txid.bytes().all(|b| b.is_ascii_hexdigit()));

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn discover_verifies_manifest_signed_by_trusted_key() {
    let root = temp_root("signed-discover");
    let plugins = root.join("plugins");
    fs::create_dir_all(&plugins).expect("create plugins dir");
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let dir = setup_plugin(&plugins, "signed", None);
    sign_manifest(&dir, &key);
    fs::write(
        plugins.join("trusted-keys.txt"),
        format!(
            "# trusted test key\n\n{}\n",
            hex::encode(key.verifying_key().to_bytes())
        ),
    )
    .expect("write trusted-keys.txt");

    let results = discover_external_plugins(&plugins);
    assert_eq!(results.len(), 1);
    let plugin = results
        .into_iter()
        .next()
        .expect("one discovery result")
        .expect("signed plugin with trusted key must load");
    assert_eq!(plugin.signature_status(), SignatureStatus::Verified);

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn discover_refuses_manifest_signed_by_untrusted_key() {
    let root = temp_root("untrusted-discover");
    let plugins = root.join("plugins");
    fs::create_dir_all(&plugins).expect("create plugins dir");
    let signer = SigningKey::from_bytes(&[9u8; 32]);
    let other = SigningKey::from_bytes(&[10u8; 32]).verifying_key();
    let dir = setup_plugin(&plugins, "signed", None);
    sign_manifest(&dir, &signer);
    fs::write(
        plugins.join("trusted-keys.txt"),
        format!("{}\n", hex::encode(other.to_bytes())),
    )
    .expect("write trusted-keys.txt");

    let results = discover_external_plugins(&plugins);
    assert_eq!(results.len(), 1);
    let err = match results.into_iter().next().expect("one discovery result") {
        Ok(_) => panic!("signed plugin with untrusted key must be refused"),
        Err(e) => e,
    };
    assert!(
        err.contains("does not verify against any trusted key"),
        "error should explain the untrusted signature: {err}"
    );
    let _ = fs::remove_dir_all(&root);
}

struct RecordingHandler {
    calls: AtomicUsize,
    seen: Mutex<Vec<(String, Value)>>,
    contexts: Mutex<Vec<(String, Vec<String>, SignatureStatus)>>,
}

impl RecordingHandler {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
            contexts: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn contexts(&self) -> Vec<(String, Vec<String>, SignatureStatus)> {
        self.contexts
            .lock()
            .expect("recording handler lock")
            .clone()
    }
}

#[async_trait]
impl HostCallHandler for RecordingHandler {
    async fn handle(
        &self,
        ctx: &HostCallContext<'_>,
        method: &str,
        params: &Value,
    ) -> Result<Value, HostCallError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen
            .lock()
            .expect("recording handler lock")
            .push((method.to_string(), params.clone()));
        self.contexts.lock().expect("recording handler lock").push((
            ctx.plugin_id.to_string(),
            ctx.networks.iter().map(|n| n.id.clone()).collect(),
            ctx.signature_status,
        ));
        match method {
            "host.ping" => Ok(json!({ "pong": true, "echo": params })),
            other => Err(HostCallError::new(
                -32601,
                format!("unexpected host method: {other}"),
            )),
        }
    }
}

/// Returns the [`HostCallContext`] fields as JSON so tests can assert what
/// the plugin call carried.
struct ContextEchoHandler;

#[async_trait]
impl HostCallHandler for ContextEchoHandler {
    async fn handle(
        &self,
        ctx: &HostCallContext<'_>,
        _method: &str,
        _params: &Value,
    ) -> Result<Value, HostCallError> {
        Ok(json!({
            "plugin": ctx.plugin_id,
            "networks": ctx.networks.iter().map(|n| n.id.clone()).collect::<Vec<_>>(),
            "verified": matches!(ctx.signature_status, SignatureStatus::Verified),
        }))
    }
}

/// Sleeps briefly before answering; used to prove a handler that exceeds a
/// short budget (and, by proxy, approval latency) still succeeds.
struct SlowHandler {
    delay: std::time::Duration,
}

#[async_trait]
impl HostCallHandler for SlowHandler {
    async fn handle(
        &self,
        _ctx: &HostCallContext<'_>,
        _method: &str,
        _params: &Value,
    ) -> Result<Value, HostCallError> {
        tokio::time::sleep(self.delay).await;
        Ok(json!({ "slow": true }))
    }
}

struct DenyingHandler;

#[async_trait]
impl HostCallHandler for DenyingHandler {
    async fn handle(
        &self,
        _ctx: &HostCallContext<'_>,
        _method: &str,
        _params: &Value,
    ) -> Result<Value, HostCallError> {
        Err(HostCallError::new(-32001, "denied by policy"))
    }
}

struct NullHandler {
    calls: AtomicUsize,
}

impl NullHandler {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HostCallHandler for NullHandler {
    async fn handle(
        &self,
        _ctx: &HostCallContext<'_>,
        _method: &str,
        _params: &Value,
    ) -> Result<Value, HostCallError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Value::Null)
    }
}

fn mock_account() -> Account {
    Account {
        id: "mock-0".into(),
        network: "mock-testnet".into(),
        address: "valid".into(),
        path: None,
        label: None,
        index: 0,
        watch_only: false,
        multisig: None,
        hardware: None,
    }
}

#[tokio::test]
async fn host_call_handler_receives_request_and_replies() {
    let root = temp_root("host-call");
    let dir = setup_plugin(&root, "mock", None);
    let handler = Arc::new(RecordingHandler::new());
    let plugin = RemotePlugin::load_with_trust_and_host(
        &dir,
        &[],
        Some(handler.clone() as Arc<dyn HostCallHandler>),
    )
    .expect("load plugin with host handler");

    let reply = plugin
        .call_raw(
            "test_host_call",
            json!({ "method": "host.ping", "params": { "value": 7 } }),
        )
        .await
        .expect("test_host_call returns the vault's host response");

    assert_eq!(
        reply.get("id"),
        Some(&json!("host-1")),
        "the vault must echo the host request id: {reply}"
    );
    assert_eq!(reply["result"]["pong"], json!(true));
    assert_eq!(reply["result"]["echo"], json!({ "value": 7 }));
    assert!(reply.get("error").is_none(), "unexpected error: {reply}");
    assert_eq!(handler.calls(), 1, "handler must be called exactly once");
    {
        let seen = handler.seen.lock().expect("recording handler lock");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "host.ping");
        assert_eq!(seen[0].1, json!({ "value": 7 }));
    }
    assert_eq!(
        handler.contexts(),
        vec![(
            "mock".to_string(),
            vec!["mock-testnet".to_string(), "mock-mainnet".to_string()],
            SignatureStatus::Unverified,
        )],
        "handler must receive the plugin id, declared networks and signature status"
    );

    let balance = plugin
        .get_balance(&mock_account(), "mock-testnet")
        .await
        .expect("get_balance after host call");
    assert_eq!(balance.confirmed, "42");
    assert_eq!(
        handler.calls(),
        1,
        "ordinary plugin calls must not invoke the host handler"
    );

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn host_calls_fail_closed_without_handler() {
    let root = temp_root("host-no-handler");
    let dir = setup_plugin(&root, "mock", None);
    let plugin = RemotePlugin::load(&dir).expect("load mock plugin without handler");

    let reply = plugin
        .call_raw(
            "test_host_call",
            json!({ "method": "host.ping", "params": {} }),
        )
        .await
        .expect("the mock relays the vault's error response");

    assert_eq!(reply.get("id"), Some(&json!("host-1")));
    assert_eq!(reply["error"]["code"], json!(-32601));
    assert_eq!(
        reply["error"]["message"],
        json!("host calls are not available (no handler attached)")
    );
    assert!(reply.get("result").is_none());

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn non_host_method_is_rejected_without_invoking_handler() {
    let root = temp_root("host-non-host-method");
    let dir = setup_plugin(&root, "mock", None);
    let handler = Arc::new(RecordingHandler::new());
    let plugin = RemotePlugin::load_with_trust_and_host(
        &dir,
        &[],
        Some(handler.clone() as Arc<dyn HostCallHandler>),
    )
    .expect("load plugin with host handler");

    let reply = plugin
        .call_raw(
            "test_host_call",
            json!({ "method": "evil.method", "params": {} }),
        )
        .await
        .expect("the mock relays the vault's error response");

    assert_eq!(reply["error"]["code"], json!(-32601));
    assert_eq!(
        reply["error"]["message"],
        json!("unknown host method: evil.method")
    );
    assert!(reply.get("result").is_none());
    assert_eq!(
        handler.calls(),
        0,
        "a non-host method must never reach the handler"
    );

    // The method prefix check also wins when no handler is attached.
    drop(plugin);
    let bare = RemotePlugin::load(&dir).expect("load mock plugin without handler");
    let reply = bare
        .call_raw(
            "test_host_call",
            json!({ "method": "evil.method", "params": {} }),
        )
        .await
        .expect("the mock relays the vault's error response");
    assert_eq!(
        reply["error"]["message"],
        json!("unknown host method: evil.method")
    );

    drop(bare);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn host_call_propagates_handler_error() {
    let root = temp_root("host-denied");
    let dir = setup_plugin(&root, "mock", None);
    let plugin = RemotePlugin::load_with_trust_and_host(
        &dir,
        &[],
        Some(Arc::new(DenyingHandler) as Arc<dyn HostCallHandler>),
    )
    .expect("load plugin with denying handler");

    let reply = plugin
        .call_raw(
            "test_host_call",
            json!({
                "method": "host.sign_request",
                "params": { "payload": "00" }
            }),
        )
        .await
        .expect("the mock relays the vault's error response");

    assert_eq!(reply.get("id"), Some(&json!("host-1")));
    assert_eq!(reply["error"]["code"], json!(-32001));
    assert_eq!(reply["error"]["message"], json!("denied by policy"));
    assert!(reply.get("result").is_none());

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn host_call_flood_is_capped_and_child_resets() {
    let root = temp_root("host-flood");
    let dir = setup_plugin(&root, "mock", None);
    let handler = Arc::new(NullHandler::new());
    let plugin = RemotePlugin::load_with_trust_and_host(
        &dir,
        &[],
        Some(handler.clone() as Arc<dyn HostCallHandler>),
    )
    .expect("load plugin with null host handler");

    let err = plugin
        .call_raw("test_host_flood", json!({}))
        .await
        .expect_err("a host-call flood must fail the plugin call");
    match &err {
        PluginError::NetworkError(message) => {
            assert_eq!(
                message,
                &format!(
                    "plugin mock: exceeded {MAX_HOST_CALLS_PER_REQUEST} host calls in one request"
                )
            );
            assert!(
                message.contains("exceeded 8 host calls"),
                "error should mention the limit: {message}"
            );
        }
        other => panic!("expected NetworkError for flood, got {other:?}"),
    }
    assert_eq!(
        handler.calls(),
        MAX_HOST_CALLS_PER_REQUEST as usize,
        "the handler must run for exactly the allowed host calls"
    );

    // call() / call_raw() killed and dropped the child; the next call must
    // respawn a fresh mock process and succeed.
    let balance = plugin
        .get_balance(&mock_account(), "mock-testnet")
        .await
        .expect("fresh child after host-call limit reset");
    assert_eq!(balance.confirmed, "42");
    assert_eq!(handler.calls(), MAX_HOST_CALLS_PER_REQUEST as usize);

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn host_call_context_carries_plugin_id_networks_and_signature_status() {
    let root = temp_root("host-ctx");
    let dir = setup_plugin(&root, "mock", None);

    // Unsigned manifest -> Unverified.
    let plugin = RemotePlugin::load_with_trust_and_host(
        &dir,
        &[],
        Some(Arc::new(ContextEchoHandler) as Arc<dyn HostCallHandler>),
    )
    .expect("load unsigned plugin with context handler");
    assert_eq!(plugin.signature_status(), SignatureStatus::Unverified);
    let reply = plugin
        .call_raw(
            "test_host_call",
            json!({ "method": "host.whoami", "params": {} }),
        )
        .await
        .expect("test_host_call relays the context");
    assert_eq!(reply["result"]["plugin"], json!("mock"));
    assert_eq!(
        reply["result"]["networks"],
        json!(["mock-testnet", "mock-mainnet"]),
        "ctx must carry the manifest's declared networks: {reply}"
    );
    assert_eq!(reply["result"]["verified"], json!(false));
    drop(plugin);

    // Signed manifest trusted by the supplied key -> Verified.
    let key = SigningKey::from_bytes(&[11u8; 32]);
    sign_manifest(&dir, &key);
    let plugin = RemotePlugin::load_with_trust_and_host(
        &dir,
        &[key.verifying_key()],
        Some(Arc::new(ContextEchoHandler) as Arc<dyn HostCallHandler>),
    )
    .expect("load signed plugin with context handler");
    assert_eq!(plugin.signature_status(), SignatureStatus::Verified);
    let reply = plugin
        .call_raw(
            "test_host_call",
            json!({ "method": "host.whoami", "params": {} }),
        )
        .await
        .expect("test_host_call relays the context");
    assert_eq!(reply["result"]["plugin"], json!("mock"));
    assert_eq!(
        reply["result"]["networks"],
        json!(["mock-testnet", "mock-mainnet"])
    );
    assert_eq!(reply["result"]["verified"], json!(true));

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn host_call_slot_fails_closed_when_empty_and_delegates_after_late_bind() {
    let root = temp_root("host-slot");
    let dir = setup_plugin(&root, "mock", None);
    let slot = HostCallSlot::new();
    let handler = Arc::new(RecordingHandler::new());
    let plugin = RemotePlugin::load_with_trust_and_host(
        &dir,
        &[],
        Some(Arc::clone(&slot) as Arc<dyn HostCallHandler>),
    )
    .expect("load plugin with empty host-call slot");

    // Empty slot: same fail-closed error as no handler at all.
    let reply = plugin
        .call_raw(
            "test_host_call",
            json!({ "method": "host.ping", "params": {} }),
        )
        .await
        .expect("the mock relays the vault's error response");
    assert_eq!(reply.get("id"), Some(&json!("host-1")));
    assert_eq!(reply["error"]["code"], json!(-32601));
    assert_eq!(
        reply["error"]["message"],
        json!("host calls are not available (no handler attached)")
    );
    assert!(reply.get("result").is_none());

    // Late bind: install the handler after the plugin was loaded.
    assert!(
        slot.try_set(handler.clone() as Arc<dyn HostCallHandler>),
        "try_set on an idle slot must succeed"
    );
    let reply = plugin
        .call_raw(
            "test_host_call",
            json!({ "method": "host.ping", "params": { "value": 9 } }),
        )
        .await
        .expect("the mock relays the vault's success response");
    assert_eq!(reply["result"]["pong"], json!(true));
    assert_eq!(reply["result"]["echo"], json!({ "value": 9 }));
    assert_eq!(handler.calls(), 1);
    let contexts = handler.contexts();
    assert_eq!(contexts.len(), 1);
    assert_eq!(contexts[0].0, "mock");
    assert_eq!(
        contexts[0].1,
        vec!["mock-testnet".to_string(), "mock-mainnet".to_string()]
    );
    assert_eq!(contexts[0].2, SignatureStatus::Unverified);

    // Clearing the slot returns to fail-closed.
    assert!(slot.try_clear(), "try_clear on an idle slot must succeed");
    let reply = plugin
        .call_raw(
            "test_host_call",
            json!({ "method": "host.ping", "params": {} }),
        )
        .await
        .expect("the mock relays the vault's error response");
    assert_eq!(reply["error"]["code"], json!(-32601));
    assert_eq!(
        reply["error"]["message"],
        json!("host calls are not available (no handler attached)")
    );
    assert_eq!(
        handler.calls(),
        1,
        "cleared slot must not invoke the previous handler"
    );

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn discover_with_handler_attaches_handler_to_discovered_plugins() {
    let root = temp_root("discover-handler");
    let plugins = root.join("plugins");
    fs::create_dir_all(&plugins).expect("create plugins dir");
    setup_plugin(&plugins, "mock", None);

    let handler = Arc::new(RecordingHandler::new());
    let results = discover_external_plugins_with_handler(
        &plugins,
        handler.clone() as Arc<dyn HostCallHandler>,
    );
    assert_eq!(results.len(), 1);
    let plugin = results
        .into_iter()
        .next()
        .expect("one discovery result")
        .expect("mock plugin loads");
    let reply = plugin
        .call_raw(
            "test_host_call",
            json!({ "method": "host.ping", "params": { "via": "discover" } }),
        )
        .await
        .expect("test_host_call relays the host response");
    assert_eq!(reply["result"]["pong"], json!(true));
    assert_eq!(reply["result"]["echo"], json!({ "via": "discover" }));
    assert_eq!(handler.calls(), 1);
    let contexts = handler.contexts();
    assert_eq!(contexts.len(), 1);
    assert_eq!(contexts[0].0, "mock");
    assert_eq!(
        contexts[0].1,
        vec!["mock-testnet".to_string(), "mock-mainnet".to_string()]
    );

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn slow_host_handler_still_succeeds() {
    let root = temp_root("host-slow");
    let dir = setup_plugin(&root, "mock", None);
    let handler = Arc::new(SlowHandler {
        delay: std::time::Duration::from_millis(50),
    });
    let plugin = RemotePlugin::load_with_trust_and_host(
        &dir,
        &[],
        Some(handler as Arc<dyn HostCallHandler>),
    )
    .expect("load plugin with slow host handler");

    let reply = plugin
        .call_raw(
            "test_host_call",
            json!({ "method": "host.sign_request", "params": {} }),
        )
        .await
        .expect("a slow handler must not abort the plugin call");
    assert_eq!(reply["result"]["slow"], json!(true));
    assert!(reply.get("error").is_none(), "unexpected error: {reply}");

    // The child is still healthy after the slow handler.
    let balance = plugin
        .get_balance(&mock_account(), "mock-testnet")
        .await
        .expect("get_balance after slow host call");
    assert_eq!(balance.confirmed, "42");

    drop(plugin);
    let _ = fs::remove_dir_all(&root);
}
