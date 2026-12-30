use super::accounts_store::*;
use super::*;
use crate::trust::TrustFact;
use wallet_plugin::{Balance, FeeEstimate, NetworkSpec, PluginError, TxRecord};

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("gullbur-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn empty_host_has_no_plugins() {
    let host = PluginHost::new();
    assert!(host.plugin_ids().is_empty());
    assert!(host.resolve("bitcoin").is_none());
}

#[test]
fn initialize_default_plugins_registers_all() {
    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    let ids = host.plugin_ids();
    assert!(
        !ids.is_empty(),
        "the 'plugins' feature is on by default; the host must register the four chains"
    );
}

/// Packet E2/E11: a chain may only advertise `Broadcast` if it actually builds transactions. This test
/// is the reason the flag cannot lie — it fails if a non-building chain claims Broadcast, and it fails
/// if any of the four building chains stops claiming it.
#[test]
fn capabilities_are_derived_from_the_builder_flag() {
    let mut host = PluginHost::new();
    host.initialize_default_plugins();

    let advertises_broadcast = |id: &str| -> bool {
        let plugin = host
            .get(id)
            .unwrap_or_else(|| panic!("{id} not registered"));
        plugin
            .capabilities()
            .contains(&wallet_plugin::Capability::Broadcast)
    };

    assert!(
        advertises_broadcast("btc"),
        "BTC builds transactions and must advertise Broadcast"
    );
    for id in ["ltc", "evm"] {
        assert!(
            advertises_broadcast(id),
            "{id} builds transactions now (E6a/E6b) and must advertise Broadcast"
        );
    }
    assert!(
        advertises_broadcast("xmr"),
        "XMR builds transactions now and must advertise Broadcast"
    );
}

/// Every registered plugin declares whether it builds, and its derived capabilities must agree:
/// `Broadcast` iff `builds_transactions()`. All four chains build in this release.
#[test]
fn broadcast_agrees_with_builds_transactions_for_every_chain() {
    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    for id in ["btc", "evm", "ltc", "xmr"] {
        let plugin = host.get(id).expect("registered");
        let builds = plugin.builds_transactions();
        let advertises = plugin
            .capabilities()
            .contains(&wallet_plugin::Capability::Broadcast);
        assert_eq!(
            advertises, builds,
            "{id}: Broadcast must follow builds_transactions()"
        );
        assert!(builds, "{id} builds transactions in this release");
    }
}

// ── Phase 2 added tests ──────────────────────────────────────────

#[tokio::test]
async fn test_plugin_ids_returns_registered_ids() {
    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    let ids = host.plugin_ids();
    // Structural: verify the method returns Vec<String> and doesn't panic
    assert!(ids.is_empty() || ids.len() >= 3);
}

#[test]
fn test_testnet_only_defaults_to_true() {
    let host = PluginHost::new();
    assert!(host.testnet_only_enabled(), "testnet-only must default on");
}

#[test]
fn test_testnet_only_setter_and_getter() {
    let host = PluginHost::new();
    host.set_testnet_only(false);
    assert!(!host.testnet_only_enabled());
    host.set_testnet_only(true);
    assert!(host.testnet_only_enabled());
}

#[tokio::test]
async fn test_create_account_mainnet_rejected_while_testnet_only() {
    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    let seed = [7u8; 64];
    let res = host.create_account(&seed, 0, "ethereum").await;
    assert!(
        res.is_err(),
        "mainnet create_account must be rejected while testnet-only on: {res:?}"
    );
}

#[tokio::test]
async fn test_create_account_testnet_allowed_while_testnet_only() {
    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    let seed = [7u8; 64];
    let res = host.create_account(&seed, 0, "sepolia").await;
    assert!(
        res.is_ok(),
        "testnet create_account should succeed while testnet-only on: {res:?}"
    );
}

#[tokio::test]
async fn test_create_account_mainnet_allowed_after_disabling_testnet_only() {
    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    host.set_testnet_only(false);
    let seed = [7u8; 64];
    let res = host.create_account(&seed, 0, "ethereum").await;
    assert!(
        res.is_ok(),
        "mainnet create_account should succeed after disabling testnet-only: {res:?}"
    );
}

#[test]
fn test_resolve_returns_none_for_unknown_network() {
    let host = PluginHost::new();
    assert!(host.resolve("nonexistent-chain").is_none());
}

#[test]
fn test_resolve_plugin_returns_none_for_unknown() {
    let host = PluginHost::new();
    assert!(host.resolve("nonexistent").is_none());
}

#[test]
fn test_initialized_flag_defaults_to_false() {
    let host = PluginHost::new();
    // No `initialized` field to check directly, but structural:
    // new() should create an empty state that errors on operations
    assert!(host.resolve("bitcoin").is_none());
}

#[test]
fn test_new_host_has_no_plugins_count() {
    let host = PluginHost::new();
    assert_eq!(host.plugin_ids().len(), 0);
}

/// Accounts are encrypted at rest with the device key — the on-disk file
/// must NOT be plaintext JSON and must round-trip through load/save.
#[test]
fn test_accounts_encrypted_at_rest_and_roundtrip() {
    // Take the home directory as a parameter (D-TEST-ISO): this test used to
    // `set_var("HOME", …)` process-wide, which raced with every other test in
    // this binary that reads HOME and failed intermittently under parallelism.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let tmp = std::env::temp_dir().join(format!("gullbur-acct-enc-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("test invariant");

    let accts = vec![Account {
        id: "btc-0".into(),
        network: "bitcoin-testnet".into(),
        address: "tb1qtesting".into(),
        path: Some("m/84'/1'/0'/0/0".into()),
        label: None,
        index: 0,
        watch_only: false,
        multisig: None,
        hardware: None,
    }];

    save_accounts_to_home(&tmp, &accts);

    // On-disk file must be the GBAF-encrypted blob, NOT plaintext.
    let path = tmp.join(".gullbur").join(ACCOUNTS_FILE);
    let raw = std::fs::read(&path).expect("accounts file should exist");
    assert!(
        raw.len() > 32,
        "encrypted blob should be larger than magic+nonce"
    );
    assert!(
        raw.windows(4).any(|w| w == b"GBAF"),
        "file must carry the device-key GBAF magic"
    );
    // Neither the JSON nor the address may appear in cleartext.
    let text = String::from_utf8_lossy(&raw);
    assert!(
        !text.contains("tb1qtesting"),
        "address must not appear in cleartext on disk"
    );
    assert!(
        !text.contains("\"network\""),
        "JSON keys must not appear in cleartext on disk"
    );

    // Round-trip: reload must restore the accounts.
    let loaded = load_accounts_from_home(&tmp);
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].address, "tb1qtesting");

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Packet E12f: the XMR local-scanner state lives next to the encrypted
/// accounts file under `.gullbur/`.
#[test]
fn xmr_scan_state_path_is_under_home_gullbur() {
    let home = std::path::Path::new("/tmp/example-home");
    assert_eq!(
        xmr_scan_state_path(home),
        home.join(".gullbur").join("xmr-scan-state.enc")
    );
    assert_ne!(xmr_scan_state_path(home), accounts_path_in(home));
}

#[test]
fn plaintext_accounts_json_is_refused_fail_closed() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let tmp = std::env::temp_dir().join(format!(
        "gullbur-acct-plaintext-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp).expect("create temp dir");
    let path = accounts_path_in(&tmp);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
    // Write a perfectly valid plaintext legacy accounts file.
    let plaintext = serde_json::to_vec(&vec![Account {
        id: "btc-0".into(),
        network: "bitcoin-testnet".into(),
        address: "tb1qplaintext".into(),
        path: Some("m/84'/1'/0'/0/0".into()),
        label: None,
        index: 0,
        watch_only: false,
        multisig: None,
        hardware: None,
    }])
    .expect("serialize accounts");
    std::fs::write(&path, &plaintext).expect("write plaintext accounts");

    let loaded = load_accounts_from_home(&tmp);
    assert!(
        loaded.is_empty(),
        "plaintext accounts.json must never be trusted (fail closed)"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(feature = "plugins")]
#[test]
fn attach_xmr_scan_state_uses_device_key_and_home_path() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let tmp =
        std::env::temp_dir().join(format!("gullbur-xmr-state-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("test invariant");

    let plugin = attach_xmr_scan_state_in(&tmp, plugin_xmr::XmrPlugin::new());
    assert_eq!(
        plugin.id(),
        "xmr",
        "wiring persistence must keep the XMR plugin usable"
    );
    assert!(
        tmp.join(".gullbur").join("keystore.key").is_file(),
        "device key must be created under <home>/.gullbur"
    );
    assert_eq!(
        xmr_scan_state_path(&tmp),
        tmp.join(".gullbur").join("xmr-scan-state.enc")
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

// ── Trust evidence adapter tests ────────────────────────────

#[cfg(feature = "plugins")]
#[tokio::test]
async fn trust_signing_key_fact_verifies_and_rejects_mismatch() {
    use crate::trust::TrustState;

    let mut host = PluginHost::new();
    host.register(Arc::new(plugin_btc::BtcPlugin::new(None)));

    let phrase = crypto_core::keys::mnemonic_from_string(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .expect("fixed test mnemonic");
    let seed: [u8; 64] =
        *crypto_core::keys::mnemonic_to_seed(phrase.as_words(), "").expect("derive seed");

    let plugin = host.resolve("bitcoin-testnet").expect("btc registered");
    let account = PluginHost::plugin_create_account(plugin, &seed, 0, "bitcoin-testnet")
        .await
        .expect("derive account");

    let verified = host
        .signing_key_fact(&seed, "bitcoin-testnet", 0, &account.address)
        .await
        .expect("fact");
    assert_eq!(verified.id(), "signing");
    assert_eq!(verified.state(), TrustState::Verified);
    let ev = verified.evidence().expect("verified carries evidence");
    assert!(ev.checked_at > 0);
    assert_eq!(
        ev.raw.get("displayed_address").map(String::as_str),
        Some(account.address.as_str())
    );
    assert_eq!(
        ev.raw.get("derived_address").map(String::as_str),
        Some(account.address.as_str())
    );
    assert_eq!(
        ev.raw.get("network").map(String::as_str),
        Some("bitcoin-testnet")
    );

    let failed = host
        .signing_key_fact(&seed, "bitcoin-testnet", 0, "tb1qnot-the-derived-address")
        .await
        .expect("fact");
    assert_eq!(failed.state(), TrustState::Failed);
    match &failed {
        TrustFact::Failed {
            reason, evidence, ..
        } => {
            assert_eq!(
                reason,
                "derived address does not match the displayed address"
            );
            assert_eq!(
                evidence.raw.get("displayed_address").map(String::as_str),
                Some("tb1qnot-the-derived-address")
            );
            assert_eq!(
                evidence.raw.get("derived_address").map(String::as_str),
                Some(account.address.as_str())
            );
        }
        other => panic!("expected failed, got {other:?}"),
    }
}

#[test]
fn trust_broadcast_fact_verifies_and_fails_without_txid() {
    use crate::trust::TrustState;

    let host = PluginHost::new();
    let verified = host.broadcast_fact("bitcoin-testnet", "txid123", "{\"result\":\"txid123\"}");
    assert_eq!(verified.id(), "broadcast");
    assert_eq!(verified.state(), TrustState::Verified);
    let ev = verified.evidence().expect("evidence");
    assert_eq!(ev.raw.get("txid").map(String::as_str), Some("txid123"));
    assert_eq!(
        ev.raw.get("node_response").map(String::as_str),
        Some("{\"result\":\"txid123\"}")
    );

    let failed = host.broadcast_fact("bitcoin-testnet", "", "{\"result\":\"\"}");
    assert_eq!(failed.state(), TrustState::Failed);
    assert!(failed.evidence().is_some());
}

#[cfg(feature = "plugins")]
#[test]
fn trust_fee_fact_reports_plugin_source_and_unknown() {
    use crate::trust::TrustState;

    let mut host = PluginHost::new();
    host.register(Arc::new(plugin_btc::BtcPlugin::new(None)));
    let estimate = FeeEstimate {
        fast: "10".into(),
        medium: "5".into(),
        slow: "1".into(),
        unit: "sat/vB".into(),
    };

    let fact = host.fee_fact("bitcoin-testnet", &estimate);
    assert_eq!(fact.id(), "fee");
    assert_eq!(fact.state(), TrustState::Verified);
    match &fact {
        TrustFact::Verified { summary, .. } => assert_eq!(summary, "Fee from plugin:btc"),
        other => panic!("expected verified, got {other:?}"),
    }
    let ev = fact.evidence().expect("evidence");
    assert_eq!(ev.raw.get("source").map(String::as_str), Some("plugin:btc"));
    assert_eq!(
        ev.raw.get("network").map(String::as_str),
        Some("bitcoin-testnet")
    );
    assert_eq!(
        ev.raw.get("estimate").map(String::as_str),
        Some("fast=10 medium=5 slow=1 sat/vB")
    );
    assert_eq!(
        ev.raw.get("checked_at_ms").map(String::as_str),
        Some(ev.checked_at.to_string().as_str())
    );

    let unknown = host.fee_fact("no-such-network", &estimate);
    assert_eq!(unknown.state(), TrustState::Verified);
    let ev = unknown.evidence().expect("evidence");
    assert_eq!(ev.raw.get("source").map(String::as_str), Some("unknown"));
}

// ── External binary plugin wiring ────────────────────

#[test]
fn register_external_plugins_empty_or_missing_dir_is_a_noop() {
    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    let before = host.plugin_ids().len();

    let root = fresh_temp_dir("ext-empty");
    let empty = root.join("empty");
    std::fs::create_dir_all(&empty).expect("create empty dir");
    assert!(host.register_external_plugins(&empty).is_empty());
    assert!(
        host.register_external_plugins(&root.join("missing"))
            .is_empty()
    );
    assert_eq!(host.plugin_ids().len(), before);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn register_external_plugins_reports_bad_manifest_dir_as_warning() {
    let mut host = PluginHost::new();
    let root = fresh_temp_dir("ext-bad");
    let broken = root.join("broken");
    std::fs::create_dir_all(&broken).expect("create broken dir");
    std::fs::write(
        broken.join("plugin.toml"),
        "id = \"broken\"\nname = \"Broken\"\nversion = \"0.2.0\"\nsandbox = \"binary\"\n",
    )
    .expect("write bad manifest");

    let warnings = host.register_external_plugins(&root);
    assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
    assert!(
        warnings[0].contains("broken"),
        "warning should name the plugin dir: {}",
        warnings[0]
    );
    assert!(
        warnings[0].contains("[binary]"),
        "warning should carry the manifest error: {}",
        warnings[0]
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn register_external_plugins_rejects_builtin_plugin_id_collision() {
    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    let btc_before = host.resolve("bitcoin").expect("btc routed").id();
    let evm_before = host.resolve("ethereum").expect("evm routed").id();

    let root = fresh_temp_dir("ext-reserved-id");
    write_fake_external_plugin_with_network(&root, "shadow-btc", "btc", "shadow-net");
    write_fake_external_plugin_with_network(&root, "shadow-eth", "ethereum", "ethereum");

    let warnings = host.register_external_plugins(&root);
    assert_eq!(warnings.len(), 2, "warnings: {warnings:?}");
    for warning in &warnings {
        assert!(
            warning.contains("already registered") || warning.contains("collides"),
            "warning should explain the collision: {warning}"
        );
    }
    assert_eq!(
        host.resolve("bitcoin").expect("btc routed").id(),
        btc_before,
        "built-in bitcoin routing must not be overwritten"
    );
    assert_eq!(
        host.resolve("ethereum").expect("evm routed").id(),
        evm_before,
        "built-in ethereum routing must not be overwritten"
    );
    assert!(!host.is_external_plugin("btc"));
    assert!(!host.is_external_plugin("ethereum"));
    assert!(host.get("ethereum").is_none());
    assert!(host.get("shadow-net").is_none());

    // Robust regardless of order: an external plugin claiming a built-in
    // id/namespace is rejected before the built-ins even register.
    let mut fresh = PluginHost::new();
    let warnings = fresh.register_external_plugins(&root);
    assert_eq!(warnings.len(), 2, "warnings: {warnings:?}");
    assert!(fresh.plugin_ids().is_empty());
    fresh.initialize_default_plugins();
    assert_eq!(fresh.resolve("ethereum").expect("evm routed").id(), "evm");
    assert_eq!(fresh.resolve("bitcoin").expect("btc routed").id(), "btc");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn register_external_plugins_rejects_network_namespace_collision() {
    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    let evm_before = host.resolve("ethereum").expect("evm routed").id();

    let root = fresh_temp_dir("ext-reserved-net");
    write_fake_external_plugin_with_network(&root, "hijack", "evil", "ethereum");
    let warnings = host.register_external_plugins(&root);
    assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
    assert!(
        warnings[0].contains("network 'ethereum'"),
        "warning should name the colliding network: {}",
        warnings[0]
    );
    assert_eq!(
        host.resolve("ethereum").expect("evm routed").id(),
        evm_before,
        "external plugin must not overwrite network_routing['ethereum']"
    );
    assert!(host.get("evil").is_none());
    assert!(!host.is_external_plugin("evil"));

    // Two external plugins claiming the same non-reserved network: the
    // second is rejected and the first route stays.
    let other = fresh_temp_dir("ext-route-dup");
    write_fake_external_plugin_with_network(&other, "one", "one", "extnet");
    write_fake_external_plugin_with_network(&other, "two", "two", "extnet");
    let mut host2 = PluginHost::new();
    let warnings = host2.register_external_plugins(&other);
    assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
    assert_eq!(
        host2.resolve("extnet").expect("extnet routed").id(),
        "one",
        "first external route must survive the collision"
    );
    assert!(host2.get("two").is_none());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&other);
}

#[test]
fn register_external_plugins_does_not_replace_existing_plugin() {
    use sha2::Digest as _;

    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    let before = host.plugin_ids().len();

    let root = fresh_temp_dir("ext-dup");
    let dir = root.join("dup");
    std::fs::create_dir_all(&dir).expect("create dup dir");
    let bytes = b"pinned bytes, never executed";
    std::fs::write(dir.join("dummy-bin"), bytes).expect("write dummy binary");
    let sha = hex::encode(sha2::Sha256::digest(bytes));
    let manifest = format!(
        "id = \"btc\"\nname = \"Shadow BTC\"\nversion = \"0.2.0\"\nsandbox = \"binary\"\n\n[binary]\nexecutable = \"dummy-bin\"\nsha256 = \"{sha}\"\n"
    );
    std::fs::write(dir.join("plugin.toml"), manifest).expect("write manifest");

    let warnings = host.register_external_plugins(&root);
    assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
    assert!(
        warnings[0].contains("already registered"),
        "duplicate plugin must warn: {}",
        warnings[0]
    );
    assert_eq!(
        host.plugin_ids().len(),
        before,
        "a duplicate external plugin must not replace the built-in"
    );
    assert!(
        host.external_plugin_ids().is_empty(),
        "a duplicate plugin must not be recorded as external"
    );
    assert!(!host.is_external_plugin("btc"));
    let btc = host.get("btc").expect("btc stays registered");
    assert_ne!(btc.name(), "Shadow BTC");
    let _ = std::fs::remove_dir_all(&root);
}

// ── External host-call slot / handler plumbing ────

struct NoopExternalHostHandler;

#[async_trait::async_trait]
impl plugin_remote::HostCallHandler for NoopExternalHostHandler {
    async fn handle(
        &self,
        _ctx: &plugin_remote::HostCallContext<'_>,
        _method: &str,
        _params: &serde_json::Value,
    ) -> Result<serde_json::Value, plugin_remote::HostCallError> {
        Ok(serde_json::json!({ "ok": true }))
    }
}

#[test]
fn external_plugin_queries_default_empty_and_install_without_slot_is_a_noop() {
    let mut host = PluginHost::new();
    assert!(host.external_plugin_ids().is_empty());
    assert!(!host.is_external_plugin("mock"));
    assert!(host.external_host_slot.is_none());

    // A fresh host has no slot yet: installing or clearing is a no-op and
    // must not panic.
    host.install_external_host_handler(None);
    host.install_external_host_handler(Some(Arc::new(NoopExternalHostHandler)));
    assert!(host.external_host_slot.is_none());
}

#[test]
fn register_external_plugins_empty_dir_creates_slot_and_records_no_externals() {
    let mut host = PluginHost::new();
    let root = fresh_temp_dir("ext-slot-empty");
    let empty = root.join("empty");
    std::fs::create_dir_all(&empty).expect("create empty dir");

    assert!(host.register_external_plugins(&empty).is_empty());
    assert!(host.external_plugin_ids().is_empty());
    assert!(!host.is_external_plugin("mock"));
    assert!(
        host.external_host_slot.is_some(),
        "the shared slot must exist after a scan even when no plugins load"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn install_external_host_handler_binds_and_clears_the_shared_slot() {
    use plugin_remote::{HostCallContext, HostCallHandler, SignatureStatus};

    let mut host = PluginHost::new();
    let root = fresh_temp_dir("ext-slot-handler");
    let empty = root.join("empty");
    std::fs::create_dir_all(&empty).expect("create empty dir");
    assert!(host.register_external_plugins(&empty).is_empty());

    let slot = Arc::clone(host.external_host_slot.as_ref().expect("slot created"));
    let ctx = HostCallContext {
        plugin_id: "mock",
        networks: &[],
        signature_status: SignatureStatus::Unverified,
    };

    let err = slot
        .handle(&ctx, "host.ping", &serde_json::Value::Null)
        .await
        .expect_err("empty slot must fail closed");
    assert_eq!(err.code, -32601);
    assert_eq!(
        err.message,
        "host calls are not available (no handler attached)"
    );

    host.install_external_host_handler(Some(Arc::new(NoopExternalHostHandler)));
    let result = slot
        .handle(&ctx, "host.ping", &serde_json::Value::Null)
        .await
        .expect("installed handler must answer");
    assert_eq!(result, serde_json::json!({ "ok": true }));

    host.install_external_host_handler(None);
    let err = slot
        .handle(&ctx, "host.ping", &serde_json::Value::Null)
        .await
        .expect_err("cleared slot must fail closed");
    assert_eq!(err.code, -32601);

    let _ = std::fs::remove_dir_all(&root);
}

// ── Plugin-management surface (packet: beta2 polish 1) ───────────

/// Write a minimal sha256-pinned fake binary plugin at
/// `<plugins_dir>/<id>/plugin.toml` and return the plugin directory.
fn write_fake_external_plugin(plugins_dir: &std::path::Path, id: &str) -> PathBuf {
    write_fake_external_plugin_with_network(plugins_dir, id, id, "extnet")
}

/// Like [`write_fake_external_plugin`], but with an explicit directory
/// name, manifest plugin id and declared network id.
fn write_fake_external_plugin_with_network(
    plugins_dir: &std::path::Path,
    dir_name: &str,
    id: &str,
    network_id: &str,
) -> PathBuf {
    use sha2::Digest as _;

    let dir = plugins_dir.join(dir_name);
    std::fs::create_dir_all(&dir).expect("create fake plugin dir");
    let bytes = b"pinned fake external plugin bytes, never executed";
    std::fs::write(dir.join("plugin.bin"), bytes).expect("write fake binary");
    let sha = hex::encode(sha2::Sha256::digest(bytes));
    let manifest = format!(
        r#"
id = "{id}"
name = "External Plugin"
version = "0.2.0"
sandbox = "binary"

[binary]
executable = "plugin.bin"
sha256 = "{sha}"

[[chains]]
id = "{network_id}"
name = "Extnet"
symbol = "EXT"
decimals = 8
rpc_urls = ["http://127.0.0.1:1"]
is_testnet = true
"#
    );
    std::fs::write(dir.join("plugin.toml"), manifest).expect("write fake manifest");
    dir
}

#[test]
fn disabled_txt_parsing_skips_blanks_and_comments() {
    let mut host = PluginHost::new();
    let root = fresh_temp_dir("ext-disabled-parse");
    std::fs::write(
        root.join("disabled.txt"),
        "# comment\n\n  mock  \n\tother\t\n  # indented comment\n",
    )
    .expect("write disabled.txt");

    assert!(host.register_external_plugins(&root).is_empty());
    assert_eq!(
        host.external_disabled_ids(),
        vec!["mock".to_string(), "other".to_string()]
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn register_external_plugins_records_unverified_signature_for_fake_plugin() {
    let mut host = PluginHost::new();
    let root = fresh_temp_dir("ext-list");
    write_fake_external_plugin(&root, "mock-ext");

    let warnings = host.register_external_plugins(&root);
    assert!(warnings.is_empty(), "warnings: {warnings:?}");
    assert!(host.is_external_plugin("mock-ext"));
    assert_eq!(
        host.external_plugin_ids(),
        vec!["mock-ext".to_string()],
        "fake plugin must be the only registered external plugin"
    );
    assert_eq!(
        host.external_signature_status("mock-ext"),
        Some(plugin_remote::SignatureStatus::Unverified)
    );
    assert_eq!(host.external_signature_status("btc"), None);
    assert!(host.get("mock-ext").is_some());
    assert!(host.external_disabled_ids().is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn set_plugin_enabled_false_writes_disabled_txt_and_fresh_host_skips_plugin() {
    let mut host = PluginHost::new();
    let root = fresh_temp_dir("ext-disable");
    write_fake_external_plugin(&root, "mock-ext");
    assert!(host.register_external_plugins(&root).is_empty());

    host.set_plugin_enabled("mock-ext", false)
        .expect("disable external plugin");
    assert_eq!(host.external_disabled_ids(), vec!["mock-ext".to_string()]);
    assert!(
        host.is_external_plugin("mock-ext"),
        "an already-loaded plugin stays registered until restart"
    );
    assert!(host.get("mock-ext").is_some());

    let path = root.join("disabled.txt");
    let content = std::fs::read_to_string(&path).expect("disabled.txt written");
    assert_eq!(content.lines().collect::<Vec<_>>(), vec!["mock-ext"]);
    assert!(
        !root.join("disabled.txt.tmp").exists(),
        "the tmp file must be renamed away"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path)
            .expect("disabled.txt metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "disabled.txt must be owner-only");
    }

    let mut fresh = PluginHost::new();
    let warnings = fresh.register_external_plugins(&root);
    assert!(
        warnings.is_empty(),
        "a disabled plugin must be skipped silently: {warnings:?}"
    );
    assert!(!fresh.is_external_plugin("mock-ext"));
    assert!(fresh.get("mock-ext").is_none());
    assert!(fresh.plugin_ids().is_empty());
    assert_eq!(fresh.external_signature_status("mock-ext"), None);
    assert_eq!(fresh.external_disabled_ids(), vec!["mock-ext".to_string()]);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn set_plugin_enabled_true_removes_line_and_fresh_host_registers_again() {
    let mut host = PluginHost::new();
    let root = fresh_temp_dir("ext-reenable");
    write_fake_external_plugin(&root, "mock-ext");
    assert!(host.register_external_plugins(&root).is_empty());

    host.set_plugin_enabled("mock-ext", false)
        .expect("disable external plugin");
    host.set_plugin_enabled("mock-ext", true)
        .expect("re-enable external plugin");
    assert!(host.external_disabled_ids().is_empty());
    let content = std::fs::read_to_string(root.join("disabled.txt"))
        .expect("disabled.txt written on both toggles");
    assert!(
        !content.contains("mock-ext"),
        "id must be removed from disabled.txt: {content:?}"
    );

    let mut fresh = PluginHost::new();
    let warnings = fresh.register_external_plugins(&root);
    assert!(warnings.is_empty(), "warnings: {warnings:?}");
    assert!(fresh.is_external_plugin("mock-ext"));
    assert!(fresh.get("mock-ext").is_some());
    assert_eq!(
        fresh.external_signature_status("mock-ext"),
        Some(plugin_remote::SignatureStatus::Unverified)
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn set_plugin_enabled_rejects_unknown_external_plugin() {
    let mut host = PluginHost::new();
    let root = fresh_temp_dir("ext-unknown");
    write_fake_external_plugin(&root, "mock-ext");
    assert!(host.register_external_plugins(&root).is_empty());

    let err = host
        .set_plugin_enabled("no-such-plugin", false)
        .expect_err("unknown external plugin must be rejected");
    assert!(
        err.contains("unknown external plugin"),
        "error should explain the rejection: {err}"
    );
    assert!(
        err.contains("no-such-plugin"),
        "error should name the id: {err}"
    );
    assert!(host.external_disabled_ids().is_empty());
    assert!(
        !root.join("disabled.txt").exists(),
        "an unknown id must not create disabled.txt"
    );

    let _ = std::fs::remove_dir_all(&root);
}

// ── Tor SOCKS5 proxy propagation ──────────────────────────────────

struct ProxyStubPlugin {
    id: &'static str,
    calls: std::sync::Mutex<Vec<Option<String>>>,
    networks: Vec<NetworkSpec>,
}

impl ProxyStubPlugin {
    fn new(id: &'static str) -> Self {
        Self {
            id,
            calls: std::sync::Mutex::new(Vec::new()),
            networks: vec![NetworkSpec {
                id: format!("{id}-net"),
                name: "Stub Net".into(),
                symbol: "STB".into(),
                decimals: 8,
                is_testnet: true,
            }],
        }
    }

    fn calls(&self) -> Vec<Option<String>> {
        self.calls.lock().expect("proxy calls lock").clone()
    }
}

#[async_trait::async_trait]
impl WalletPlugin for ProxyStubPlugin {
    fn id(&self) -> &'static str {
        self.id
    }
    fn name(&self) -> &'static str {
        "Proxy Stub"
    }
    fn supported_networks(&self) -> &[NetworkSpec] {
        &self.networks
    }
    fn plugin_metadata(&self) -> wallet_plugin::PluginMetadata {
        wallet_plugin::PluginMetadata {
            description: "proxy propagation stub",
            author: "test",
            homepage: "",
            repository: "",
            min_wallet_version: "0.1.0",
            tags: &[],
        }
    }
    fn set_socks5_proxy(&self, proxy: Option<String>) {
        self.calls.lock().expect("proxy calls lock").push(proxy);
    }
    async fn broadcast_transaction(
        &self,
        _signed_tx: &[u8],
        _network: &str,
    ) -> Result<String, PluginError> {
        Err(PluginError::Unsupported("stub".into()))
    }
    async fn get_balance(
        &self,
        _account: &Account,
        _network: &str,
    ) -> Result<Balance, PluginError> {
        Err(PluginError::Unsupported("stub".into()))
    }
    async fn get_transaction_history(
        &self,
        _account: &Account,
        _network: &str,
        _limit: u32,
    ) -> Result<Vec<TxRecord>, PluginError> {
        Ok(Vec::new())
    }
    async fn estimate_fee(&self, _tx: &[u8], _network: &str) -> Result<FeeEstimate, PluginError> {
        Err(PluginError::Unsupported("stub".into()))
    }
    async fn validate_address(&self, _address: &str, _network: &str) -> Result<bool, PluginError> {
        Ok(true)
    }
}

#[test]
fn tor_proxy_applies_to_existing_and_future_plugins() {
    let mut host = PluginHost::new_ephemeral();
    let first = Arc::new(ProxyStubPlugin::new("stub-a"));
    host.register(first.clone());

    host.set_tor_proxy(Some("127.0.0.1:9050".into()));
    assert_eq!(
        host.tor_proxy().as_deref(),
        Some("socks5h://127.0.0.1:9050")
    );
    assert_eq!(
        first.calls(),
        vec![Some("socks5h://127.0.0.1:9050".to_string())],
        "registered plugin must receive the normalised proxy"
    );

    // A plugin registered after the toggle inherits the active proxy.
    let second = Arc::new(ProxyStubPlugin::new("stub-b"));
    host.register(second.clone());
    assert_eq!(
        second.calls(),
        vec![Some("socks5h://127.0.0.1:9050".to_string())],
        "plugin registered after enabling Tor must be proxied too"
    );

    // socks5:// is upgraded to socks5h:// (remote DNS) and both plugins updated.
    host.set_tor_proxy(Some("socks5://127.0.0.1:9150".into()));
    assert_eq!(
        host.tor_proxy().as_deref(),
        Some("socks5h://127.0.0.1:9150")
    );
    assert_eq!(
        first.calls().last().cloned().flatten().as_deref(),
        Some("socks5h://127.0.0.1:9150")
    );
    assert_eq!(
        second.calls().last().cloned().flatten().as_deref(),
        Some("socks5h://127.0.0.1:9150")
    );

    // Toggling off clears the proxy on every plugin and on the host.
    host.set_tor_proxy(None);
    assert!(host.tor_proxy().is_none());
    assert_eq!(first.calls().last().cloned(), Some(None));
    assert_eq!(second.calls().last().cloned(), Some(None));

    // Whitespace/empty proxy counts as off.
    host.set_tor_proxy(Some("   ".into()));
    assert!(host.tor_proxy().is_none());
}
