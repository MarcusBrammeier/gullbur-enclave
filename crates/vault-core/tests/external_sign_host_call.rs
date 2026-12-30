//! Integration tests for the vault-side external-plugin signing handler
//! (`host.sign_request`).
//!
//! A stub built-in plugin proves the build → sign → finalise path and that the
//! approval prompt names the plugin and its signature status. Validation and
//! refusal paths must fail before anything is queued for approval.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use plugin_remote::{HostCallContext, HostCallHandler, SignatureStatus};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use vault_core::approval::{ApprovalQueue, ApprovalRequest, approval_digest};
use vault_core::beta_gate::BetaGate;
use vault_core::external_sign::ExternalSignHandler;
use vault_core::host::PluginHost;
use wallet_plugin::{
    Account, Balance, Capability, FeeEstimate, NetworkSpec, PluginError, PluginMetadata, TxRecord,
    TxRequest, WalletPlugin,
};
use zeroize::Zeroizing;

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-ext-sign-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

fn test_networks() -> Vec<NetworkSpec> {
    vec![NetworkSpec {
        id: "test-chain".into(),
        name: "Test Chain".into(),
        symbol: "TST".into(),
        decimals: 8,
        is_testnet: true,
    }]
}

/// Built-in stub chain. `build` → `unsigned-tx`, `sign` → `signed-tx`,
/// `finalize` → `final-tx`, so the returned hex proves all three steps ran in
/// order through the built-in plugin.
struct StubBuiltin {
    id: &'static str,
    networks: Vec<NetworkSpec>,
    last_request: Mutex<Option<TxRequest>>,
    build_calls: AtomicU32,
    sign_calls: AtomicU32,
    finalize_calls: AtomicU32,
}

impl StubBuiltin {
    fn new() -> Self {
        Self::with_id_and_networks("stubchain", test_networks())
    }

    fn with_id_and_networks(id: &'static str, networks: Vec<NetworkSpec>) -> Self {
        Self {
            id,
            networks,
            last_request: Mutex::new(None),
            build_calls: AtomicU32::new(0),
            sign_calls: AtomicU32::new(0),
            finalize_calls: AtomicU32::new(0),
        }
    }

    fn last_request(&self) -> Option<TxRequest> {
        self.last_request.lock().expect("stub request lock").clone()
    }

    fn calls(&self) -> (u32, u32, u32) {
        (
            self.build_calls.load(Ordering::SeqCst),
            self.sign_calls.load(Ordering::SeqCst),
            self.finalize_calls.load(Ordering::SeqCst),
        )
    }
}

#[async_trait]
impl WalletPlugin for StubBuiltin {
    fn id(&self) -> &'static str {
        self.id
    }

    fn name(&self) -> &'static str {
        "Stub Chain"
    }

    fn plugin_metadata(&self) -> PluginMetadata {
        PluginMetadata {
            description: "stub built-in plugin",
            author: "test",
            homepage: "",
            repository: "",
            min_wallet_version: "0.1.0",
            tags: &[],
        }
    }

    fn builds_transactions(&self) -> bool {
        true
    }

    fn capabilities(&self) -> Vec<Capability> {
        vec![Capability::Signing, Capability::Broadcast]
    }

    fn supported_networks(&self) -> &[NetworkSpec] {
        &self.networks
    }

    async fn build_transaction(
        &self,
        request: &TxRequest,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        self.build_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_request.lock().expect("stub request lock") = Some(request.clone());
        Ok(b"unsigned-tx".to_vec())
    }

    async fn sign_transaction_with(
        &self,
        tx: &[u8],
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        _account_index: u32,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        self.sign_calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(tx, b"unsigned-tx");
        Ok(b"signed-tx".to_vec())
    }

    async fn finalize_transaction(
        &self,
        signed: &[u8],
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        self.finalize_calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(signed, b"signed-tx");
        Ok(b"final-tx".to_vec())
    }

    async fn broadcast_transaction(
        &self,
        _signed_tx: &[u8],
        _network: &str,
    ) -> Result<String, PluginError> {
        Err(PluginError::Unsupported(
            "stub plugin does not broadcast".into(),
        ))
    }

    async fn get_balance(
        &self,
        _account: &Account,
        _network: &str,
    ) -> Result<Balance, PluginError> {
        Ok(Balance {
            confirmed: "0".into(),
            unconfirmed: "0".into(),
            unit: "TST".into(),
        })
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
        Ok(FeeEstimate {
            fast: "3".into(),
            medium: "2".into(),
            slow: "1".into(),
            unit: "sat/vB".into(),
        })
    }

    async fn validate_address(&self, _address: &str, _network: &str) -> Result<bool, PluginError> {
        Ok(true)
    }
}

struct Harness {
    host: Arc<RwLock<PluginHost>>,
    queue: Arc<RwLock<ApprovalQueue>>,
    auth: Arc<auth_core::AuthManager>,
    handler: Arc<ExternalSignHandler>,
    stub: Arc<StubBuiltin>,
    beta_gate: Arc<BetaGate>,
}

async fn harness(seed_present: bool, external_plugins_dir: Option<&Path>) -> Harness {
    let stub = Arc::new(StubBuiltin::new());
    let mut host = PluginHost::new();
    host.register(Arc::clone(&stub) as Arc<dyn WalletPlugin>);

    // `register_external_plugins` creates the shared host-call slot even when
    // the directory has no plugins (or does not exist).
    let missing_root = temp_root("missing-plugins");
    let missing = missing_root.join("does-not-exist");
    let warnings = host.register_external_plugins(external_plugins_dir.unwrap_or(&missing));
    assert!(
        warnings.is_empty(),
        "unexpected external plugin warnings: {warnings:?}"
    );

    let host = Arc::new(RwLock::new(host));
    let seed = Arc::new(RwLock::new(if seed_present {
        Some(Zeroizing::new(b"test-seed".to_vec()))
    } else {
        None
    }));
    let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(auth_core::AuthManager::new());
    // `wait_for_approval` cancels when the auth manager is Unauthenticated.
    auth.try_biometric()
        .expect("unlock auth manager for approval");

    let beta_gate = Arc::new(BetaGate::new(temp_root("beta-gate")));
    let handler = Arc::new(ExternalSignHandler::new(
        Arc::clone(&host),
        seed,
        Arc::clone(&queue),
        Arc::clone(&auth),
        Arc::clone(&beta_gate),
    ));
    {
        let mut guard = host.write().await;
        guard.install_external_host_handler(Some(Arc::clone(&handler) as Arc<dyn HostCallHandler>));
    }

    Harness {
        host,
        queue,
        auth,
        handler,
        stub,
        beta_gate,
    }
}

fn base_params() -> Value {
    json!({
        "network": "test-chain",
        "from": "from-address",
        "to": "to-address",
        "amount": "1000",
        "fee_level": "normal",
        "fee_rate": null,
        "account_index": 0,
    })
}

async fn wait_for_one_pending(queue: &Arc<RwLock<ApprovalQueue>>) -> ApprovalRequest {
    for _ in 0..400 {
        let pending = queue.read().await.list_pending();
        if pending.len() == 1 {
            return pending.into_iter().next().expect("one pending");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("approval request was never queued");
}

#[tokio::test]
async fn approved_sign_request_builds_signs_and_finalises_via_builtin() {
    let h = harness(true, None).await;
    let handler = Arc::clone(&h.handler);
    let networks = test_networks();
    let params = base_params();

    let task = tokio::spawn(async move {
        let ctx = HostCallContext {
            plugin_id: "ext-plugin",
            networks: &networks,
            signature_status: SignatureStatus::Unverified,
        };
        handler.handle(&ctx, "host.sign_request", &params).await
    });

    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "plugin:ext-plugin");
    assert_eq!(pending.method, "host.sign_request");
    assert_eq!(
        pending.description,
        "External plugin ext-plugin requests a payment"
    );
    assert_eq!(
        pending.summary.get("plugin").map(String::as_str),
        Some("ext-plugin")
    );
    assert_eq!(
        pending.summary.get("signature").map(String::as_str),
        Some("unverified")
    );
    assert_eq!(
        pending.summary.get("network").map(String::as_str),
        Some("test-chain")
    );
    assert_eq!(
        pending.summary.get("from").map(String::as_str),
        Some("from-address")
    );
    assert_eq!(
        pending.summary.get("to").map(String::as_str),
        Some("to-address")
    );
    assert_eq!(
        pending.summary.get("amount").map(String::as_str),
        Some("1000")
    );

    let normalized = json!({
        "network": "test-chain",
        "from": "from-address",
        "to": "to-address",
        "amount": "1000",
        "fee_level": "normal",
        "fee_rate": null,
        "account_index": 0,
    });
    assert_eq!(
        pending.digest,
        approval_digest("host.sign_request", &normalized),
        "the approval digest must cover the normalised request object"
    );

    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let result = task
        .await
        .expect("sign task")
        .expect("approved sign request must succeed");
    assert_eq!(result, json!({ "signed_tx_hex": hex::encode(b"final-tx") }));

    let request = h.stub.last_request().expect("stub build called");
    assert_eq!(request.from, "from-address");
    assert_eq!(request.to, "to-address");
    assert_eq!(request.amount, 1000);
    assert_eq!(request.fee_level.as_deref(), Some("normal"));
    assert_eq!(request.fee_rate, None);
    assert_eq!(
        h.stub.calls(),
        (1, 1, 1),
        "build, sign and finalize must each run once"
    );
}

#[tokio::test]
async fn denied_sign_request_returns_minus_32001_with_reason() {
    let h = harness(true, None).await;
    let handler = Arc::clone(&h.handler);
    let networks = test_networks();
    let params = base_params();

    let task = tokio::spawn(async move {
        let ctx = HostCallContext {
            plugin_id: "ext-plugin",
            networks: &networks,
            signature_status: SignatureStatus::Unverified,
        };
        handler.handle(&ctx, "host.sign_request", &params).await
    });

    let pending = wait_for_one_pending(&h.queue).await;
    assert!(
        h.queue
            .write()
            .await
            .respond(&pending.id, false, Some("no thanks".into()))
    );
    let err = task
        .await
        .expect("sign task")
        .expect_err("denied sign request must fail");
    assert_eq!(err.code, -32001);
    assert!(err.message.contains("denied"), "message: {}", err.message);
    assert!(
        err.message.contains("no thanks"),
        "message: {}",
        err.message
    );
    assert_eq!(
        h.stub.calls(),
        (0, 0, 0),
        "a denied request must never build, sign or finalize"
    );
}

#[tokio::test]
async fn verified_signature_status_is_reported_in_summary() {
    let h = harness(true, None).await;
    let handler = Arc::clone(&h.handler);
    let networks = test_networks();
    let params = base_params();

    let task = tokio::spawn(async move {
        let ctx = HostCallContext {
            plugin_id: "ext-plugin",
            networks: &networks,
            signature_status: SignatureStatus::Verified,
        };
        handler.handle(&ctx, "host.sign_request", &params).await
    });

    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(
        pending.summary.get("signature").map(String::as_str),
        Some("verified")
    );
    assert!(h.queue.write().await.respond(&pending.id, false, None));
    let err = task
        .await
        .expect("sign task")
        .expect_err("denied request must fail");
    assert_eq!(err.code, -32001);
}

#[tokio::test]
async fn validation_and_refusal_errors_queue_no_approval() {
    let h = harness(true, None).await;
    let networks = test_networks();
    let ctx = HostCallContext {
        plugin_id: "ext-plugin",
        networks: &networks,
        signature_status: SignatureStatus::Unverified,
    };

    let cases: Vec<(Value, i64, &str)> = vec![
        (
            json!({
                "network": "other-chain",
                "from": "a",
                "to": "b",
                "amount": "1",
            }),
            -32602,
            "not declared",
        ),
        (
            json!({
                "network": "unknown-net",
                "from": "a",
                "to": "b",
                "amount": "1",
            }),
            -32000,
            "no built-in plugin",
        ),
        (
            json!({
                "network": "test-chain",
                "from": "a",
                "to": "b",
                "amount": "abc",
            }),
            -32602,
            "amount",
        ),
        (
            json!({
                "network": "test-chain",
                "from": "a",
                "to": "b",
                "amount": "0",
            }),
            -32602,
            "greater than zero",
        ),
        (
            json!({
                "network": "test-chain",
                "from": "a",
                "to": "b",
                "amount": "1",
                "fee_level": "urgent",
            }),
            -32602,
            "fee_level",
        ),
    ];

    for (params, expected_code, expected_fragment) in cases {
        let mut networks_for_case = networks.clone();
        if params["network"] == "unknown-net" {
            // Declared by the plugin manifest, but not served by any built-in.
            networks_for_case.push(NetworkSpec {
                id: "unknown-net".into(),
                name: "Unknown Net".into(),
                symbol: "UNK".into(),
                decimals: 8,
                is_testnet: true,
            });
        }
        let ctx = HostCallContext {
            plugin_id: "ext-plugin",
            networks: &networks_for_case,
            signature_status: SignatureStatus::Unverified,
        };
        let err = h
            .handler
            .handle(&ctx, "host.sign_request", &params)
            .await
            .expect_err("invalid request must fail");
        assert_eq!(
            err.code, expected_code,
            "params {params}: unexpected error {err:?}"
        );
        assert!(
            err.message.contains(expected_fragment),
            "params {params}: expected message containing '{expected_fragment}', got '{}'",
            err.message
        );
        assert!(
            h.queue.read().await.list_pending().is_empty(),
            "a rejected request must not queue an approval"
        );
    }

    // Unknown host method.
    let err = h
        .handler
        .handle(&ctx, "host.other", &base_params())
        .await
        .expect_err("unknown host method must fail");
    assert_eq!(err.code, -32601);
    assert_eq!(err.message, "unknown host method: host.other");
    assert!(h.queue.read().await.list_pending().is_empty());
}

#[tokio::test]
async fn external_plugin_network_is_refused_before_approval() {
    let root = temp_root("external-network");
    let plugins = root.join("plugins");
    let dir = plugins.join("ext");
    std::fs::create_dir_all(&dir).expect("create external plugin dir");

    let bytes = b"pinned external plugin bytes, never executed";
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

    let h = harness(false, Some(&plugins)).await;
    {
        let host = h.host.read().await;
        assert!(host.is_external_plugin("ext-plugin"));
        assert!(
            host.external_plugin_ids()
                .iter()
                .any(|id| id == "ext-plugin"),
            "external plugin must be recorded: {:?}",
            host.external_plugin_ids()
        );
    }

    let networks = vec![NetworkSpec {
        id: "extnet".into(),
        name: "Extnet".into(),
        symbol: "EXT".into(),
        decimals: 8,
        is_testnet: true,
    }];
    let ctx = HostCallContext {
        plugin_id: "ext-plugin",
        networks: &networks,
        signature_status: SignatureStatus::Unverified,
    };
    let err = h
        .handler
        .handle(
            &ctx,
            "host.sign_request",
            &json!({
                "network": "extnet",
                "from": "a",
                "to": "b",
                "amount": "1",
            }),
        )
        .await
        .expect_err("external plugin network must be refused");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("external"),
        "message should explain the refusal: {}",
        err.message
    );
    assert!(
        h.queue.read().await.list_pending().is_empty(),
        "refusal must happen before approval"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn locked_vault_refused_before_any_approval_or_signing() {
    let h = harness(true, None).await;
    h.auth.lock();
    let networks = test_networks();
    let ctx = HostCallContext {
        plugin_id: "ext-plugin",
        networks: &networks,
        signature_status: SignatureStatus::Unverified,
    };
    let err = h
        .handler
        .handle(&ctx, "host.sign_request", &base_params())
        .await
        .expect_err("locked vault must refuse external signing");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("locked"),
        "expected locked error, got: {}",
        err.message
    );
    assert!(h.queue.read().await.list_pending().is_empty());
    assert_eq!(h.stub.calls(), (0, 0, 0));
}

#[tokio::test]
async fn locked_seed_after_approval_returns_not_initialized() {
    let h = harness(false, None).await;
    let handler = Arc::clone(&h.handler);
    let networks = test_networks();
    let params = base_params();

    let task = tokio::spawn(async move {
        let ctx = HostCallContext {
            plugin_id: "ext-plugin",
            networks: &networks,
            signature_status: SignatureStatus::Unverified,
        };
        handler.handle(&ctx, "host.sign_request", &params).await
    });

    let pending = wait_for_one_pending(&h.queue).await;
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let err = task
        .await
        .expect("sign task")
        .expect_err("missing seed must fail");
    assert_eq!(err.code, -32000);
    assert_eq!(err.message, "Vault is not initialized");
    assert_eq!(h.stub.calls(), (0, 0, 0));
}

#[tokio::test]
async fn mainnet_external_sign_request_blocked_by_beta_gate_until_acknowledged() {
    let h = harness(true, None).await;
    let mainnet_networks = vec![NetworkSpec {
        id: "main-chain".into(),
        name: "Main Chain".into(),
        symbol: "MAIN".into(),
        decimals: 8,
        is_testnet: false,
    }];
    let mainnet_stub = Arc::new(StubBuiltin::with_id_and_networks(
        "stubmainnet",
        mainnet_networks.clone(),
    ));
    {
        let mut host = h.host.write().await;
        host.register(Arc::clone(&mainnet_stub) as Arc<dyn WalletPlugin>);
        // Allow mainnet signing once the beta gate is acknowledged.
        host.set_testnet_only(false);
    }

    let params = json!({
        "network": "main-chain",
        "from": "from-address",
        "to": "to-address",
        "amount": "1000",
    });
    let ctx = HostCallContext {
        plugin_id: "ext-plugin",
        networks: &mainnet_networks,
        signature_status: SignatureStatus::Unverified,
    };

    // Beta gate disabled (default): mainnet request must be refused with the
    // same notice as built-in sign handlers, before any approval or signing.
    let err = h
        .handler
        .handle(&ctx, "host.sign_request", &params)
        .await
        .expect_err("mainnet external signing must be blocked while beta gate is off");
    assert_eq!(err.code, -32001);
    assert!(
        err.message.contains("beta") && err.message.contains("mainnet"),
        "expected beta-gate notice, got: {}",
        err.message
    );
    assert!(h.queue.read().await.list_pending().is_empty());
    assert_eq!(mainnet_stub.calls(), (0, 0, 0));

    // Beta gate acknowledged: the same request proceeds to approval and signs.
    h.beta_gate
        .set_acknowledged(true)
        .expect("persist beta gate acknowledgement");
    let handler = Arc::clone(&h.handler);
    let params_for_task = params.clone();
    let networks_for_task = mainnet_networks.clone();
    let task = tokio::spawn(async move {
        let ctx = HostCallContext {
            plugin_id: "ext-plugin",
            networks: &networks_for_task,
            signature_status: SignatureStatus::Unverified,
        };
        handler
            .handle(&ctx, "host.sign_request", &params_for_task)
            .await
    });
    let pending = wait_for_one_pending(&h.queue).await;
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let result = task
        .await
        .expect("sign task")
        .expect("acknowledged beta gate must allow mainnet external signing");
    assert_eq!(result, json!({ "signed_tx_hex": hex::encode(b"final-tx") }));
    assert_eq!(mainnet_stub.calls(), (1, 1, 1));
}
