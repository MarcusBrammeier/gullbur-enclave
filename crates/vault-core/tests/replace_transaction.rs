//! Tests for `vault.replace_transaction` (RBF fee bump IPC handler).
//!
//! Covers the approval prompt (origin, description, summary, digest), approved
//! replacement without automatic broadcast, opt-in `broadcast: true`, denial
//! (-32001), unsupported plugin error (-32000), auth gating and param checks.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use auth_core::AuthManager;
use serde_json::json;
use tokio::sync::RwLock;
use vault_core::approval::{ApprovalQueue, ApprovalRequest, approval_digest};
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers::VaultDispatcher;
use wallet_plugin::{
    Account, Balance, FeeEstimate, NetworkSpec, PluginError, PluginMetadata, TxRecord, WalletPlugin,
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
        "gullbur-replace-tx-{tag}-{}-{nanos}-{seq}",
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

struct StubPlugin {
    networks: Vec<NetworkSpec>,
    supports_bump: bool,
    bump_calls: Mutex<Vec<(Vec<u8>, Option<f64>, u32, String)>>,
    broadcast_calls: Mutex<Vec<Vec<u8>>>,
}

impl StubPlugin {
    fn new(supports_bump: bool) -> Self {
        Self {
            networks: test_networks(),
            supports_bump,
            bump_calls: Mutex::new(Vec::new()),
            broadcast_calls: Mutex::new(Vec::new()),
        }
    }

    fn bump_calls(&self) -> Vec<(Vec<u8>, Option<f64>, u32, String)> {
        self.bump_calls.lock().expect("bump lock").clone()
    }

    fn broadcast_calls(&self) -> Vec<Vec<u8>> {
        self.broadcast_calls.lock().expect("broadcast lock").clone()
    }
}

#[async_trait]
impl WalletPlugin for StubPlugin {
    fn id(&self) -> &'static str {
        "stubchain"
    }

    fn name(&self) -> &'static str {
        "Stub Chain"
    }

    fn plugin_metadata(&self) -> PluginMetadata {
        PluginMetadata {
            description: "stub plugin with fee bump",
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

    fn supported_networks(&self) -> &[NetworkSpec] {
        &self.networks
    }

    async fn bump_fee(
        &self,
        tx: &[u8],
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        account_index: u32,
        network: &str,
        new_fee_rate: Option<f64>,
    ) -> Result<Vec<u8>, PluginError> {
        if !self.supports_bump {
            return Err(PluginError::Unsupported(
                "fee bump not supported for this chain".into(),
            ));
        }
        self.bump_calls.lock().expect("bump lock").push((
            tx.to_vec(),
            new_fee_rate,
            account_index,
            network.to_string(),
        ));
        Ok(b"replacement-tx".to_vec())
    }

    async fn broadcast_transaction(
        &self,
        tx: &[u8],
        _network: &str,
    ) -> Result<String, PluginError> {
        self.broadcast_calls
            .lock()
            .expect("broadcast lock")
            .push(tx.to_vec());
        Ok("bb".repeat(32))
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
    dispatcher: Arc<VaultDispatcher>,
    queue: Arc<RwLock<ApprovalQueue>>,
    auth: Arc<AuthManager>,
    caps: Arc<CapabilityAuthority>,
    stub: Arc<StubPlugin>,
    dir: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn harness(supports_bump: bool, seed_present: bool) -> Harness {
    let stub = Arc::new(StubPlugin::new(supports_bump));
    let mut host = PluginHost::new();
    host.register(Arc::clone(&stub) as Arc<dyn WalletPlugin>);
    let plugin_host = Arc::new(RwLock::new(host));
    let seed: Arc<RwLock<Option<Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(if seed_present {
        Some(Zeroizing::new(vec![0x11u8; 64]))
    } else {
        None
    }));
    let mnemonic: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
    let initialized = Arc::new(AtomicBool::new(seed_present));
    let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
    // `request_and_wait` cancels when the auth manager is Unauthenticated.
    auth.try_biometric().expect("unlock auth manager");
    let caps = Arc::new(CapabilityAuthority::new());
    let dir = temp_root("beta");
    let beta_gate = Arc::new(BetaGate::new(&dir));
    let dispatcher = Arc::new(VaultDispatcher::new(
        plugin_host,
        seed,
        mnemonic,
        initialized,
        Arc::clone(&queue),
        Arc::clone(&auth),
        Arc::clone(&caps),
        beta_gate,
    ));
    Harness {
        dispatcher,
        queue,
        auth,
        caps,
        stub,
        dir,
    }
}

impl Harness {
    fn token(&self) -> String {
        self.caps.issue(self.auth.status())
    }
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
async fn approved_replace_transaction_returns_replacement_without_broadcast() {
    let h = harness(true, true);
    let token = h.token();
    let original_hex = hex::encode(b"original-tx");
    let digest_params = json!({
        "network": "test-chain",
        "tx_hex": original_hex,
        "fee_rate": 2.5,
    });
    let params = json!({
        "network": "test-chain",
        "tx_hex": original_hex,
        "fee_rate": 2.5,
        "origin": "https://dapp.example",
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch("vault.replace_transaction", params)
            .await
    });

    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "https://dapp.example");
    assert_eq!(pending.method, "vault.replace_transaction");
    assert_eq!(pending.description, "Approve fee bump");
    assert_eq!(
        pending.summary.get("network").map(String::as_str),
        Some("test-chain")
    );
    assert_eq!(
        pending.summary.get("method").map(String::as_str),
        Some("vault.replace_transaction")
    );
    assert_eq!(
        pending.summary.get("fee_rate").map(String::as_str),
        Some("2.5")
    );
    assert_eq!(
        pending.summary.get("broadcast").map(String::as_str),
        Some("false")
    );
    assert_eq!(
        pending.digest,
        approval_digest("vault.replace_transaction", &digest_params),
        "approval digest must cover the replacement request"
    );

    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let result = task
        .await
        .expect("dispatch task")
        .expect("approved replace must succeed");
    assert_eq!(
        result["replacement_tx_hex"],
        json!(hex::encode(b"replacement-tx"))
    );
    assert_eq!(result["broadcasted"], json!(false));
    assert!(
        result.get("txid").is_none(),
        "must not broadcast by default"
    );

    let calls = h.stub.bump_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0],
        (
            b"original-tx".to_vec(),
            Some(2.5),
            0,
            "test-chain".to_string()
        )
    );
    assert!(
        h.stub.broadcast_calls().is_empty(),
        "default path must not broadcast"
    );
    assert!(h.queue.read().await.list_pending().is_empty());
}

#[tokio::test]
async fn denied_replace_transaction_returns_minus_32001_without_bumping() {
    let h = harness(true, true);
    let token = h.token();
    let params = json!({
        "network": "test-chain",
        "tx_hex": hex::encode(b"original-tx"),
        "origin": "https://dapp.example",
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch("vault.replace_transaction", params)
            .await
    });

    let pending = wait_for_one_pending(&h.queue).await;
    assert!(
        h.queue
            .write()
            .await
            .respond(&pending.id, false, Some("not now".into()))
    );
    let err = task
        .await
        .expect("dispatch task")
        .expect_err("denied replace must fail");
    assert_eq!(err.code, -32001);
    assert!(err.message.contains("denied"), "message: {}", err.message);
    assert!(err.message.contains("not now"), "message: {}", err.message);
    assert!(h.stub.bump_calls().is_empty());
    assert!(h.stub.broadcast_calls().is_empty());
}

#[tokio::test]
async fn replace_transaction_broadcasts_only_when_requested() {
    let h = harness(true, true);
    let token = h.token();
    let params = json!({
        "network": "test-chain",
        "tx_hex": hex::encode(b"original-tx"),
        "account_index": 2,
        "broadcast": true,
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch("vault.replace_transaction", params)
            .await
    });
    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(
        pending.origin, "ipc:capability",
        "capability-token call without origin must still require approval"
    );
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let result = task
        .await
        .expect("dispatch task")
        .expect("replace with broadcast");
    assert_eq!(
        result["replacement_tx_hex"],
        json!(hex::encode(b"replacement-tx"))
    );
    assert_eq!(result["broadcasted"], json!(true));
    assert_eq!(result["txid"], json!("bb".repeat(32)));

    let calls = h.stub.bump_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0],
        (b"original-tx".to_vec(), None, 2, "test-chain".to_string())
    );
    assert_eq!(h.stub.broadcast_calls(), vec![b"replacement-tx".to_vec()]);
}

#[tokio::test]
async fn unsupported_plugin_returns_minus_32000() {
    let h = harness(false, true);
    let token = h.token();
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch(
                "vault.replace_transaction",
                json!({
                    "network": "test-chain",
                    "tx_hex": hex::encode(b"original-tx"),
                    "__capability": token,
                }),
            )
            .await
    });
    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "ipc:capability");
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let err = task
        .await
        .expect("dispatch task")
        .expect_err("unsupported chain must fail");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("fee bump not supported"),
        "message: {}",
        err.message
    );
    assert!(h.stub.bump_calls().is_empty());
    assert!(h.stub.broadcast_calls().is_empty());
}

#[tokio::test]
async fn replace_transaction_validates_params_seed_and_auth() {
    // Invalid hex -> -32000 (approval is requested first for a capability call).
    let h = harness(true, true);
    let token = h.token();
    let dispatcher = Arc::clone(&h.dispatcher);
    let bad_hex_token = token.clone();
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch(
                "vault.replace_transaction",
                json!({
                    "network": "test-chain",
                    "tx_hex": "zz",
                    "__capability": bad_hex_token,
                }),
            )
            .await
    });
    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "ipc:capability");
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let err = task
        .await
        .expect("dispatch task")
        .expect_err("bad hex must fail");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("Invalid tx_hex"),
        "message: {}",
        err.message
    );

    // Missing required params -> -32602.
    let err = h
        .dispatcher
        .dispatch(
            "vault.replace_transaction",
            json!({ "network": "test-chain", "__capability": token }),
        )
        .await
        .expect_err("missing tx_hex must fail");
    assert_eq!(err.code, -32602);

    // Missing capability -> -32002.
    let err = h
        .dispatcher
        .dispatch(
            "vault.replace_transaction",
            json!({ "network": "test-chain", "tx_hex": hex::encode(b"tx") }),
        )
        .await
        .expect_err("missing capability must fail");
    assert_eq!(err.code, -32002);

    // Locked vault -> -32002.
    h.auth.lock();
    let err = h
        .dispatcher
        .dispatch(
            "vault.replace_transaction",
            json!({
                "network": "test-chain",
                "tx_hex": hex::encode(b"tx"),
                "__capability": token,
            }),
        )
        .await
        .expect_err("locked vault must fail");
    assert_eq!(err.code, -32002);

    // Uninitialized vault (no seed) -> -32000 (after the capability call is approved).
    let h2 = harness(true, false);
    let token2 = h2.token();
    let dispatcher = Arc::clone(&h2.dispatcher);
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch(
                "vault.replace_transaction",
                json!({
                    "network": "test-chain",
                    "tx_hex": hex::encode(b"tx"),
                    "__capability": token2,
                }),
            )
            .await
    });
    let pending = wait_for_one_pending(&h2.queue).await;
    assert_eq!(pending.origin, "ipc:capability");
    assert!(h2.queue.write().await.respond(&pending.id, true, None));
    let err = task
        .await
        .expect("dispatch task")
        .expect_err("missing seed must fail");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("Vault is not initialized"),
        "message: {}",
        err.message
    );
}
