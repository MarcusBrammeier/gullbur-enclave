//! value-moving handlers must require approval whenever the request is
//! authenticated with a capability token, even if the caller omits `origin`.
//! These tests pin `vault.send_transaction` and `vault.sign_transaction`
//! (token/replace/multisig capability-without-origin cases live beside their
//! handler suites).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use auth_core::AuthManager;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use vault_core::approval::{ApprovalQueue, ApprovalRequest, approval_digest};
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers::VaultDispatcher;
use wallet_plugin::{
    Account, Balance, FeeEstimate, NetworkSpec, PluginError, PluginMetadata, TxRecord, TxRequest,
    WalletPlugin,
};
use zeroize::Zeroizing;

const NETWORK: &str = "test-chain";
const FROM: &str = "0x1111111111111111111111111111111111111111";
const TO: &str = "0x2222222222222222222222222222222222222222";
const TXID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-approval-cap-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

struct StubPlugin {
    networks: Vec<NetworkSpec>,
    build_calls: AtomicU32,
    sign_calls: AtomicU32,
    finalize_calls: AtomicU32,
    last_request: Mutex<Option<TxRequest>>,
}

impl StubPlugin {
    fn new() -> Self {
        Self {
            networks: vec![NetworkSpec {
                id: NETWORK.into(),
                name: "Test Chain".into(),
                symbol: "TST".into(),
                decimals: 18,
                is_testnet: true,
            }],
            build_calls: AtomicU32::new(0),
            sign_calls: AtomicU32::new(0),
            finalize_calls: AtomicU32::new(0),
            last_request: Mutex::new(None),
        }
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
            description: "stub plugin for capability approval gates",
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

    async fn build_transaction(
        &self,
        request: &TxRequest,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        self.build_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_request.lock().expect("request lock") = Some(request.clone());
        Ok(b"unsigned-tx".to_vec())
    }

    async fn sign_transaction_with(
        &self,
        _tx: &[u8],
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        _account_index: u32,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        self.sign_calls.fetch_add(1, Ordering::SeqCst);
        Ok(b"signed-tx".to_vec())
    }

    async fn finalize_transaction(
        &self,
        _signed: &[u8],
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        self.finalize_calls.fetch_add(1, Ordering::SeqCst);
        Ok(b"final-tx".to_vec())
    }

    async fn broadcast_transaction(
        &self,
        _tx: &[u8],
        _network: &str,
    ) -> Result<String, PluginError> {
        Ok(TXID.to_string())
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
            unit: "gwei".into(),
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

fn harness() -> Harness {
    let stub = Arc::new(StubPlugin::new());
    let mut host = PluginHost::new_ephemeral();
    host.register(Arc::clone(&stub) as Arc<dyn WalletPlugin>);
    let plugin_host = Arc::new(RwLock::new(host));
    let seed: Arc<RwLock<Option<Zeroizing<Vec<u8>>>>> =
        Arc::new(RwLock::new(Some(Zeroizing::new(vec![0x11u8; 64]))));
    let mnemonic: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
    let initialized = Arc::new(AtomicBool::new(true));
    let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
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
async fn send_transaction_with_capability_without_origin_requires_approval() {
    let h = harness();
    let token = h.token();
    let digest_params = json!({
        "network": NETWORK,
        "from": FROM,
        "to": TO,
        "amount": "10",
        "fee_level": "medium",
    });
    let params = json!({
        "network": NETWORK,
        "from": FROM,
        "to": TO,
        "amount": "10",
        "fee_level": "medium",
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task =
        tokio::spawn(async move { dispatcher.dispatch("vault.send_transaction", params).await });

    // Capability-authenticated call with no `origin`: approval is mandatory
    // under the synthetic `ipc:capability` origin.
    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "ipc:capability");
    assert_eq!(pending.method, "vault.send_transaction");
    assert_eq!(pending.description, "Approve sending funds");
    assert_eq!(
        pending.summary.get("account_index").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        pending.summary.get("fee_level").map(String::as_str),
        Some("medium")
    );
    assert_eq!(pending.summary.get("from").map(String::as_str), Some(FROM));
    assert_eq!(pending.summary.get("to").map(String::as_str), Some(TO));
    assert_eq!(
        pending.digest,
        approval_digest("vault.send_transaction", &digest_params)
    );
    assert!(
        h.queue
            .write()
            .await
            .respond(&pending.id, false, Some("not now".into()))
    );
    let err = task
        .await
        .expect("dispatch task")
        .expect_err("denied send must fail");
    assert_eq!(err.code, -32001);
    assert!(err.message.contains("denied"), "message: {}", err.message);
    assert_eq!(h.stub.build_calls.load(Ordering::SeqCst), 0);
    assert_eq!(h.stub.sign_calls.load(Ordering::SeqCst), 0);
    assert!(h.stub.last_request.lock().expect("lock").is_none());

    // With approval the send proceeds end to end.
    let token = h.token();
    let params = json!({
        "network": NETWORK,
        "from": FROM,
        "to": TO,
        "amount": "10",
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task =
        tokio::spawn(async move { dispatcher.dispatch("vault.send_transaction", params).await });
    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "ipc:capability");
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let result = task
        .await
        .expect("dispatch task")
        .expect("approved send must succeed");
    assert_eq!(result["txid"], json!(TXID));
    assert_eq!(result["raw_tx_hex"], json!(hex::encode(b"final-tx")));
    assert_eq!(h.stub.build_calls.load(Ordering::SeqCst), 1);
    assert_eq!(h.stub.sign_calls.load(Ordering::SeqCst), 1);
    assert_eq!(h.stub.finalize_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn sign_transaction_with_capability_without_origin_requires_approval() {
    let h = harness();
    let token = h.token();
    let params = json!({
        "network": NETWORK,
        "tx_hex": "00",
        "key_id": "k",
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task =
        tokio::spawn(async move { dispatcher.dispatch("vault.sign_transaction", params).await });

    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "ipc:capability");
    assert_eq!(pending.method, "vault.sign_transaction");
    assert_eq!(
        pending.summary.get("tx_sha256").map(String::as_str),
        Some(hex::encode(Sha256::digest([0u8])).as_str())
    );
    assert_eq!(
        pending.summary.get("tx_hex").map(String::as_str),
        Some("00")
    );
    assert_eq!(
        pending.summary.get("account_index").map(String::as_str),
        Some("0")
    );
    assert!(
        pending
            .summary
            .get("risk")
            .is_some_and(|risk| risk.contains("raw transaction bytes")),
        "sign prompt must explain what is signed: {:?}",
        pending.summary
    );
    assert_eq!(
        pending.digest,
        approval_digest(
            "vault.sign_transaction",
            &json!({ "network": NETWORK, "tx_hex": "00", "key_id": "k" })
        )
    );
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let result: Value = task
        .await
        .expect("dispatch task")
        .expect("approved sign must succeed");
    assert_eq!(result["signed_tx_hex"], json!(hex::encode(b"signed-tx")));
    assert_eq!(h.stub.sign_calls.load(Ordering::SeqCst), 1);
}
