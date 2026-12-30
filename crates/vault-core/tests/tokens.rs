//! Tests for the ERC-20 token IPC surface:
//! `vault.token_metadata`, `vault.token_balance`, `vault.send_token` and
//! `vault.eth_call`.
//!
//! Covers handler wiring, parameter validation, approval prompt/denial/digest,
//! the build → sign → finalize → broadcast chain, unsupported-plugin errors and
//! the watch-only send refusal.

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
    Account, Balance, FeeEstimate, NetworkSpec, PluginError, PluginMetadata, TokenMetadata,
    TxRecord, WalletPlugin,
};
use zeroize::Zeroizing;

const TOKEN: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const FROM: &str = "0x1111111111111111111111111111111111111111";
const TO: &str = "0x2222222222222222222222222222222222222222";
const OWNER: &str = "0x3333333333333333333333333333333333333333";
const WATCH_ONLY: &str = "0x4444444444444444444444444444444444444444";

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-tokens-{tag}-{}-{nanos}-{seq}",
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
        decimals: 18,
        is_testnet: true,
    }]
}

struct StubPlugin {
    networks: Vec<NetworkSpec>,
    supports_tokens: bool,
    metadata_calls: Mutex<Vec<(String, String)>>,
    balance_calls: Mutex<Vec<(String, String, String)>>,
    build_calls: Mutex<Vec<(String, String, String, String, String)>>,
    sign_calls: Mutex<Vec<(Vec<u8>, u32, String)>>,
    broadcast_calls: Mutex<Vec<Vec<u8>>>,
    eth_call_calls: Mutex<Vec<(String, String, String)>>,
}

impl StubPlugin {
    fn new(supports_tokens: bool) -> Self {
        Self {
            networks: test_networks(),
            supports_tokens,
            metadata_calls: Mutex::new(Vec::new()),
            balance_calls: Mutex::new(Vec::new()),
            build_calls: Mutex::new(Vec::new()),
            sign_calls: Mutex::new(Vec::new()),
            broadcast_calls: Mutex::new(Vec::new()),
            eth_call_calls: Mutex::new(Vec::new()),
        }
    }

    fn unsupported(&self) -> PluginError {
        PluginError::Unsupported("token transfers are not supported for this chain".into())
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
            description: "stub plugin with ERC-20 token methods",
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

    async fn token_metadata(
        &self,
        token: &str,
        network: &str,
    ) -> Result<TokenMetadata, PluginError> {
        if !self.supports_tokens {
            return Err(self.unsupported());
        }
        self.metadata_calls
            .lock()
            .expect("metadata lock")
            .push((token.to_string(), network.to_string()));
        Ok(TokenMetadata {
            name: "USD Coin".into(),
            symbol: "USDC".into(),
            decimals: 6,
            address: token.to_string(),
        })
    }

    async fn token_balance(
        &self,
        token: &str,
        owner: &str,
        network: &str,
    ) -> Result<String, PluginError> {
        if !self.supports_tokens {
            return Err(self.unsupported());
        }
        self.balance_calls.lock().expect("balance lock").push((
            token.to_string(),
            owner.to_string(),
            network.to_string(),
        ));
        Ok("42000000".into())
    }

    async fn build_token_transfer(
        &self,
        token: &str,
        from: &str,
        to: &str,
        amount: &str,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        if !self.supports_tokens {
            return Err(PluginError::Unsupported(
                "token transfers are not supported for this chain".into(),
            ));
        }
        self.build_calls.lock().expect("build lock").push((
            token.to_string(),
            from.to_string(),
            to.to_string(),
            amount.to_string(),
            network.to_string(),
        ));
        Ok(b"unsigned-token-tx".to_vec())
    }

    async fn eth_call(&self, to: &str, data: &str, network: &str) -> Result<String, PluginError> {
        if !self.supports_tokens {
            return Err(PluginError::Unsupported(
                "contract calls are not supported for this chain".into(),
            ));
        }
        self.eth_call_calls.lock().expect("eth_call lock").push((
            to.to_string(),
            data.to_string(),
            network.to_string(),
        ));
        Ok("0xdeadbeef".into())
    }

    async fn sign_transaction_with(
        &self,
        tx: &[u8],
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        account_index: u32,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        self.sign_calls.lock().expect("sign lock").push((
            tx.to_vec(),
            account_index,
            network.to_string(),
        ));
        let mut signed = b"sig:".to_vec();
        signed.extend_from_slice(tx);
        Ok(signed)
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
        Ok("cc".repeat(32))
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
    plugin_host: Arc<RwLock<PluginHost>>,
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

fn harness(supports_tokens: bool) -> Harness {
    let stub = Arc::new(StubPlugin::new(supports_tokens));
    let mut host = PluginHost::new_ephemeral();
    host.register(Arc::clone(&stub) as Arc<dyn WalletPlugin>);
    let plugin_host = Arc::new(RwLock::new(host));
    let seed: Arc<RwLock<Option<Zeroizing<Vec<u8>>>>> =
        Arc::new(RwLock::new(Some(Zeroizing::new(vec![0x11u8; 64]))));
    let mnemonic: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
    let initialized = Arc::new(AtomicBool::new(true));
    let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
    // `request_and_wait` cancels when the auth manager is Unauthenticated.
    auth.try_biometric().expect("unlock auth manager");
    let caps = Arc::new(CapabilityAuthority::new());
    let dir = temp_root("beta");
    let beta_gate = Arc::new(BetaGate::new(&dir));
    let dispatcher = Arc::new(VaultDispatcher::new(
        Arc::clone(&plugin_host),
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
        plugin_host,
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
async fn metadata_balance_and_eth_call_route_through_the_plugin() {
    let h = harness(true);

    // token_metadata is Open: answers without an unlock or capability token.
    let meta = h
        .dispatcher
        .dispatch(
            "vault.token_metadata",
            json!({ "network": "test-chain", "token": TOKEN }),
        )
        .await
        .expect("token_metadata");
    assert_eq!(meta["name"], json!("USD Coin"));
    assert_eq!(meta["symbol"], json!("USDC"));
    assert_eq!(meta["decimals"], json!(6));
    assert_eq!(meta["address"], json!(TOKEN));
    assert_eq!(
        h.stub
            .metadata_calls
            .lock()
            .expect("metadata lock")
            .as_slice(),
        &[(TOKEN.to_string(), "test-chain".to_string())]
    );

    // eth_call is Open and passes `data` through (defaulting to none).
    let result = h
        .dispatcher
        .dispatch(
            "vault.eth_call",
            json!({ "network": "test-chain", "to": TOKEN, "data": "0x1234" }),
        )
        .await
        .expect("eth_call");
    assert_eq!(result["result"], json!("0xdeadbeef"));
    assert_eq!(
        h.stub
            .eth_call_calls
            .lock()
            .expect("eth_call lock")
            .as_slice(),
        &[(
            TOKEN.to_string(),
            "0x1234".to_string(),
            "test-chain".to_string()
        )]
    );
    let no_data = h
        .dispatcher
        .dispatch(
            "vault.eth_call",
            json!({ "network": "test-chain", "to": TOKEN }),
        )
        .await
        .expect("eth_call without data");
    assert_eq!(no_data["result"], json!("0xdeadbeef"));
    assert_eq!(
        h.stub.eth_call_calls.lock().expect("eth_call lock")[1].1,
        ""
    );

    // token_balance mirrors get_balance: it requires an unlocked vault and a
    // per-call capability token.
    let token = h.token();
    let balance = h
        .dispatcher
        .dispatch(
            "vault.token_balance",
            json!({
                "network": "test-chain",
                "token": TOKEN,
                "owner": OWNER,
                "__capability": token,
            }),
        )
        .await
        .expect("token_balance");
    assert_eq!(balance["balance"], json!("42000000"));
    assert_eq!(
        h.stub
            .balance_calls
            .lock()
            .expect("balance lock")
            .as_slice(),
        &[(
            TOKEN.to_string(),
            OWNER.to_string(),
            "test-chain".to_string()
        )]
    );

    // Missing required params -> -32602.
    for method in [
        "vault.token_metadata",
        "vault.token_balance",
        "vault.eth_call",
    ] {
        let err = h
            .dispatcher
            .dispatch(
                method,
                json!({ "network": "test-chain", "__capability": token }),
            )
            .await
            .expect_err("missing params must be rejected");
        assert_eq!(err.code, -32602, "{method}: {}", err.message);
    }
}

#[tokio::test]
async fn send_token_with_capability_without_origin_requires_approval_and_proceeds() {
    let h = harness(true);
    let token = h.token();
    let digest_params = json!({
        "network": "test-chain",
        "token": TOKEN,
        "from": FROM,
        "to": TO,
        "amount": "1000000",
        "account_index": 2,
    });
    let params = json!({
        "network": "test-chain",
        "token": TOKEN,
        "from": FROM,
        "to": TO,
        "amount": "1000000",
        "account_index": 2,
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move { dispatcher.dispatch("vault.send_token", params).await });

    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "ipc:capability");
    assert_eq!(pending.method, "vault.send_token");
    assert_eq!(pending.description, "Approve sending tokens");
    assert_eq!(
        pending.digest,
        approval_digest("vault.send_token", &digest_params)
    );
    assert!(h.queue.write().await.respond(&pending.id, true, None));

    let result = task.await.expect("dispatch task").expect("send_token");
    assert_eq!(result["txid"], json!("cc".repeat(32)));
    assert_eq!(result["network"], json!("test-chain"));
    let raw_hex = result["raw_tx_hex"].as_str().expect("raw_tx_hex");
    assert_eq!(
        raw_hex,
        hex::encode(b"sig:unsigned-token-tx"),
        "final raw tx is the signed token transaction"
    );

    assert_eq!(
        h.stub.build_calls.lock().expect("build lock").as_slice(),
        &[(
            TOKEN.to_string(),
            FROM.to_string(),
            TO.to_string(),
            "1000000".to_string(),
            "test-chain".to_string()
        )]
    );
    assert_eq!(
        h.stub.sign_calls.lock().expect("sign lock").as_slice(),
        &[(b"unsigned-token-tx".to_vec(), 2, "test-chain".to_string())]
    );
    assert_eq!(
        h.stub
            .broadcast_calls
            .lock()
            .expect("broadcast lock")
            .as_slice(),
        &[b"sig:unsigned-token-tx".to_vec()]
    );
}

#[tokio::test]
async fn send_token_with_origin_waits_for_approval_and_denies_cleanly() {
    let h = harness(true);
    let token = h.token();
    let params = json!({
        "network": "test-chain",
        "token": TOKEN,
        "from": FROM,
        "to": TO,
        "amount": "2500000",
        "origin": "https://dapp.example",
        "__capability": token,
    });
    let digest_params = json!({
        "network": "test-chain",
        "token": TOKEN,
        "from": FROM,
        "to": TO,
        "amount": "2500000",
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move { dispatcher.dispatch("vault.send_token", params).await });

    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "https://dapp.example");
    assert_eq!(pending.method, "vault.send_token");
    assert_eq!(pending.description, "Approve sending tokens");
    for (key, value) in [
        ("network", "test-chain"),
        ("token", TOKEN),
        ("from", FROM),
        ("to", TO),
        ("amount", "2500000"),
        ("method", "vault.send_token"),
    ] {
        assert_eq!(
            pending.summary.get(key).map(String::as_str),
            Some(value),
            "summary field {key}"
        );
    }
    assert_eq!(
        pending.digest,
        approval_digest("vault.send_token", &digest_params),
        "approval digest must cover the token transfer request"
    );

    // Denial: nothing is built, signed or broadcast.
    assert!(
        h.queue
            .write()
            .await
            .respond(&pending.id, false, Some("not now".into()))
    );
    let err = task
        .await
        .expect("dispatch task")
        .expect_err("denied send_token must fail");
    assert_eq!(err.code, -32001);
    assert!(err.message.contains("denied"), "message: {}", err.message);
    assert!(h.stub.build_calls.lock().expect("build lock").is_empty());
    assert!(h.stub.sign_calls.lock().expect("sign lock").is_empty());
    assert!(
        h.stub
            .broadcast_calls
            .lock()
            .expect("broadcast lock")
            .is_empty()
    );

    // Approval: the transfer proceeds and returns the broadcast txid.
    let token = h.token();
    let params = json!({
        "network": "test-chain",
        "token": TOKEN,
        "from": FROM,
        "to": TO,
        "amount": "2500000",
        "origin": "https://dapp.example",
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move { dispatcher.dispatch("vault.send_token", params).await });
    let pending = wait_for_one_pending(&h.queue).await;
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let result = task
        .await
        .expect("dispatch task")
        .expect("approved send_token must succeed");
    assert_eq!(result["txid"], json!("cc".repeat(32)));
    assert_eq!(h.stub.build_calls.lock().expect("build lock").len(), 1);
    assert_eq!(
        h.stub.broadcast_calls.lock().expect("broadcast lock").len(),
        1
    );
}

#[tokio::test]
async fn send_token_validates_params_and_rejects_watch_only_and_unsupported() {
    let h = harness(true);
    let token = h.token();

    // Non-integer amount -> -32602 (floats never reach calldata).
    let err = h
        .dispatcher
        .dispatch(
            "vault.send_token",
            json!({
                "network": "test-chain",
                "token": TOKEN,
                "from": FROM,
                "to": TO,
                "amount": "1.5",
                "__capability": token,
            }),
        )
        .await
        .expect_err("float amount must be rejected");
    assert_eq!(err.code, -32602);

    // Zero amount -> -32602.
    let err = h
        .dispatcher
        .dispatch(
            "vault.send_token",
            json!({
                "network": "test-chain",
                "token": TOKEN,
                "from": FROM,
                "to": TO,
                "amount": "0",
                "__capability": token,
            }),
        )
        .await
        .expect_err("zero amount must be rejected");
    assert_eq!(err.code, -32602);

    // Missing required field -> -32602.
    let err = h
        .dispatcher
        .dispatch(
            "vault.send_token",
            json!({
                "network": "test-chain",
                "from": FROM,
                "to": TO,
                "amount": "1",
                "__capability": token,
            }),
        )
        .await
        .expect_err("missing token must be rejected");
    assert_eq!(err.code, -32602);

    // Watch-only sender is refused before any approval/build/broadcast.
    {
        let host = h.plugin_host.write().await;
        host.add_watch_only_account("test-chain", WATCH_ONLY, None)
            .await
            .expect("add watch-only account");
    }
    let err = h
        .dispatcher
        .dispatch(
            "vault.send_token",
            json!({
                "network": "test-chain",
                "token": TOKEN,
                "from": WATCH_ONLY,
                "to": TO,
                "amount": "1",
                "origin": "https://dapp.example",
                "__capability": token,
            }),
        )
        .await
        .expect_err("watch-only send must be refused");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("watch-only account cannot send"),
        "message: {}",
        err.message
    );
    assert!(h.queue.read().await.list_pending().is_empty());
    assert!(h.stub.build_calls.lock().expect("build lock").is_empty());

    // Unsupported plugin -> -32000 with the plugin's message. The call is
    // capability-authenticated so approval must be granted before the build
    // fails at the plugin.
    let h2 = harness(false);
    let token2 = h2.token();
    let dispatcher = Arc::clone(&h2.dispatcher);
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch(
                "vault.send_token",
                json!({
                    "network": "test-chain",
                    "token": TOKEN,
                    "from": FROM,
                    "to": TO,
                    "amount": "1",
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
        .expect_err("unsupported plugin must fail");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("token transfers are not supported"),
        "message: {}",
        err.message
    );

    let err = h2
        .dispatcher
        .dispatch(
            "vault.token_metadata",
            json!({ "network": "test-chain", "token": TOKEN }),
        )
        .await
        .expect_err("unsupported metadata must fail");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("token transfers are not supported"),
        "message: {}",
        err.message
    );
}
