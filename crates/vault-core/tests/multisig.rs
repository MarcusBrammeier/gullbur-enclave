//! Tests for the BTC multisig vault IPC surface:
//! `vault.create_multisig`, `vault.build_multisig_spend`,
//! `vault.sign_multisig_psbt`, `vault.finalize_multisig_psbt`.
//!
//! Uses a stub plugin that implements the multisig trait methods, so the tests
//! pin the vault-side contract: watch-only account persistence with metadata,
//! spec recovery by address, PSBT hex passthrough, LocalSigner boundary,
//! approval gating for `origin` callers, auth levels and registry count.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use auth_core::{AuthManager, AuthStatus};
use crypto_core::signer_handle::{KeyPath, LocalSigner, SignerHandle};
use serde_json::json;
use tokio::sync::RwLock;
use vault_core::approval::{ApprovalQueue, ApprovalRequest, approval_digest};
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers::{AUTH_TABLE, AuthRule, VaultDispatcher};
use wallet_plugin::{
    Account, Balance, FeeEstimate, MultisigSpec, NetworkSpec, PluginError, PluginMetadata,
    TxRecord, WalletPlugin,
};
use zeroize::Zeroizing;

const NETWORK: &str = "bitcoin-regtest";
const DEST: &str = "bcrt1qdestination0000000000000000000000000000";
const SEED_BYTE: u8 = 0x11;

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-multisig-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

fn test_networks() -> Vec<NetworkSpec> {
    vec![NetworkSpec {
        id: NETWORK.into(),
        name: "Bitcoin Regtest".into(),
        symbol: "BTC".into(),
        decimals: 8,
        is_testnet: true,
    }]
}

/// Two deterministic 33-byte compressed-looking keys as hex strings. The stub
/// does not validate the curve point, only the byte shape does the handler.
fn multisig_pubkeys() -> (Vec<u8>, Vec<u8>) {
    (vec![0x02u8; 33], vec![0x03u8; 33])
}

fn multisig_pubkey_hex() -> Vec<String> {
    let (a, b) = multisig_pubkeys();
    vec![hex::encode(a), hex::encode(b)]
}

/// Expected witness script the stub derives: `OP_M <pk>... <pk> OP_N CHECKMULTISIG`.
fn expected_witness_script(m: u8, pubkeys: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted = pubkeys.to_vec();
    sorted.sort();
    let mut script = vec![0x50 + m];
    for key in &sorted {
        script.push(0x21);
        script.extend_from_slice(key);
    }
    script.push(0x50 + sorted.len() as u8);
    script.push(0xae);
    script
}

struct StubPlugin {
    networks: Vec<NetworkSpec>,
    supports_multisig: bool,
    create_calls: Mutex<Vec<(String, u8, Vec<Vec<u8>>)>>,
    build_calls: Mutex<Vec<(MultisigSpec, String, u64, u64, String)>>,
    sign_calls: Mutex<Vec<(Vec<u8>, u32, String, Vec<u8>)>>,
    finalize_calls: Mutex<Vec<Vec<u8>>>,
}

impl StubPlugin {
    fn new(supports_multisig: bool) -> Self {
        Self {
            networks: test_networks(),
            supports_multisig,
            create_calls: Mutex::new(Vec::new()),
            build_calls: Mutex::new(Vec::new()),
            sign_calls: Mutex::new(Vec::new()),
            finalize_calls: Mutex::new(Vec::new()),
        }
    }

    fn unsupported(&self) -> PluginError {
        PluginError::Unsupported("multisig is not supported for this chain".into())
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
            description: "stub plugin with multisig methods",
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

    async fn create_multisig(
        &self,
        network: &str,
        m: u8,
        pubkeys: Vec<Vec<u8>>,
    ) -> Result<MultisigSpec, PluginError> {
        if !self.supports_multisig {
            return Err(self.unsupported());
        }
        self.create_calls.lock().expect("create lock").push((
            network.to_string(),
            m,
            pubkeys.clone(),
        ));
        let mut sorted = pubkeys;
        sorted.sort();
        let n = u8::try_from(sorted.len())
            .map_err(|_| PluginError::Internal("too many keys".into()))?;
        let witness_script = expected_witness_script(m, &sorted);
        let address = format!("bcrt1qmultisig{m}of{n}-{}", hex::encode(&sorted[0]));
        Ok(MultisigSpec {
            m,
            n,
            pubkeys: sorted,
            witness_script,
            address,
            network: network.to_string(),
        })
    }

    async fn build_multisig_spend(
        &self,
        spec: &MultisigSpec,
        to: &str,
        amount: u64,
        fee: u64,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        if !self.supports_multisig {
            return Err(self.unsupported());
        }
        self.build_calls.lock().expect("build lock").push((
            spec.clone(),
            to.to_string(),
            amount,
            fee,
            network.to_string(),
        ));
        Ok(b"unsigned-psbt".to_vec())
    }

    async fn sign_multisig_psbt(
        &self,
        psbt: &[u8],
        signer: &dyn SignerHandle,
        key_index: u32,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        if !self.supports_multisig {
            return Err(self.unsupported());
        }
        let pubkey = signer
            .derive_public(&KeyPath::bip84(1, key_index))
            .await
            .map_err(|e| PluginError::Internal(format!("derive failed: {e}")))?;
        self.sign_calls.lock().expect("sign lock").push((
            psbt.to_vec(),
            key_index,
            network.to_string(),
            pubkey,
        ));
        let mut signed = psbt.to_vec();
        signed.extend_from_slice(b"-signed");
        Ok(signed)
    }

    async fn finalize_multisig_psbt(&self, psbt: &[u8]) -> Result<Vec<u8>, PluginError> {
        if !self.supports_multisig {
            return Err(self.unsupported());
        }
        self.finalize_calls
            .lock()
            .expect("finalize lock")
            .push(psbt.to_vec());
        Ok(b"final-tx".to_vec())
    }

    async fn broadcast_transaction(
        &self,
        _tx: &[u8],
        _network: &str,
    ) -> Result<String, PluginError> {
        Ok("dd".repeat(32))
    }

    async fn get_balance(
        &self,
        _account: &Account,
        _network: &str,
    ) -> Result<Balance, PluginError> {
        Ok(Balance {
            confirmed: "0".into(),
            unconfirmed: "0".into(),
            unit: "BTC".into(),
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

fn harness(supports_multisig: bool, seed_present: bool) -> Harness {
    let stub = Arc::new(StubPlugin::new(supports_multisig));
    let mut host = PluginHost::new_ephemeral();
    host.register(Arc::clone(&stub) as Arc<dyn WalletPlugin>);
    let plugin_host = Arc::new(RwLock::new(host));
    let seed: Arc<RwLock<Option<Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(if seed_present {
        Some(Zeroizing::new(vec![SEED_BYTE; 64]))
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

/// Create a 2-of-2 multisig through the IPC handler and return
/// `(address, spec_json, account_json)`.
async fn create_two_of_two(
    h: &Harness,
    token: &str,
) -> (String, serde_json::Value, serde_json::Value) {
    let params = json!({
        "network": NETWORK,
        "m": 2,
        "pubkeys": multisig_pubkey_hex(),
        "label": "  Treasury  ",
        "__capability": token,
    });
    let result = h
        .dispatcher
        .dispatch("vault.create_multisig", params)
        .await
        .expect("create_multisig");
    let address = result["account"]["address"]
        .as_str()
        .expect("account address")
        .to_string();
    (address, result["spec"].clone(), result["account"].clone())
}

#[tokio::test]
async fn create_multisig_stores_watch_only_account_with_metadata_and_status_lists_it() {
    let h = harness(true, true);
    let token = h.token();
    let (address, spec, account) = create_two_of_two(&h, &token).await;
    let (pk_a, pk_b) = multisig_pubkeys();
    let script = expected_witness_script(2, &[pk_a.clone(), pk_b.clone()]);

    // Returned spec mirrors the plugin's canonicalized descriptor.
    assert_eq!(spec["m"], json!(2));
    assert_eq!(spec["n"], json!(2));
    assert_eq!(spec["address"], json!(address));
    assert_eq!(spec["network"], json!(NETWORK));
    assert_eq!(spec["pubkeys"], json!(vec![pk_a.clone(), pk_b.clone()]));
    assert_eq!(spec["witness_script"], json!(script));

    // Stored account is watch-only, labelled (trimmed) and carries hex metadata.
    assert_eq!(account["watch_only"], json!(true));
    assert_eq!(account["label"], json!("Treasury"));
    assert_eq!(account["network"], json!(NETWORK));
    assert_eq!(account["address"], json!(address));
    assert_eq!(
        account["id"],
        json!(format!("watch-only:{NETWORK}:{address}"))
    );
    assert_eq!(account["multisig"]["m"], json!(2));
    assert_eq!(account["multisig"]["n"], json!(2));
    assert_eq!(
        account["multisig"]["pubkeys"],
        json!(vec![hex::encode(&pk_a), hex::encode(&pk_b)])
    );
    assert_eq!(
        account["multisig"]["witness_script"],
        json!(hex::encode(&script))
    );

    // The plugin saw the original (unsorted) keys; canonicalization is its job.
    assert_eq!(
        h.stub.create_calls.lock().expect("create lock").as_slice(),
        &[(NETWORK.to_string(), 2, vec![pk_a.clone(), pk_b.clone()])]
    );

    // Host knows the address as watch-only and can recover the spec.
    {
        let host = h.plugin_host.read().await;
        assert!(host.is_watch_only_address(&address));
        assert_eq!(host.list_accounts().len(), 1);
        let recovered = host
            .multisig_spec_for(NETWORK, &address)
            .expect("spec recovered from stored metadata");
        assert_eq!(recovered.m, 2);
        assert_eq!(recovered.n, 2);
        assert_eq!(recovered.pubkeys, vec![pk_a.clone(), pk_b.clone()]);
        assert_eq!(recovered.witness_script, script);
        assert_eq!(recovered.address, address);
        assert_eq!(recovered.network, NETWORK);
    }

    // Duplicate address is rejected as invalid params (-32602).
    let dup_err = h
        .dispatcher
        .dispatch(
            "vault.create_multisig",
            json!({
                "network": NETWORK,
                "m": 2,
                "pubkeys": multisig_pubkey_hex(),
                "__capability": token,
            }),
        )
        .await
        .expect_err("duplicate multisig must be rejected");
    assert_eq!(dup_err.code, -32602);
    assert!(
        dup_err.message.contains("already exists"),
        "message: {}",
        dup_err.message
    );

    // vault.status while locked exposes only the minimal envelope (no account
    // metadata); the rich listing appears after unlock.
    h.auth.lock();
    let status = h
        .dispatcher
        .dispatch("vault.status", json!({}))
        .await
        .expect("status");
    assert_eq!(status["locked"], json!(true));
    assert!(status.get("accounts").is_none());

    h.auth.try_biometric().expect("biometric unlock");
    let status = h
        .dispatcher
        .dispatch("vault.status", json!({}))
        .await
        .expect("status after unlock");
    let accounts = status["accounts"].as_array().expect("accounts array");
    assert_eq!(accounts.len(), 1);
    let listed = &accounts[0];
    assert_eq!(listed["address"], json!(address));
    assert_eq!(listed["watch_only"], json!(true));
    assert_eq!(listed["multisig"]["m"], json!(2));
    assert_eq!(listed["multisig"]["n"], json!(2));
    assert_eq!(
        listed["multisig"]["pubkeys"],
        json!(vec![hex::encode(pk_a), hex::encode(pk_b)])
    );
}

#[tokio::test]
async fn create_multisig_validates_params_and_reports_unsupported_plugins() {
    let h = harness(true, true);
    let token = h.token();
    let pks = multisig_pubkey_hex();

    for (params, label) in [
        (
            json!({ "network": NETWORK, "m": 0, "pubkeys": pks, "__capability": token }),
            "m=0",
        ),
        (
            json!({ "network": NETWORK, "m": 3, "pubkeys": pks, "__capability": token }),
            "m>n",
        ),
        (
            json!({ "network": NETWORK, "m": 1, "pubkeys": [], "__capability": token }),
            "empty pubkeys",
        ),
        (
            json!({ "network": NETWORK, "m": 1, "pubkeys": ["zz"], "__capability": token }),
            "bad hex",
        ),
        (
            json!({
                "network": NETWORK,
                "m": 1,
                "pubkeys": [hex::encode([1u8; 32])],
                "__capability": token
            }),
            "32-byte key",
        ),
        (
            json!({ "network": NETWORK, "m": 1, "__capability": token }),
            "missing pubkeys",
        ),
        (
            json!({ "network": NETWORK, "pubkeys": pks, "__capability": token }),
            "missing m",
        ),
    ] {
        let err = h
            .dispatcher
            .dispatch("vault.create_multisig", params)
            .await
            .expect_err("invalid create_multisig params must fail");
        assert_eq!(err.code, -32602, "{label}: {}", err.message);
    }

    assert!(
        h.stub.create_calls.lock().expect("create lock").is_empty(),
        "param validation must happen before the plugin is called"
    );

    let h2 = harness(false, true);
    let token2 = h2.token();
    let err = h2
        .dispatcher
        .dispatch(
            "vault.create_multisig",
            json!({
                "network": NETWORK,
                "m": 1,
                "pubkeys": [hex::encode([2u8; 33])],
                "__capability": token2,
            }),
        )
        .await
        .expect_err("unsupported plugin must fail");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("multisig is not supported"),
        "message: {}",
        err.message
    );
}

#[tokio::test]
async fn build_multisig_spend_recovers_spec_from_address_and_rejects_unknown() {
    let h = harness(true, true);
    let token = h.token();
    let (address, _spec, _account) = create_two_of_two(&h, &token).await;

    let built = h
        .dispatcher
        .dispatch(
            "vault.build_multisig_spend",
            json!({
                "network": NETWORK,
                "multisig_address": address,
                "to": DEST,
                "amount": 50_000u64,
                "fee": 1_000u64,
                "__capability": token,
            }),
        )
        .await
        .expect("build_multisig_spend");
    assert_eq!(built["psbt_hex"], json!(hex::encode(b"unsigned-psbt")));

    let (pk_a, pk_b) = multisig_pubkeys();
    let script = expected_witness_script(2, &[pk_a.clone(), pk_b.clone()]);
    let calls = h.stub.build_calls.lock().expect("build lock").clone();
    assert_eq!(calls.len(), 1);
    let (spec, to, amount, fee, network) = &calls[0];
    assert_eq!(spec.m, 2);
    assert_eq!(spec.n, 2);
    assert_eq!(spec.pubkeys, vec![pk_a, pk_b.clone()]);
    assert_eq!(spec.witness_script, script);
    assert_eq!(spec.address, address);
    assert_eq!(spec.network, NETWORK);
    assert_eq!(to, DEST);
    assert_eq!(*amount, 50_000);
    assert_eq!(*fee, 1_000);
    assert_eq!(network, NETWORK);

    // Amount/fee also parse from integer strings.
    let built_str = h
        .dispatcher
        .dispatch(
            "vault.build_multisig_spend",
            json!({
                "network": NETWORK,
                "multisig_address": address,
                "to": DEST,
                "amount": "60000",
                "fee": "1500",
                "__capability": token,
            }),
        )
        .await
        .expect("build_multisig_spend with string amounts");
    assert_eq!(built_str["psbt_hex"], json!(hex::encode(b"unsigned-psbt")));
    let calls = h.stub.build_calls.lock().expect("build lock").clone();
    assert_eq!(calls[1].2, 60_000);
    assert_eq!(calls[1].3, 1_500);

    // Unknown address -> -32602; the plugin is not called.
    let before = h.stub.build_calls.lock().expect("build lock").len();
    let err = h
        .dispatcher
        .dispatch(
            "vault.build_multisig_spend",
            json!({
                "network": NETWORK,
                "multisig_address": "bcrt1qunknown",
                "to": DEST,
                "amount": 50_000u64,
                "fee": 1_000u64,
                "__capability": token,
            }),
        )
        .await
        .expect_err("unknown multisig address must fail");
    assert_eq!(err.code, -32602);
    assert!(
        err.message.contains("unknown multisig account"),
        "message: {}",
        err.message
    );
    assert_eq!(h.stub.build_calls.lock().expect("build lock").len(), before);

    // A plain watch-only account has no multisig metadata: also -32602.
    {
        let host = h.plugin_host.write().await;
        host.add_watch_only_account(NETWORK, "bcrt1qplainwatch", None)
            .await
            .expect("add plain watch-only");
    }
    let err = h
        .dispatcher
        .dispatch(
            "vault.build_multisig_spend",
            json!({
                "network": NETWORK,
                "multisig_address": "bcrt1qplainwatch",
                "to": DEST,
                "amount": 50_000u64,
                "fee": 1_000u64,
                "__capability": token,
            }),
        )
        .await
        .expect_err("non-multisig watch-only account must fail");
    assert_eq!(err.code, -32602);

    // Missing/zero amount and fee -> -32602.
    for (params, label) in [
        (
            json!({
                "network": NETWORK, "multisig_address": address, "to": DEST,
                "fee": 1_000u64, "__capability": token
            }),
            "missing amount",
        ),
        (
            json!({
                "network": NETWORK, "multisig_address": address, "to": DEST,
                "amount": 0u64, "fee": 1_000u64, "__capability": token
            }),
            "zero amount",
        ),
        (
            json!({
                "network": NETWORK, "multisig_address": address, "to": DEST,
                "amount": 50_000u64, "fee": 0u64, "__capability": token
            }),
            "zero fee",
        ),
        (
            json!({
                "network": NETWORK, "multisig_address": address,
                "amount": "1.5", "fee": 1_000u64, "__capability": token
            }),
            "missing to / float amount",
        ),
    ] {
        let err = h
            .dispatcher
            .dispatch("vault.build_multisig_spend", params)
            .await
            .expect_err("bad build params must fail");
        assert_eq!(err.code, -32602, "{label}: {}", err.message);
    }
}

#[tokio::test]
async fn sign_multisig_psbt_passes_account_index_and_local_signer() {
    let h = harness(true, true);
    let token = h.token();
    let psbt = hex::encode(b"partial-psbt");

    // Default account_index is 0. A capability-authenticated call with no
    // origin is still approval-gated under `ipc:capability`.
    let params = json!({
        "network": NETWORK,
        "psbt_hex": psbt.clone(),
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch("vault.sign_multisig_psbt", params)
            .await
    });
    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "ipc:capability");
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let signed = task
        .await
        .expect("dispatch task")
        .expect("sign_multisig_psbt");
    assert_eq!(
        signed["psbt_hex"],
        json!(hex::encode(b"partial-psbt-signed"))
    );

    // Explicit account_index 1 selects key index 1.
    let token = h.token();
    let params = json!({
        "network": NETWORK,
        "psbt_hex": psbt.clone(),
        "account_index": 1,
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch("vault.sign_multisig_psbt", params)
            .await
    });
    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "ipc:capability");
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let signed_one = task
        .await
        .expect("dispatch task")
        .expect("sign_multisig_psbt key 1");
    assert_eq!(
        signed_one["psbt_hex"],
        json!(hex::encode(b"partial-psbt-signed"))
    );

    let expected_signer = LocalSigner::new(vec![SEED_BYTE; 64]);
    let expected_pk0 = expected_signer
        .derive_public(&KeyPath::bip84(1, 0))
        .await
        .expect("derive expected key 0");
    let expected_pk1 = expected_signer
        .derive_public(&KeyPath::bip84(1, 1))
        .await
        .expect("derive expected key 1");

    let calls = h.stub.sign_calls.lock().expect("sign lock").clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, b"partial-psbt".to_vec());
    assert_eq!(calls[0].1, 0);
    assert_eq!(calls[0].2, NETWORK);
    assert_eq!(
        calls[0].3, expected_pk0,
        "signer must be the LocalSigner for the stored seed"
    );
    assert_eq!(calls[1].1, 1);
    assert_eq!(calls[1].3, expected_pk1);

    // Invalid hex -> -32000; missing field -> -32602.
    let err = h
        .dispatcher
        .dispatch(
            "vault.sign_multisig_psbt",
            json!({ "network": NETWORK, "psbt_hex": "zz", "__capability": token }),
        )
        .await
        .expect_err("bad psbt_hex must fail");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("Invalid psbt_hex"),
        "message: {}",
        err.message
    );
    let err = h
        .dispatcher
        .dispatch(
            "vault.sign_multisig_psbt",
            json!({ "network": NETWORK, "__capability": token }),
        )
        .await
        .expect_err("missing psbt_hex must fail");
    assert_eq!(err.code, -32602);

    // Uninitialized vault (no seed) -> -32000 before signing.
    let h2 = harness(true, false);
    let token2 = h2.token();
    let err = h2
        .dispatcher
        .dispatch(
            "vault.sign_multisig_psbt",
            json!({ "network": NETWORK, "psbt_hex": psbt, "__capability": token2 }),
        )
        .await
        .expect_err("no seed must fail");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("Vault is not initialized"),
        "message: {}",
        err.message
    );
}

#[tokio::test]
async fn sign_multisig_psbt_with_origin_waits_for_approval() {
    let h = harness(true, true);
    let token = h.token();
    let psbt = hex::encode(b"partial-psbt");

    // Capability-authenticated call with no origin must queue approval.
    let params = json!({
        "network": NETWORK,
        "psbt_hex": psbt.clone(),
        "account_index": 1,
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch("vault.sign_multisig_psbt", params)
            .await
    });
    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "ipc:capability");
    assert_eq!(pending.method, "vault.sign_multisig_psbt");
    assert_eq!(
        pending.digest,
        approval_digest(
            "vault.sign_multisig_psbt",
            &json!({
                "network": NETWORK,
                "psbt_hex": psbt.clone(),
                "account_index": 1,
            })
        )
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
        .expect_err("denied capability signing must fail");
    assert_eq!(err.code, -32001);
    assert!(err.message.contains("denied"), "message: {}", err.message);
    assert!(h.stub.sign_calls.lock().expect("sign lock").is_empty());

    // Denial: nothing is signed.
    let token = h.token();
    let params = json!({
        "network": NETWORK,
        "psbt_hex": psbt,
        "account_index": 1,
        "origin": "https://dapp.example",
        "__capability": token,
    });
    let digest_params = json!({
        "network": NETWORK,
        "psbt_hex": psbt,
        "account_index": 1,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch("vault.sign_multisig_psbt", params)
            .await
    });
    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, "https://dapp.example");
    assert_eq!(pending.method, "vault.sign_multisig_psbt");
    assert_eq!(
        pending.description,
        "Confirm multisig signing in Gullbúr Enclave"
    );
    assert_eq!(
        pending.summary.get("network").map(String::as_str),
        Some(NETWORK)
    );
    assert_eq!(
        pending.summary.get("method").map(String::as_str),
        Some("vault.sign_multisig_psbt")
    );
    assert_eq!(
        pending.summary.get("key_index").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        pending.digest,
        approval_digest("vault.sign_multisig_psbt", &digest_params)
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
        .expect_err("denied signing must fail");
    assert_eq!(err.code, -32001);
    assert!(err.message.contains("denied"), "message: {}", err.message);
    assert!(h.stub.sign_calls.lock().expect("sign lock").is_empty());

    // Approval: signing proceeds.
    let token = h.token();
    let params = json!({
        "network": NETWORK,
        "psbt_hex": psbt,
        "account_index": 1,
        "origin": "https://dapp.example",
        "__capability": token,
    });
    let dispatcher = Arc::clone(&h.dispatcher);
    let task = tokio::spawn(async move {
        dispatcher
            .dispatch("vault.sign_multisig_psbt", params)
            .await
    });
    let pending = wait_for_one_pending(&h.queue).await;
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let result = task
        .await
        .expect("dispatch task")
        .expect("approved signing must succeed");
    assert_eq!(
        result["psbt_hex"],
        json!(hex::encode(b"partial-psbt-signed"))
    );
    assert_eq!(h.stub.sign_calls.lock().expect("sign lock").len(), 1);
}

#[tokio::test]
async fn finalize_multisig_psbt_is_open_and_returns_tx_hex() {
    let h = harness(true, true);
    let token = h.token();

    // Lock the vault: finalize is pure and must still answer without a token.
    h.auth.lock();
    let finalized = h
        .dispatcher
        .dispatch(
            "vault.finalize_multisig_psbt",
            json!({ "network": NETWORK, "psbt_hex": hex::encode(b"multi-signed-psbt") }),
        )
        .await
        .expect("finalize_multisig_psbt while locked");
    assert_eq!(finalized["tx_hex"], json!(hex::encode(b"final-tx")));
    assert_eq!(
        h.stub
            .finalize_calls
            .lock()
            .expect("finalize lock")
            .as_slice(),
        &[b"multi-signed-psbt".to_vec()]
    );

    // Invalid hex -> -32000; missing field -> -32602 (params validated before auth).
    let err = h
        .dispatcher
        .dispatch(
            "vault.finalize_multisig_psbt",
            json!({ "network": NETWORK, "psbt_hex": "zz", "__capability": token }),
        )
        .await
        .expect_err("bad psbt_hex must fail");
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("Invalid psbt_hex"),
        "message: {}",
        err.message
    );
    let err = h
        .dispatcher
        .dispatch(
            "vault.finalize_multisig_psbt",
            json!({ "network": NETWORK }),
        )
        .await
        .expect_err("missing psbt_hex must fail");
    assert_eq!(err.code, -32602);
}

#[tokio::test]
async fn locked_vault_rejects_protected_multisig_methods() {
    let h = harness(true, true);
    let token = h.token();
    let (address, _spec, _account) = create_two_of_two(&h, &token).await;
    h.auth.lock();

    for (method, params) in [
        (
            "vault.create_multisig",
            json!({ "network": NETWORK, "m": 1, "pubkeys": [hex::encode([2u8; 33])] }),
        ),
        (
            "vault.build_multisig_spend",
            json!({
                "network": NETWORK,
                "multisig_address": address,
                "to": DEST,
                "amount": 50_000u64,
                "fee": 1_000u64,
            }),
        ),
        (
            "vault.sign_multisig_psbt",
            json!({ "network": NETWORK, "psbt_hex": hex::encode(b"psbt") }),
        ),
    ] {
        let err = h
            .dispatcher
            .dispatch(method, params)
            .await
            .expect_err("locked vault must reject");
        assert_eq!(err.code, -32002, "{method}: {}", err.message);
        assert_eq!(
            err.data
                .as_ref()
                .and_then(|d| d.get("required_level"))
                .and_then(|v| v.as_str()),
            Some("biometric_unlocked"),
            "{method} must report required_level"
        );
    }
}

#[test]
fn auth_table_has_all_four_multisig_methods_and_43_entries() {
    assert_eq!(
        AUTH_TABLE.len(),
        43,
        "AUTH_TABLE count after fiat price display wiring"
    );
    for method in [
        "vault.create_multisig",
        "vault.build_multisig_spend",
        "vault.sign_multisig_psbt",
    ] {
        let rule = AUTH_TABLE
            .iter()
            .find(|(name, _)| *name == method)
            .map(|(_, rule)| *rule);
        assert_eq!(
            rule,
            Some(AuthRule::Requires(AuthStatus::BiometricUnlocked)),
            "{method} must require BiometricUnlocked"
        );
    }
    let finalize_rule = AUTH_TABLE
        .iter()
        .find(|(name, _)| *name == "vault.finalize_multisig_psbt")
        .map(|(_, rule)| *rule);
    assert_eq!(
        finalize_rule,
        Some(AuthRule::Open),
        "vault.finalize_multisig_psbt must be Open"
    );
}
