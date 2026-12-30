//! Integration tests for pending-transaction tracking:
//! `vault.list_pending_transactions`, `vault.remove_pending_transaction`, and
//! best-effort recording on every broadcast path.
//!
//! Persistence is the `vault-store` encrypted `pending_txs` section
//! (`store.enc`, AES-256-GCM `GBAF` envelope, atomic write).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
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
use vault_core::store::{PendingTxEntry, PendingTxKind, PendingTxStatus, STORE_FILE};
use wallet_plugin::{
    Account, Balance, FeeEstimate, NetworkSpec, PluginError, PluginMetadata, TxRecord, TxStatus,
    WalletPlugin,
};
use zeroize::Zeroizing;

const FROM: &str = "0x1111111111111111111111111111111111111111";
const TO: &str = "0x2222222222222222222222222222222222222222";
const TOKEN: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-pending-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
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
    txid: Mutex<String>,
    broadcast_calls: Mutex<Vec<Vec<u8>>>,
    history: Mutex<Vec<TxRecord>>,
    history_fail: AtomicBool,
    history_calls: Mutex<Vec<(String, String, u32)>>,
}

impl StubPlugin {
    fn new() -> Self {
        Self {
            networks: test_networks(),
            txid: Mutex::new("cc".repeat(32)),
            broadcast_calls: Mutex::new(Vec::new()),
            history: Mutex::new(Vec::new()),
            history_fail: AtomicBool::new(false),
            history_calls: Mutex::new(Vec::new()),
        }
    }

    fn set_txid(&self, txid: &str) {
        *self.txid.lock().expect("txid lock") = txid.to_string();
    }

    fn set_history(&self, records: Vec<TxRecord>) {
        *self.history.lock().expect("history lock") = records;
    }

    fn set_history_fail(&self, fail: bool) {
        self.history_fail.store(fail, Ordering::SeqCst);
    }

    fn history_call_count(&self) -> usize {
        self.history_calls.lock().expect("history lock").len()
    }
}

fn record(txid: &str, status: TxStatus) -> TxRecord {
    TxRecord {
        txid: txid.to_string(),
        from_address: Some(FROM.to_string()),
        to_address: Some(TO.to_string()),
        amount: "1".to_string(),
        fee: None,
        block_height: None,
        timestamp: None,
        status,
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
            description: "stub plugin for pending tx tests",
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
        _request: &wallet_plugin::TxRequest,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        Ok(b"unsigned-tx".to_vec())
    }

    async fn build_token_transfer(
        &self,
        _token: &str,
        _from: &str,
        _to: &str,
        _amount: &str,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        Ok(b"unsigned-token-tx".to_vec())
    }

    async fn sign_transaction_with(
        &self,
        tx: &[u8],
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        _account_index: u32,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        let mut signed = b"sig:".to_vec();
        signed.extend_from_slice(tx);
        Ok(signed)
    }

    async fn bump_fee(
        &self,
        _tx: &[u8],
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        _account_index: u32,
        _network: &str,
        _new_fee_rate: Option<f64>,
    ) -> Result<Vec<u8>, PluginError> {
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
        Ok(self.txid.lock().expect("txid lock").clone())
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
        account: &Account,
        network: &str,
        limit: u32,
    ) -> Result<Vec<TxRecord>, PluginError> {
        self.history_calls.lock().expect("history lock").push((
            account.address.clone(),
            network.to_string(),
            limit,
        ));
        if self.history_fail.load(Ordering::SeqCst) {
            return Err(PluginError::NetworkError("history unavailable".into()));
        }
        Ok(self.history.lock().expect("history lock").clone())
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

struct Fixture {
    handler: MessageHandler,
    auth: Arc<AuthManager>,
    caps: Arc<CapabilityAuthority>,
    queue: Arc<RwLock<ApprovalQueue>>,
    stub: Arc<StubPlugin>,
    dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture_in(dir: PathBuf, tag: &str) -> Fixture {
    let stub = Arc::new(StubPlugin::new());
    let mut host = PluginHost::new_ephemeral();
    host.register(Arc::clone(&stub) as Arc<dyn WalletPlugin>);
    let plugin_host = Arc::new(RwLock::new(host));
    let seed: Arc<RwLock<Option<Zeroizing<Vec<u8>>>>> =
        Arc::new(RwLock::new(Some(Zeroizing::new(vec![0x11u8; 64]))));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(true));
    let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
    let caps = Arc::new(CapabilityAuthority::new());

    let mut handler = MessageHandler::new();
    ipc_handlers::register_vault_handlers_with_persistence(
        &mut handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        Arc::clone(&queue),
        Arc::clone(&auth),
        Arc::clone(&caps),
        Arc::new(BetaGate::new(&dir)),
        SeedPersistence::for_data_dir(&dir),
    );

    let _ = tag;
    Fixture {
        handler,
        auth,
        caps,
        queue,
        stub,
        dir,
    }
}

fn fixture(tag: &str) -> Fixture {
    fixture_in(temp_root(tag), tag)
}

fn unlock(f: &Fixture) -> String {
    f.auth
        .try_biometric()
        .expect("test invariant: biometric unlock");
    f.caps.issue(AuthStatus::BiometricUnlocked)
}

async fn dispatch(f: &Fixture, method: &str, params: Value) -> DispatchResult {
    f.handler
        .dispatch(JsonRpcRequest::new(method, Some(params), 1))
        .await
}

async fn dispatch_ok(f: &Fixture, method: &str, params: Value, context: &str) -> Value {
    match dispatch(f, method, params).await {
        DispatchResult::Success(response) => response.result,
        DispatchResult::Error(error) => panic!("{context}: expected success, got {error:?}"),
    }
}

async fn dispatch_err(f: &Fixture, method: &str, params: Value, context: &str) -> RpcError {
    match dispatch(f, method, params).await {
        DispatchResult::Error(error) => error.error,
        DispatchResult::Success(value) => {
            panic!("{context}: expected error, got success: {value:?}")
        }
    }
}

/// Spawn a task that approves the next queued approval request (capability-
/// authenticated send handlers are approval-gated).
fn spawn_approver(queue: Arc<RwLock<ApprovalQueue>>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for _ in 0..800 {
            let pending = queue.read().await.list_pending();
            if let Some(request) = pending.first() {
                queue.write().await.respond(&request.id, true, None);
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("approval request was never queued");
    })
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn entry_by_txid<'a>(entries: &'a [Value], txid: &str) -> &'a Value {
    entries
        .iter()
        .find(|entry| entry["txid"] == json!(txid))
        .unwrap_or_else(|| panic!("missing pending entry {txid} in {entries:?}"))
}

async fn list_entries(f: &Fixture, token: &str) -> Vec<Value> {
    let listed = dispatch_ok(
        f,
        "vault.list_pending_transactions",
        json!({ "__capability": token }),
        "list pending",
    )
    .await;
    listed["entries"].as_array().expect("entries array").clone()
}

#[tokio::test]
async fn broadcast_paths_record_pending_entries_persist_and_stay_encrypted() {
    let f = fixture("record");
    let token = unlock(&f);

    // 1) raw broadcast_transaction with optional owner metadata.
    let tx_raw = "aa".repeat(32);
    f.stub.set_txid(&tx_raw);
    let approver = spawn_approver(Arc::clone(&f.queue));
    let raw = dispatch_ok(
        &f,
        "vault.broadcast_transaction",
        json!({
            "network": "test-chain",
            "signed_tx_hex": hex::encode(b"raw-tx"),
            "from": FROM,
            "amount": "500",
            "__capability": &token
        }),
        "broadcast raw",
    )
    .await;
    approver.await.expect("approver task");
    assert_eq!(raw["txid"], json!(tx_raw));

    // 2) send_transaction (approval-gated with capability auth).
    let tx_send = "bb".repeat(32);
    f.stub.set_txid(&tx_send);
    let approver = spawn_approver(Arc::clone(&f.queue));
    let sent = dispatch_ok(
        &f,
        "vault.send_transaction",
        json!({
            "network": "test-chain",
            "from": FROM,
            "to": TO,
            "amount": "7000",
            "fee_level": "medium",
            "__capability": &token
        }),
        "send_transaction",
    )
    .await;
    approver.await.expect("approver task");
    assert_eq!(sent["txid"], json!(tx_send));

    // 3) send_token (approval-gated).
    let tx_token = "cc".repeat(32);
    f.stub.set_txid(&tx_token);
    let approver = spawn_approver(Arc::clone(&f.queue));
    let token_sent = dispatch_ok(
        &f,
        "vault.send_token",
        json!({
            "network": "test-chain",
            "token": TOKEN,
            "from": FROM,
            "to": TO,
            "amount": "1234",
            "__capability": &token
        }),
        "send_token",
    )
    .await;
    approver.await.expect("approver task");
    assert_eq!(token_sent["txid"], json!(tx_token));

    // 4) replace_transaction with broadcast: true (approval-gated).
    let tx_replace = "dd".repeat(32);
    f.stub.set_txid(&tx_replace);
    let approver = spawn_approver(Arc::clone(&f.queue));
    let replaced = dispatch_ok(
        &f,
        "vault.replace_transaction",
        json!({
            "network": "test-chain",
            "tx_hex": hex::encode(b"original-tx"),
            "fee_rate": 2.5,
            "broadcast": true,
            "from": FROM,
            "__capability": &token
        }),
        "replace_transaction broadcast",
    )
    .await;
    approver.await.expect("approver task");
    assert_eq!(replaced["txid"], json!(tx_replace));
    assert_eq!(replaced["broadcasted"], json!(true));

    // 5) multisig finalize → broadcast goes through broadcast_transaction; a
    // caller may tag it with kind=multisig (or a stored multisig owner address).
    let tx_multisig = "ee".repeat(32);
    f.stub.set_txid(&tx_multisig);
    let approver = spawn_approver(Arc::clone(&f.queue));
    let ms = dispatch_ok(
        &f,
        "vault.broadcast_transaction",
        json!({
            "network": "test-chain",
            "signed_tx_hex": hex::encode(b"multisig-raw-tx"),
            "from": FROM,
            "kind": "multisig",
            "__capability": &token
        }),
        "broadcast multisig",
    )
    .await;
    approver.await.expect("approver task");
    assert_eq!(ms["txid"], json!(tx_multisig));

    // Recorded rows cover every path with the expected metadata.
    let entries = list_entries(&f, &token).await;
    assert_eq!(
        entries.len(),
        5,
        "one entry per broadcast path: {entries:?}"
    );
    let raw_entry = entry_by_txid(&entries, &tx_raw);
    assert_eq!(raw_entry["kind"], json!("native"));
    assert_eq!(raw_entry["address"], json!(FROM));
    assert_eq!(raw_entry["amount"], json!("500"));
    assert_eq!(raw_entry["status"], json!("pending"));
    assert!(raw_entry["created_at"].as_u64().is_some_and(|t| t > 0));
    assert!(
        raw_entry["last_checked"].as_u64().is_some(),
        "reconciliation attempt must set last_checked: {raw_entry}"
    );

    let send_entry = entry_by_txid(&entries, &tx_send);
    assert_eq!(send_entry["kind"], json!("native"));
    assert_eq!(send_entry["address"], json!(FROM));
    assert_eq!(send_entry["amount"], json!("7000"));

    let token_entry = entry_by_txid(&entries, &tx_token);
    assert_eq!(token_entry["kind"], json!("token"));
    assert_eq!(token_entry["address"], json!(FROM));
    assert_eq!(token_entry["amount"], json!("1234"));
    assert_eq!(token_entry["asset"], json!(TOKEN));

    let replace_entry = entry_by_txid(&entries, &tx_replace);
    assert_eq!(replace_entry["kind"], json!("replace"));
    assert_eq!(replace_entry["address"], json!(FROM));

    let multisig_entry = entry_by_txid(&entries, &tx_multisig);
    assert_eq!(multisig_entry["kind"], json!("multisig"));
    assert_eq!(multisig_entry["address"], json!(FROM));

    // Newest-first sort: created_at is non-increasing.
    let times: Vec<u64> = entries
        .iter()
        .map(|entry| entry["created_at"].as_u64().expect("created_at"))
        .collect();
    assert!(times.windows(2).all(|pair| pair[0] >= pair[1]), "{times:?}");

    // Encrypted at rest: GBAF blob, no plaintext txid/address, no temp file.
    let store_path = f.dir.join(STORE_FILE);
    let raw_bytes = std::fs::read(&store_path).expect("store.enc written");
    assert!(raw_bytes.starts_with(b"GBAF"), "store must be encrypted");
    assert!(!contains_bytes(&raw_bytes, tx_raw.as_bytes()));
    assert!(!contains_bytes(&raw_bytes, FROM.as_bytes()));
    assert!(
        !f.dir.join(format!("{STORE_FILE}.tmp")).exists(),
        "atomic save must not leave a temp file"
    );

    // Direct store view decrypts the pending_txs section.
    let persistence = SeedPersistence::for_data_dir(&f.dir);
    let store = persistence.open_store_for_read().expect("open store");
    let stored = store.pending_txs().expect("pending_txs section");
    assert_eq!(stored.len(), 5);
    assert!(stored.iter().any(|entry| entry.txid == tx_token
        && entry.kind == PendingTxKind::Token
        && entry.status == PendingTxStatus::Pending));

    // Reload: a fresh handler on the same directory sees the persisted rows.
    let reloaded = fixture_in(f.dir.clone(), "reload");
    let token = unlock(&reloaded);
    let entries = list_entries(&reloaded, &token).await;
    assert_eq!(entries.len(), 5, "persisted entries survive reload");
    assert!(entries.iter().any(|entry| entry["txid"] == json!(tx_token)));
}

#[tokio::test]
async fn list_pending_reconciles_pending_to_confirmed_and_failed_to_dropped() {
    let f = fixture("reconcile");
    let token = unlock(&f);

    let txid = "aa".repeat(32);
    f.stub.set_txid(&txid);
    let approver = spawn_approver(Arc::clone(&f.queue));
    dispatch_ok(
        &f,
        "vault.broadcast_transaction",
        json!({
            "network": "test-chain",
            "signed_tx_hex": "00ff",
            "from": FROM,
            "__capability": &token
        }),
        "broadcast",
    )
    .await;
    approver.await.expect("approver task");

    // History does not yet contain the txid: stays pending, last_checked set.
    let entries = list_entries(&f, &token).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["status"], json!("pending"));
    let first_checked = entries[0]["last_checked"].as_u64().expect("last_checked");
    assert!(first_checked > 0);
    assert_eq!(f.stub.history_call_count(), 1);

    // History now shows the txid confirmed: entry flips to confirmed.
    f.stub.set_history(vec![record(
        &txid,
        TxStatus::Confirmed { confirmations: 3 },
    )]);
    let entries = list_entries(&f, &token).await;
    assert_eq!(
        entries.len(),
        1,
        "confirmed entry is kept for the TTL window"
    );
    assert_eq!(entries[0]["status"], json!("confirmed"));
    assert!(entries[0]["last_checked"].as_u64().is_some());
    assert_eq!(
        f.stub
            .history_calls
            .lock()
            .expect("history lock")
            .as_slice(),
        &[
            (FROM.to_string(), "test-chain".to_string(), 50),
            (FROM.to_string(), "test-chain".to_string(), 50),
        ],
        "history queried for the owner address with the configured page limit"
    );

    // Confirmed entries are not re-queried on the next poll.
    let calls_before = f.stub.history_call_count();
    let entries = list_entries(&f, &token).await;
    assert_eq!(entries[0]["status"], json!("confirmed"));
    assert_eq!(
        f.stub.history_call_count(),
        calls_before,
        "confirmed entries skip reconciliation"
    );

    // A second tx whose history row reports Failed becomes dropped.
    let txid2 = "bb".repeat(32);
    f.stub.set_txid(&txid2);
    let approver = spawn_approver(Arc::clone(&f.queue));
    dispatch_ok(
        &f,
        "vault.broadcast_transaction",
        json!({
            "network": "test-chain",
            "signed_tx_hex": "00aa",
            "from": FROM,
            "__capability": &token
        }),
        "broadcast second",
    )
    .await;
    approver.await.expect("approver task");
    f.stub.set_history(vec![
        record(&txid, TxStatus::Confirmed { confirmations: 3 }),
        record(
            &txid2,
            TxStatus::Failed {
                reason: "rejected".into(),
            },
        ),
    ]);
    let entries = list_entries(&f, &token).await;
    assert_eq!(entries.len(), 2);
    assert_eq!(entry_by_txid(&entries, &txid2)["status"], json!("dropped"));

    // Status changes are persisted in the encrypted store.
    let persistence = SeedPersistence::for_data_dir(&f.dir);
    let store = persistence.open_store_for_read().expect("open store");
    let stored = store.pending_txs().expect("pending_txs");
    let stored_first = stored
        .iter()
        .find(|entry| entry.txid == txid)
        .expect("stored first");
    assert_eq!(stored_first.status, PendingTxStatus::Confirmed);
    let stored_second = stored
        .iter()
        .find(|entry| entry.txid == txid2)
        .expect("stored second");
    assert_eq!(stored_second.status, PendingTxStatus::Dropped);
}

#[tokio::test]
async fn reconcile_errors_are_non_fatal_and_keep_entry_pending() {
    let f = fixture("reconcile-error");
    let token = unlock(&f);

    let txid = "aa".repeat(32);
    f.stub.set_txid(&txid);
    let approver = spawn_approver(Arc::clone(&f.queue));
    dispatch_ok(
        &f,
        "vault.broadcast_transaction",
        json!({
            "network": "test-chain",
            "signed_tx_hex": "00ff",
            "from": FROM,
            "__capability": &token
        }),
        "broadcast",
    )
    .await;
    approver.await.expect("approver task");
    f.stub.set_history_fail(true);

    let entries = list_entries(&f, &token).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["status"], json!("pending"));
    let checked = entries[0]["last_checked"].as_u64().expect("last_checked");
    assert!(
        checked > 0,
        "failed reconciliation still records last_checked"
    );
    assert_eq!(f.stub.history_call_count(), 1);

    // last_checked is persisted even on reconciliation failure.
    let persistence = SeedPersistence::for_data_dir(&f.dir);
    let store = persistence.open_store_for_read().expect("open store");
    let stored = store.pending_txs().expect("pending_txs");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].status, PendingTxStatus::Pending);
    assert_eq!(stored[0].last_checked, Some(checked));

    // A stored entry on an unknown network also stays pending (plugin error is
    // swallowed) and answers successfully.
    let mut store = persistence
        .open_store_for_write()
        .expect("open store write");
    store
        .add_pending_tx(PendingTxEntry {
            txid: "ff".repeat(32),
            network: "no-such-network".to_string(),
            address: FROM.to_string(),
            kind: PendingTxKind::Native,
            amount: None,
            asset: None,
            created_at: unix_seconds(),
            status: PendingTxStatus::Pending,
            last_checked: None,
        })
        .expect("seed unknown network entry");
    store.save().expect("save store");
    let entries = list_entries(&f, &token).await;
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entry_by_txid(&entries, &"ff".repeat(32))["status"],
        json!("pending")
    );
}

#[tokio::test]
async fn list_pending_prunes_entries_older_than_ttl() {
    let f = fixture("ttl");
    let token = unlock(&f);
    let now = unix_seconds();
    let expired_ts = now.saturating_sub(8 * 24 * 60 * 60);
    let boundary_ts = now.saturating_sub(7 * 24 * 60 * 60).saturating_add(60);
    let fresh_ts = now.saturating_sub(10);

    let make = |txid: &str, created_at: u64| PendingTxEntry {
        txid: txid.to_string(),
        network: "test-chain".to_string(),
        address: FROM.to_string(),
        kind: PendingTxKind::Native,
        amount: Some("1".to_string()),
        asset: None,
        created_at,
        status: PendingTxStatus::Pending,
        last_checked: None,
    };
    let expired = "aa".repeat(32);
    let boundary = "bb".repeat(32);
    let fresh = "cc".repeat(32);

    let persistence = SeedPersistence::for_data_dir(&f.dir);
    let mut store = persistence.open_store_for_write().expect("open write");
    store
        .add_pending_tx(make(&expired, expired_ts))
        .expect("seed expired");
    store
        .add_pending_tx(make(&boundary, boundary_ts))
        .expect("seed boundary");
    store
        .add_pending_tx(make(&fresh, fresh_ts))
        .expect("seed fresh");
    store.save().expect("save");

    let entries = list_entries(&f, &token).await;
    assert_eq!(entries.len(), 2, "expired entry pruned: {entries:?}");
    assert!(
        entries.iter().all(|entry| entry["txid"] != json!(expired)),
        "expired txid must not be returned"
    );
    // Newest first.
    assert_eq!(entries[0]["txid"], json!(fresh));
    assert_eq!(entries[1]["txid"], json!(boundary));

    // TTL cleanup persisted: expired entry is gone from the store.
    let store = persistence.open_store_for_read().expect("open read");
    let stored = store.pending_txs().expect("pending_txs");
    assert_eq!(stored.len(), 2);
    assert!(stored.iter().all(|entry| entry.txid != expired));
}

#[tokio::test]
async fn remove_pending_transaction_and_auth_levels() {
    let f = fixture("remove");

    // Locked vault: both methods require BiometricUnlocked.
    let list_err = dispatch_err(
        &f,
        "vault.list_pending_transactions",
        json!({}),
        "locked list pending",
    )
    .await;
    assert_eq!(list_err.code, -32002);
    assert_eq!(
        list_err
            .data
            .as_ref()
            .and_then(|data| data.get("required_level"))
            .and_then(Value::as_str),
        Some("biometric_unlocked")
    );

    let remove_err = dispatch_err(
        &f,
        "vault.remove_pending_transaction",
        json!({ "txid": "aa".repeat(32) }),
        "locked remove pending",
    )
    .await;
    assert_eq!(remove_err.code, -32002);

    let token = unlock(&f);

    // Unlocked but missing the per-call capability token is rejected too.
    let missing = dispatch_err(
        &f,
        "vault.list_pending_transactions",
        json!({}),
        "list without capability",
    )
    .await;
    assert_eq!(missing.code, -32002);
    assert_eq!(
        missing
            .data
            .as_ref()
            .and_then(|data| data.get("capability"))
            .and_then(Value::as_str),
        Some("missing")
    );

    let txid = "aa".repeat(32);
    f.stub.set_txid(&txid);
    let approver = spawn_approver(Arc::clone(&f.queue));
    dispatch_ok(
        &f,
        "vault.broadcast_transaction",
        json!({
            "network": "test-chain",
            "signed_tx_hex": "00ff",
            "from": FROM,
            "__capability": &token
        }),
        "broadcast",
    )
    .await;
    approver.await.expect("approver task");

    // Bad params → -32602.
    for params in [
        json!({ "__capability": &token }),
        json!({ "txid": "", "__capability": &token }),
        json!({ "txid": "   ", "__capability": &token }),
        json!({ "txid": 42, "__capability": &token }),
    ] {
        let err = dispatch_err(
            &f,
            "vault.remove_pending_transaction",
            params.clone(),
            &format!("invalid remove params {params}"),
        )
        .await;
        assert_eq!(err.code, -32602, "params {params}: {err:?}");
    }

    // Unknown txid → -32602.
    let unknown = dispatch_err(
        &f,
        "vault.remove_pending_transaction",
        json!({ "txid": "de".repeat(32), "__capability": &token }),
        "remove unknown",
    )
    .await;
    assert_eq!(unknown.code, -32602);
    assert!(
        unknown.message.contains("unknown pending transaction"),
        "message: {}",
        unknown.message
    );

    // Known txid removes from list and store.
    let removed = dispatch_ok(
        &f,
        "vault.remove_pending_transaction",
        json!({ "txid": txid, "__capability": &token }),
        "remove known",
    )
    .await;
    assert_eq!(removed, json!({ "success": true, "txid": txid }));
    assert!(list_entries(&f, &token).await.is_empty());

    let persistence = SeedPersistence::for_data_dir(&f.dir);
    let store = persistence.open_store_for_read().expect("open store");
    assert!(store.pending_txs().expect("pending_txs").is_empty());

    // Locking again blocks both methods even with a previously minted token.
    f.auth.lock();
    let locked = dispatch_err(
        &f,
        "vault.list_pending_transactions",
        json!({ "__capability": &token }),
        "list after lock",
    )
    .await;
    assert_eq!(locked.code, -32002);
    let locked_remove = dispatch_err(
        &f,
        "vault.remove_pending_transaction",
        json!({ "txid": txid, "__capability": &token }),
        "remove after lock",
    )
    .await;
    assert_eq!(locked_remove.code, -32002);
}

#[tokio::test]
async fn record_failure_does_not_fail_the_broadcast() {
    let f = fixture("best-effort");
    let token = unlock(&f);
    // Make the store path unusable (a directory where store.enc should be):
    // recording fails, but the broadcast itself must still return the txid.
    std::fs::create_dir_all(f.dir.join(STORE_FILE)).expect("occupy store path");
    let txid = "aa".repeat(32);
    f.stub.set_txid(&txid);
    let approver = spawn_approver(Arc::clone(&f.queue));
    let result = dispatch_ok(
        &f,
        "vault.broadcast_transaction",
        json!({
            "network": "test-chain",
            "signed_tx_hex": "00ff",
            "from": FROM,
            "__capability": &token
        }),
        "broadcast with broken store",
    )
    .await;
    approver.await.expect("approver task");
    assert_eq!(result["txid"], json!(txid));
    assert_eq!(
        f.stub.broadcast_calls.lock().expect("broadcast lock").len(),
        1,
        "broadcast must still reach the plugin exactly once"
    );
}
