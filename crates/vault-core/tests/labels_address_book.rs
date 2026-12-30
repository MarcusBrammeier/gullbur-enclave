//! Integration tests for encrypted account labels and the address book:
//! `vault.set_account_label`, `vault.list_labels`, `vault.address_book_add`,
//! `vault.address_book_list`, `vault.address_book_remove`.
//!
//! Persistence is the `vault-store` encrypted store (`<data_dir>/store.enc`,
//! AES-256-GCM `GBAF` envelope) written atomically; no plaintext fallback.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use auth_core::{AuthManager, AuthStatus};
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::{JsonRpcRequest, RpcError};
use keystore_core::DeviceKeyProvider;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use vault_core::SeedPersistence;
use vault_core::approval::ApprovalQueue;
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;
use vault_core::store::{EncryptedStore, STORE_FILE};
use zeroize::Zeroizing;

const SEPOLIA_A: &str = "0x1111111111111111111111111111111111111111";
const SEPOLIA_B: &str = "0x2222222222222222222222222222222222222222";

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-labels-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

struct Fixture {
    handler: MessageHandler,
    auth: Arc<AuthManager>,
    caps: Arc<CapabilityAuthority>,
    dir: PathBuf,
}

async fn fixture_in(dir: PathBuf) -> Fixture {
    let mut host = PluginHost::new_ephemeral();
    host.initialize_default_plugins();
    let plugin_host = Arc::new(RwLock::new(host));
    let seed: Arc<RwLock<Option<Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(None));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    common::spawn_auto_approver(Arc::clone(&approval_queue));
    let auth = Arc::new(AuthManager::new());
    let caps = Arc::new(CapabilityAuthority::new());

    let mut handler = MessageHandler::new();
    ipc_handlers::register_vault_handlers_with_persistence(
        &mut handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        approval_queue,
        Arc::clone(&auth),
        Arc::clone(&caps),
        Arc::new(BetaGate::new(&dir)),
        SeedPersistence::for_data_dir(&dir),
    );

    Fixture {
        handler,
        auth,
        caps,
        dir,
    }
}

async fn fixture(tag: &str) -> Fixture {
    fixture_in(temp_root(tag)).await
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

fn expect_success(outcome: DispatchResult, context: &str) -> Value {
    match outcome {
        DispatchResult::Success(response) => response.result,
        DispatchResult::Error(error) => panic!("{context}: expected success, got {error:?}"),
    }
}

fn expect_error(outcome: DispatchResult, context: &str) -> RpcError {
    match outcome {
        DispatchResult::Error(error) => error.error,
        DispatchResult::Success(value) => {
            panic!("{context}: expected error, got success: {value:?}")
        }
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn expected_entry_id(network: &str, address: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(network.as_bytes());
    hasher.update(b"\n");
    hasher.update(address.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

#[tokio::test]
async fn labels_set_list_clear_persist_across_reload_and_are_encrypted() {
    let f = fixture("labels").await;
    let token = unlock(&f);

    // Trimmed label is stored and returned.
    let set = expect_success(
        dispatch(
            &f,
            "vault.set_account_label",
            json!({
                "account_id": "sepolia-0",
                "label": "  Savings vault  ",
                "__capability": &token
            }),
        )
        .await,
        "set label",
    );
    assert_eq!(
        set,
        json!({ "account_id": "sepolia-0", "label": "Savings vault" })
    );

    // Protected read returns the map.
    let listed = expect_success(
        dispatch(&f, "vault.list_labels", json!({ "__capability": &token })).await,
        "list labels",
    );
    assert_eq!(
        listed,
        json!({ "labels": { "sepolia-0": "Savings vault" } })
    );

    // On disk: encrypted GBAF blob, no plaintext label/account id, no temp file.
    let store_path = f.dir.join(STORE_FILE);
    let raw = std::fs::read(&store_path).expect("store.enc written");
    assert!(
        raw.starts_with(b"GBAF"),
        "store.enc must be a GBAF encrypted envelope"
    );
    assert!(
        !raw.starts_with(b"{"),
        "store.enc must not be plaintext JSON"
    );
    assert!(
        !contains_bytes(&raw, b"Savings vault"),
        "label must not appear in clear on disk"
    );
    assert!(
        !contains_bytes(&raw, b"sepolia-0"),
        "account id must not appear in clear on disk"
    );
    assert!(
        !f.dir.join(format!("{STORE_FILE}.tmp")).exists(),
        "atomic save must not leave a temp file"
    );

    // Direct store view: labels section decrypts to the expected map.
    let key = keystore_core::FileDeviceKeyProvider::new(f.dir.clone())
        .get_or_create_key()
        .expect("device key");
    let store = EncryptedStore::open(&store_path, &key).expect("open store");
    let mut expected = BTreeMap::new();
    expected.insert("sepolia-0".to_string(), "Savings vault".to_string());
    assert_eq!(store.labels().expect("labels section"), expected);

    // Fresh handler against the same directory reloads the persisted label.
    let reloaded = fixture_in(f.dir.clone()).await;
    let reloaded_token = unlock(&reloaded);
    let listed = expect_success(
        dispatch(
            &reloaded,
            "vault.list_labels",
            json!({ "__capability": &reloaded_token }),
        )
        .await,
        "list labels after reload",
    );
    assert_eq!(
        listed,
        json!({ "labels": { "sepolia-0": "Savings vault" } })
    );

    // Clearing with an empty (or whitespace) label removes the entry.
    let token = reloaded_token;
    let cleared = expect_success(
        dispatch(
            &reloaded,
            "vault.set_account_label",
            json!({
                "account_id": "sepolia-0",
                "label": "   ",
                "__capability": &token
            }),
        )
        .await,
        "clear label",
    );
    assert_eq!(cleared, json!({ "account_id": "sepolia-0", "label": "" }));
    let listed = expect_success(
        dispatch(
            &reloaded,
            "vault.list_labels",
            json!({ "__capability": &token }),
        )
        .await,
        "list after clear",
    );
    assert_eq!(listed, json!({ "labels": {} }));

    // Clear is persisted too.
    let again = fixture_in(reloaded.dir.clone()).await;
    let again_token = unlock(&again);
    let listed = expect_success(
        dispatch(
            &again,
            "vault.list_labels",
            json!({ "__capability": &again_token }),
        )
        .await,
        "list after clear+reload",
    );
    assert_eq!(listed, json!({ "labels": {} }));

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn label_validation_rejects_bad_params_and_locked_calls() {
    let f = fixture("labels-validation").await;
    let token = unlock(&f);

    let too_long = "a".repeat(65);
    let cases = [
        json!({ "label": "ok", "__capability": &token }),
        json!({ "account_id": "acct", "__capability": &token }),
        json!({ "account_id": "", "label": "ok", "__capability": &token }),
        json!({ "account_id": "   ", "label": "ok", "__capability": &token }),
        json!({ "account_id": 42, "label": "ok", "__capability": &token }),
        json!({ "account_id": "acct", "label": 42, "__capability": &token }),
        json!({ "account_id": "acct", "label": too_long, "__capability": &token }),
    ];
    for params in cases {
        let err = expect_error(
            dispatch(&f, "vault.set_account_label", params.clone()).await,
            &format!("invalid label params {params}"),
        );
        assert_eq!(
            err.code, -32602,
            "params {params}: unexpected error {err:?}"
        );
    }
    assert!(
        !f.dir.join(STORE_FILE).exists(),
        "rejected calls must not write store.enc"
    );

    // Exactly 64 characters is accepted.
    let max_label = "b".repeat(64);
    let ok = expect_success(
        dispatch(
            &f,
            "vault.set_account_label",
            json!({ "account_id": "acct", "label": max_label, "__capability": &token }),
        )
        .await,
        "64-char label",
    );
    assert_eq!(ok["label"], json!(max_label));

    // Locked vault rejects the protected write and read.
    f.auth.lock();
    let err = expect_error(
        dispatch(
            &f,
            "vault.set_account_label",
            json!({ "account_id": "acct", "label": "x" }),
        )
        .await,
        "locked set label",
    );
    assert_eq!(err.code, -32002);
    assert_eq!(
        err.data
            .as_ref()
            .and_then(|data| data.get("required_level"))
            .and_then(|value| value.as_str()),
        Some("biometric_unlocked")
    );
    let locked_list = expect_error(
        dispatch(&f, "vault.list_labels", json!({})).await,
        "locked list labels",
    );
    assert_eq!(locked_list.code, -32002);

    // Unlocked with capability reads the label.
    let token = unlock(&f);
    let listed = expect_success(
        dispatch(&f, "vault.list_labels", json!({ "__capability": &token })).await,
        "list labels while unlocked",
    );
    assert_eq!(listed["labels"]["acct"], json!(max_label));

    // Unlocked but missing the per-call capability token is still rejected.
    let err = expect_error(
        dispatch(
            &f,
            "vault.set_account_label",
            json!({ "account_id": "acct", "label": "x" }),
        )
        .await,
        "missing capability",
    );
    assert_eq!(err.code, -32002);
    assert_eq!(
        err.data
            .as_ref()
            .and_then(|data| data.get("capability"))
            .and_then(|value| value.as_str()),
        Some("missing")
    );

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn address_book_add_list_dedupe_remove_and_persist() {
    let f = fixture("book").await;
    let token = unlock(&f);

    // Add two valid Sepolia entries; names are trimmed.
    let alice = expect_success(
        dispatch(
            &f,
            "vault.address_book_add",
            json!({
                "network": "sepolia",
                "address": SEPOLIA_A,
                "name": "  Alice  ",
                "__capability": &token
            }),
        )
        .await,
        "add alice",
    );
    let alice_id = expected_entry_id("sepolia", SEPOLIA_A);
    assert_eq!(alice["id"], json!(alice_id));
    assert_eq!(alice["id"].as_str().expect("id").len(), 16);
    assert_eq!(alice["network"], json!("sepolia"));
    assert_eq!(alice["address"], json!(SEPOLIA_A));
    assert_eq!(alice["name"], json!("Alice"));
    assert!(
        alice["created_at"].as_u64().is_some_and(|t| t > 0),
        "created_at must be a positive unix timestamp: {alice}"
    );
    let alice_created_at = alice["created_at"].clone();

    let bob = expect_success(
        dispatch(
            &f,
            "vault.address_book_add",
            json!({
                "network": "sepolia",
                "address": SEPOLIA_B,
                "name": "Bob",
                "__capability": &token
            }),
        )
        .await,
        "add bob",
    );
    let bob_id = expected_entry_id("sepolia", SEPOLIA_B);
    assert_eq!(bob["id"], json!(bob_id));

    // Same network+address updates the name, preserving id + created_at.
    let updated = expect_success(
        dispatch(
            &f,
            "vault.address_book_add",
            json!({
                "network": "sepolia",
                "address": SEPOLIA_A,
                "name": "Alice Updated",
                "__capability": &token
            }),
        )
        .await,
        "update alice name",
    );
    assert_eq!(updated["id"], json!(alice_id));
    assert_eq!(updated["name"], json!("Alice Updated"));
    assert_eq!(updated["created_at"], alice_created_at);
    assert_eq!(
        updated["address"],
        json!(SEPOLIA_A),
        "address must stay as first stored"
    );

    // List is sorted by name (case-insensitive) and has exactly 2 entries.
    let listed = expect_success(
        dispatch(
            &f,
            "vault.address_book_list",
            json!({ "__capability": &token }),
        )
        .await,
        "list address book",
    );
    let entries = listed["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 2, "dedupe must keep two entries: {listed}");
    let names: Vec<&str> = entries
        .iter()
        .map(|entry| entry["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, vec!["Alice Updated", "Bob"]);
    assert_eq!(entries[0]["id"], json!(alice_id));
    assert_eq!(entries[1]["id"], json!(bob_id));

    // Encrypted at rest: no plaintext address or recipient name in store.enc.
    let store_path = f.dir.join(STORE_FILE);
    let raw = std::fs::read(&store_path).expect("store.enc written");
    assert!(raw.starts_with(b"GBAF"));
    assert!(!contains_bytes(&raw, SEPOLIA_A.as_bytes()));
    assert!(!contains_bytes(&raw, b"Alice Updated"));
    assert!(
        !f.dir.join(format!("{STORE_FILE}.tmp")).exists(),
        "atomic save must not leave a temp file"
    );

    // Direct store view sees both entries in the address_book section.
    let key = keystore_core::FileDeviceKeyProvider::new(f.dir.clone())
        .get_or_create_key()
        .expect("device key");
    let store = EncryptedStore::open(&store_path, &key).expect("open store");
    let stored = store.address_book().expect("address_book section");
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[0].id, alice_id);

    // Reload: list returns both entries from the new handler.
    let reloaded = fixture_in(f.dir.clone()).await;
    let token = unlock(&reloaded);
    let listed = expect_success(
        dispatch(
            &reloaded,
            "vault.address_book_list",
            json!({ "__capability": &token }),
        )
        .await,
        "list after reload",
    );
    let entries = listed["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["name"], json!("Alice Updated"));

    // Remove unknown id -> -32602; known id succeeds and persists.
    let err = expect_error(
        dispatch(
            &reloaded,
            "vault.address_book_remove",
            json!({ "id": "deadbeefdeadbeef", "__capability": &token }),
        )
        .await,
        "remove unknown id",
    );
    assert_eq!(err.code, -32602);
    assert!(
        err.message.contains("unknown address book entry"),
        "unexpected message: {}",
        err.message
    );

    let removed = expect_success(
        dispatch(
            &reloaded,
            "vault.address_book_remove",
            json!({ "id": alice_id, "__capability": &token }),
        )
        .await,
        "remove alice",
    );
    assert_eq!(removed, json!({ "success": true, "id": alice_id }));

    let listed = expect_success(
        dispatch(
            &reloaded,
            "vault.address_book_list",
            json!({ "__capability": &token }),
        )
        .await,
        "list after remove",
    );
    let entries = listed["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["id"], json!(bob_id));

    let again = fixture_in(reloaded.dir.clone()).await;
    let again_token = unlock(&again);
    let listed = expect_success(
        dispatch(
            &again,
            "vault.address_book_list",
            json!({ "__capability": &again_token }),
        )
        .await,
        "list after remove+reload",
    );
    let entries = listed["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["id"], json!(bob_id));

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn address_book_validation_and_auth_rules() {
    let f = fixture("book-validation").await;
    let token = unlock(&f);

    let too_long_name = "n".repeat(65);
    let cases: Vec<(Value, &str)> = vec![
        (
            json!({ "address": SEPOLIA_A, "name": "A" }),
            "missing network",
        ),
        (
            json!({ "network": 42, "address": SEPOLIA_A, "name": "A" }),
            "non-string network",
        ),
        (
            json!({ "network": "", "address": SEPOLIA_A, "name": "A" }),
            "empty network",
        ),
        (
            json!({ "network": "sepolia", "name": "A" }),
            "missing address",
        ),
        (
            json!({ "network": "sepolia", "address": 7, "name": "A" }),
            "non-string address",
        ),
        (
            json!({ "network": "sepolia", "address": "  ", "name": "A" }),
            "empty address",
        ),
        (
            json!({ "network": "sepolia", "address": SEPOLIA_A }),
            "missing name",
        ),
        (
            json!({ "network": "sepolia", "address": SEPOLIA_A, "name": 9 }),
            "non-string name",
        ),
        (
            json!({ "network": "sepolia", "address": SEPOLIA_A, "name": "   " }),
            "blank name",
        ),
        (
            json!({ "network": "sepolia", "address": SEPOLIA_A, "name": too_long_name }),
            "name > 64 chars",
        ),
        (
            json!({ "network": "no-such-network", "address": SEPOLIA_A, "name": "A" }),
            "unknown network",
        ),
        (
            json!({ "network": "sepolia", "address": "0x1234", "name": "A" }),
            "invalid address",
        ),
        (
            json!({ "network": "bitcoin-testnet", "address": SEPOLIA_A, "name": "A" }),
            "EVM address on BTC network",
        ),
    ];
    for (mut params, case) in cases {
        params["__capability"] = json!(&token);
        let err = expect_error(
            dispatch(&f, "vault.address_book_add", params.clone()).await,
            case,
        );
        assert_eq!(
            err.code, -32602,
            "{case}: unexpected error {err:?} for {params}"
        );
    }

    for params in [
        json!({ "__capability": &token }),
        json!({ "id": "", "__capability": &token }),
        json!({ "id": "   ", "__capability": &token }),
        json!({ "id": 5, "__capability": &token }),
    ] {
        let err = expect_error(
            dispatch(&f, "vault.address_book_remove", params.clone()).await,
            &format!("invalid remove params {params}"),
        );
        assert_eq!(
            err.code, -32602,
            "params {params}: unexpected error {err:?}"
        );
    }
    assert!(
        !f.dir.join(STORE_FILE).exists(),
        "rejected calls must not write store.enc"
    );

    // A 64-char name is accepted.
    let max_name = "m".repeat(64);
    let ok = expect_success(
        dispatch(
            &f,
            "vault.address_book_add",
            json!({
                "network": "sepolia",
                "address": SEPOLIA_A,
                "name": max_name,
                "__capability": &token
            }),
        )
        .await,
        "64-char name",
    );
    assert_eq!(ok["name"], json!(max_name));

    // Locked vault rejects both the read and the mutations.
    f.auth.lock();
    let locked_read = expect_error(
        dispatch(&f, "vault.address_book_list", json!({})).await,
        "locked address_book_list",
    );
    assert_eq!(locked_read.code, -32002);

    // Unlocked with capability reads the stored entry.
    let token = unlock(&f);
    let listed = expect_success(
        dispatch(
            &f,
            "vault.address_book_list",
            json!({ "__capability": &token }),
        )
        .await,
        "address_book_list while unlocked",
    );
    assert_eq!(listed["entries"].as_array().expect("entries").len(), 1);

    // Protected mutations reject while locked with -32002.
    f.auth.lock();
    for (method, params) in [
        (
            "vault.address_book_add",
            json!({ "network": "sepolia", "address": SEPOLIA_B, "name": "Bob" }),
        ),
        (
            "vault.address_book_remove",
            json!({ "id": expected_entry_id("sepolia", SEPOLIA_A) }),
        ),
        (
            "vault.set_account_label",
            json!({ "account_id": "sepolia-0", "label": "x" }),
        ),
    ] {
        let err = expect_error(
            dispatch(&f, method, params).await,
            &format!("locked {method}"),
        );
        assert_eq!(err.code, -32002, "{method}: unexpected error {err:?}");
        assert_eq!(
            err.data
                .as_ref()
                .and_then(|data| data.get("required_level"))
                .and_then(|value| value.as_str()),
            Some("biometric_unlocked"),
            "{method} required_level"
        );
    }

    let _ = std::fs::remove_dir_all(&f.dir);
}
