//! Gate tests for the single encrypted store, its transactional
//! migration runner, and the legacy-envelope re-seal migration.
//!
//! Run with `cargo test --locked -p vault-core store -- --test-threads=1`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use vault_core::store::{
    CURRENT_SCHEMA_VERSION, EncryptedStore, Migration, SECTIONS, STORE_FILE, StoreError,
};
use vault_core::{Vault, VaultError};

static SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(0);

fn scratch(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ge-{tag}-{}-{nanos}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

// ── EncryptedStore round-trip, integrity, and refusal cases ──────────────

#[test]
fn store_roundtrip_with_device_key() {
    let dir = scratch("store-roundtrip");
    let path = dir.join(STORE_FILE);
    let key = [0x5Au8; 32];

    let mut store = EncryptedStore::open(&path, &key).expect("open fresh store");
    assert_eq!(store.schema_version(), CURRENT_SCHEMA_VERSION);
    assert_eq!(SECTIONS.len(), 7, "store must define seven sections");
    let empty = json!({});
    for name in SECTIONS {
        assert_eq!(
            store.section(name),
            Some(&empty),
            "fresh section {name} must exist as an empty object"
        );
    }

    let values: Vec<(&str, Value)> = vec![
        ("accounts", json!([{"id": "acct-1", "network": "bitcoin"}])),
        (
            "address_book",
            json!([{"label": "Alice", "address": "tb1qalice"}]),
        ),
        ("fiat", json!({"enabled": true, "currency": "usd"})),
        (
            "labels",
            json!({"store-plaintext-canary-9f3a": "Store Plaintext Canary"}),
        ),
        (
            "pending_txs",
            json!([{"txid": "deadbeef", "state": "pending"}]),
        ),
        ("price_cache", json!({"BTC": {"usd": 42123.5}})),
        ("utxo_freeze", json!({"frozen": ["outpoint-1"]})),
    ];
    for (name, value) in &values {
        store.set_section(name, value.clone());
    }
    store.save().expect("save store");

    // On-disk bytes are an encrypted GBAF blob, never plaintext.
    let raw = std::fs::read(&path).expect("read saved store");
    assert!(
        raw.starts_with(b"GBAF"),
        "store file must start with the GBAF magic"
    );
    assert!(
        !raw.starts_with(b"{"),
        "store file must not start with plaintext JSON"
    );
    let canary = b"store-plaintext-canary-9f3a";
    assert!(
        !raw.windows(canary.len()).any(|w| w == canary),
        "section value must not appear in clear on disk"
    );

    // Atomic save leaves no temp file behind and no stray files.
    assert!(
        !dir.join(format!("{STORE_FILE}.tmp")).exists(),
        "temp file must not remain after save"
    );
    let entries: Vec<_> = std::fs::read_dir(&dir)
        .expect("read dir")
        .map(|e| e.expect("dir entry").file_name())
        .collect();
    let lock_name = std::ffi::OsString::from(format!("{STORE_FILE}.lock"));
    let store_name = std::ffi::OsString::from(STORE_FILE);
    assert!(
        entries
            .iter()
            .all(|name| *name == store_name || *name == lock_name),
        "save must only leave the store file and its persistent advisory lock file behind: {entries:?}"
    );
    assert!(entries.iter().any(|name| *name == store_name));
    assert!(
        !entries
            .iter()
            .any(|name| name.to_string_lossy().contains(".tmp")),
        "no temp files may remain: {entries:?}"
    );

    // Re-open and verify every section round-trips, schema_version intact.
    let reopened = EncryptedStore::open(&path, &key).expect("reopen store");
    assert_eq!(reopened.schema_version(), CURRENT_SCHEMA_VERSION);
    for (name, value) in &values {
        assert_eq!(
            reopened.section(name),
            Some(value),
            "section {name} must round-trip through the encrypted store"
        );
    }

    // Plaintext / non-GBAF file → Corrupt.
    let plaintext_path = dir.join("store-plaintext.enc");
    std::fs::write(&plaintext_path, b"{\"schema_version\":1,\"sections\":{}}")
        .expect("write plaintext store");
    match EncryptedStore::open(&plaintext_path, &key) {
        Err(StoreError::Corrupt(msg)) => {
            assert!(msg.contains("GBAF"), "unexpected message: {msg}")
        }
        other => panic!(
            "plaintext store file must be Corrupt, got {:?}",
            other.map(|_| ())
        ),
    }

    // Valid GBAF blob carrying non-JSON → Corrupt.
    let bad_json = keystore_core::vault::encrypt_file_with_key(&key, b"not json", b"gullbur-store")
        .expect("encrypt bad json");
    let bad_json_path = dir.join("store-bad-json.enc");
    std::fs::write(&bad_json_path, bad_json).expect("write bad json store");
    match EncryptedStore::open(&bad_json_path, &key) {
        Err(StoreError::Corrupt(_)) => {}
        other => panic!(
            "non-JSON store payload must be Corrupt, got {:?}",
            other.map(|_| ())
        ),
    }

    // Wrong device key → Crypto (integrity failure on a GBAF blob).
    match EncryptedStore::open(&path, &[0x5Bu8; 32]) {
        Err(StoreError::Crypto(_)) => {}
        other => panic!(
            "wrong device key must be Crypto, got {:?}",
            other.map(|_| ())
        ),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn store_refuses_a_future_version() {
    let dir = scratch("store-future");
    let path = dir.join(STORE_FILE);
    let key = [0x66u8; 32];
    let future = CURRENT_SCHEMA_VERSION + 1;

    let doc = json!({
        "schema_version": future,
        "sections": { "accounts": [{"id": "future-acct"}] },
    });
    let plaintext = serde_json::to_vec(&doc).expect("serialize future doc");
    let blob = keystore_core::vault::encrypt_file_with_key(&key, &plaintext, b"gullbur-store")
        .expect("encrypt future doc");
    std::fs::write(&path, &blob).expect("write future store");

    match EncryptedStore::open(&path, &key) {
        Err(StoreError::FutureVersion { found, supported }) => {
            assert_eq!(found, future);
            assert_eq!(supported, CURRENT_SCHEMA_VERSION);
            let msg = StoreError::FutureVersion { found, supported }.to_string();
            assert!(
                msg.contains(&found.to_string()) && msg.contains(&supported.to_string()),
                "FutureVersion display must mention both versions: {msg}"
            );
        }
        other => panic!(
            "store newer than the binary must be refused, got {:?}",
            other.map(|_| ())
        ),
    }
    assert_eq!(
        std::fs::read(&path).expect("read future store"),
        blob,
        "refusing a future version must not rewrite the file"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Transactional migration runner ───────────────────────────────────────

fn migration_to_v2(doc: &mut Value) -> Result<(), String> {
    let sections = doc
        .get_mut("sections")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "missing sections object".to_string())?;
    let accounts = sections
        .get_mut("accounts")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| "accounts must be an array".to_string())?;
    for account in accounts.iter_mut() {
        account["schema"] = Value::from("v2");
    }
    sections.insert("migrated_to_v2".to_string(), Value::Bool(true));
    Ok(())
}

fn failing_migration_to_v3(doc: &mut Value) -> Result<(), String> {
    // Mutate first, then fail: the runner must roll the whole clone back.
    doc["sections"]["accounts"][0]["partial_v3_edit"] = Value::Bool(true);
    doc["sections"]["half_written_v3"] = json!({"should": "disappear"});
    Err("simulated failure mid-v3".to_string())
}

#[test]
fn store_truncated_migration_rolls_back_and_previous_version_stays_readable() {
    let dir = scratch("store-migrate");
    let path = dir.join(STORE_FILE);
    let key = [0x77u8; 32];

    // A real v1 store on disk with content.
    let mut store = EncryptedStore::open(&path, &key).expect("open fresh store");
    assert_eq!(store.schema_version(), 1);
    store.set_section(
        "accounts",
        json!([{"id": "acct-1", "network": "monero-stagenet"}]),
    );
    store.set_section("labels", json!({"acct-1": "primary"}));
    store.save().expect("save v1 store");
    let stored_bytes = std::fs::read(&path).expect("read v1 store");

    // Decrypt the stored document to obtain the v1 doc and a snapshot.
    let plaintext = vault_core::store::decrypt_store_blob(&key, &stored_bytes)
        .expect("decrypt store")
        .expect("saved store must be a GBAF blob");
    let mut doc: Value = serde_json::from_slice(&plaintext).expect("parse store doc");
    assert_eq!(doc["schema_version"], json!(1));
    let original = doc.clone();

    // Failing registry: v2 succeeds, v3 mutates then fails → full rollback.
    let failing: &[(u32, Migration)] = &[(2, migration_to_v2), (3, failing_migration_to_v3)];
    match vault_core::store::migrate(&mut doc, failing) {
        Err(StoreError::MigrationFailed(msg)) => {
            assert!(msg.contains('3'), "unexpected migration error: {msg}")
        }
        other => panic!("expected MigrationFailed, got {other:?}"),
    }
    assert_eq!(
        doc, original,
        "a failed migration must leave the document exactly as it was (v1, original content)"
    );
    assert_eq!(doc["schema_version"], json!(1), "document must stay at v1");
    assert!(
        doc["sections"].get("half_written_v3").is_none(),
        "partial v3 writes must be rolled back"
    );
    assert!(
        doc["sections"]["accounts"][0].get("schema").is_none(),
        "earlier successful step must roll back too"
    );

    // The stored file is untouched and still opens at v1 with its content.
    assert_eq!(
        std::fs::read(&path).expect("read store after failed migrate"),
        stored_bytes,
        "failed migration must not touch the stored file"
    );
    let reopened = EncryptedStore::open(&path, &key).expect("reopen v1 store");
    assert_eq!(reopened.schema_version(), 1);
    assert_eq!(
        reopened.section("accounts"),
        Some(&json!([{"id": "acct-1", "network": "monero-stagenet"}]))
    );
    assert_eq!(
        reopened.section("labels"),
        Some(&json!({"acct-1": "primary"}))
    );

    // A succeeding registry advances the document and transforms the content.
    let succeeding: &[(u32, Migration)] = &[(2, migration_to_v2)];
    vault_core::store::migrate(&mut doc, succeeding).expect("succeeding migration");
    assert_eq!(
        doc["schema_version"],
        json!(2),
        "schema_version must be stamped to the migration target"
    );
    assert_eq!(doc["sections"]["accounts"][0]["schema"], json!("v2"));
    assert_eq!(doc["sections"]["migrated_to_v2"], json!(true));
    assert_eq!(
        doc["sections"]["labels"],
        json!({"acct-1": "primary"}),
        "sections untouched by the migration must be preserved"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Legacy fast-KDF envelope re-seal (migration #1) ──────────────────────

const TEST_DEVICE_KEY: [u8; 32] = [0x99; 32];

#[derive(Debug)]
struct StoreTestKeyProvider;

impl keystore_core::DeviceKeyProvider for StoreTestKeyProvider {
    fn backend_name(&self) -> &'static str {
        "store-test"
    }

    fn get_or_create_key(&self) -> Result<[u8; 32], keystore_core::KeystoreError> {
        Ok(TEST_DEVICE_KEY)
    }
}

fn vault_for(dir: &Path) -> Vault {
    Vault::new()
        .with_data_dir(dir)
        .with_key_provider(Box::new(StoreTestKeyProvider))
}

fn new_phrase() -> String {
    crypto_core::keys::generate_mnemonic(crypto_core::MnemonicStrength::TwelveWords)
        .expect("mnemonic")
        .to_string()
}

/// Write a pre-v2 (legacy fast-KDF, no magic) persisted keystore envelope for
/// `phrase` + its empty-passphrase seed, sealed under `key`.
fn write_legacy_fixture(dir: &Path, key: &[u8; 32], phrase: &str) -> [u8; 64] {
    let parsed = crypto_core::keys::mnemonic_from_string(phrase).expect("parse mnemonic");
    let seed = crypto_core::keys::mnemonic_to_seed(parsed.as_words(), "").expect("derive seed");
    let seed_bytes: [u8; 64] = *seed;
    let payload = json!({
        "seed": hex::encode(seed_bytes),
        "mnemonic": phrase,
    });
    let payload_bytes = serde_json::to_vec(&payload).expect("payload json");
    let blob =
        keystore_core::vault::encrypt_with_password_legacy_hkdf(key, &payload_bytes, b"vault-seed")
            .expect("legacy fixture seal");
    assert!(
        !keystore_core::vault::has_v2_magic(&blob),
        "fixture must be a legacy (no magic) envelope"
    );
    std::fs::write(dir.join("keystore"), blob).expect("write legacy fixture");
    seed_bytes
}

#[tokio::test]
async fn store_legacy_envelope_is_upgraded_and_opens() {
    let dir = scratch("store-legacy-upgrade");
    let phrase = new_phrase();
    let seed = write_legacy_fixture(&dir, &TEST_DEVICE_KEY, &phrase);
    let seed_path = dir.join("keystore");
    let legacy_bytes = std::fs::read(&seed_path).expect("read legacy fixture");
    assert!(!keystore_core::vault::has_v2_magic(&legacy_bytes));

    // try_restore upgrades the envelope, writes it atomically, and restores.
    let mut vault = vault_for(&dir);
    vault
        .try_restore()
        .await
        .expect("restore must upgrade the legacy envelope");
    let upgraded = std::fs::read(&seed_path).expect("read upgraded envelope");
    assert!(
        keystore_core::vault::has_v2_magic(&upgraded),
        "on-disk envelope must be re-sealed with the GBKF magic"
    );
    assert_ne!(upgraded, legacy_bytes, "re-seal must rewrite the file");
    assert!(
        !dir.join("keystore.tmp").exists(),
        "atomic re-seal must not leave a temp file"
    );
    assert!(
        vault.initialized.load(Ordering::SeqCst),
        "vault must be initialized after restore"
    );
    // C-2: a locked, restored vault holds no plaintext seed/mnemonic in memory.
    assert!(
        vault.get_mnemonic().await.is_none(),
        "locked restored vault must not expose the mnemonic"
    );
    assert!(
        vault.seed.read().await.is_none(),
        "locked restored vault must not hold the plaintext seed"
    );

    // The upgraded blob decrypts under the device key to the same payload.
    let plaintext =
        keystore_core::vault::decrypt_with_password(&TEST_DEVICE_KEY, &upgraded, b"vault-seed")
            .expect("upgraded envelope must decrypt");
    let payload: Value = serde_json::from_slice(&plaintext).expect("payload json");
    assert_eq!(payload["mnemonic"], json!(phrase));
    assert_eq!(payload["seed"], json!(hex::encode(seed)));

    // unlock_with_password succeeds and hydrates the plaintext; an already-v2
    // envelope is not rewritten.
    vault
        .unlock_with_password("")
        .await
        .expect("unlock after upgrade");
    assert!(vault.auth_manager.status().can_sign());
    assert_eq!(vault.get_mnemonic().await.as_deref(), Some(phrase.as_str()));
    {
        let restored = vault.seed.read().await.clone().expect("seed hydrated");
        assert_eq!(restored.as_slice(), seed.as_slice());
    }
    assert_eq!(
        std::fs::read(&seed_path).expect("read envelope after unlock"),
        upgraded,
        "unlock must not rewrite an already-v2 envelope"
    );

    // A second restore sees GBKF and is a no-op.
    let mut second = vault_for(&dir);
    second.try_restore().await.expect("second restore");
    assert!(second.initialized.load(Ordering::SeqCst));
    assert_eq!(
        std::fs::read(&seed_path).expect("read envelope after second restore"),
        upgraded,
        "re-seal check must be idempotent"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn store_legacy_envelope_reseal_failure_refuses_restore() {
    let dir = scratch("store-legacy-corrupt");
    let phrase = new_phrase();
    // Sealed under a different key: decrypt/re-seal must fail.
    let wrong_key = [0x11u8; 32];
    let payload = json!({"seed": "00", "mnemonic": phrase});
    let legacy = keystore_core::vault::encrypt_with_password_legacy_hkdf(
        &wrong_key,
        &serde_json::to_vec(&payload).expect("payload json"),
        b"vault-seed",
    )
    .expect("legacy fixture seal");
    let seed_path = dir.join("keystore");
    std::fs::write(&seed_path, &legacy).expect("write corrupt legacy fixture");

    let mut vault = vault_for(&dir);
    let err = vault
        .try_restore()
        .await
        .expect_err("undecryptable legacy envelope must refuse restore");
    assert!(
        matches!(err, VaultError::KeystoreError(_)),
        "expected KeystoreError, got {err:?}"
    );
    assert!(
        !vault.initialized.load(Ordering::SeqCst),
        "vault must stay uninitialized after a refused re-seal"
    );
    assert!(vault.seed.read().await.is_none(), "no seed may be loaded");
    assert_eq!(
        std::fs::read(&seed_path).expect("read envelope after refusal"),
        legacy,
        "failed re-seal must leave the legacy file untouched"
    );
    assert!(
        !dir.join("keystore.tmp").exists(),
        "failed re-seal must not leave a temp file"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn store_legacy_envelope_reseal_failure_refuses_unlock() {
    let dir = scratch("store-legacy-unlock");
    let mut vault = vault_for(&dir);
    vault
        .initialize("", "test-passphrase")
        .await
        .expect("initialize");

    // Replace the persisted v2 envelope with an undecryptable legacy one.
    let wrong_key = [0x22u8; 32];
    let legacy = keystore_core::vault::encrypt_with_password_legacy_hkdf(
        &wrong_key,
        b"{\"seed\":\"00\",\"mnemonic\":\"x\"}",
        b"vault-seed",
    )
    .expect("legacy fixture seal");
    let seed_path = dir.join("keystore");
    std::fs::write(&seed_path, &legacy).expect("write corrupt legacy fixture");

    let err = vault
        .unlock_with_password("test-passphrase")
        .await
        .expect_err("unlock must refuse when the re-seal fails");
    assert!(
        matches!(err, VaultError::KeystoreError(_)),
        "expected KeystoreError, got {err:?}"
    );
    assert!(
        !vault.auth_manager.status().can_sign(),
        "vault must stay locked after a refused re-seal"
    );
    assert_eq!(
        std::fs::read(&seed_path).expect("read envelope after refusal"),
        legacy,
        "failed re-seal must leave the legacy file untouched"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Write a GBKF v2 (Argon2id, caller-AAD only, no header binding) persisted
/// keystore envelope for `phrase` + its empty-passphrase seed, sealed under
/// `key` as the password. Mirrors the pre-v3 format that `maybe_reseal` must
/// upgrade to v3.
fn write_v2_fixture(dir: &Path, key: &[u8; 32], phrase: &str) -> [u8; 64] {
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    use argon2::{Algorithm, Argon2, Params, Version};
    use rand::RngCore;

    let parsed = crypto_core::keys::mnemonic_from_string(phrase).expect("parse mnemonic");
    let seed = crypto_core::keys::mnemonic_to_seed(parsed.as_words(), "").expect("derive seed");
    let seed_bytes: [u8; 64] = *seed;
    let payload = json!({
        "seed": hex::encode(seed_bytes),
        "mnemonic": phrase,
    });
    let payload_bytes = serde_json::to_vec(&payload).expect("payload json");

    let m_cost = 32u32 * 1024;
    let t_cost = 3u32;
    let p_cost = 1u32;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut salt);
    rand::rng().fill_bytes(&mut nonce);
    let params = Params::new(m_cost, t_cost, p_cost, Some(32)).expect("argon params");
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived = [0u8; 32];
    argon
        .hash_password_into(key, &salt, &mut derived)
        .expect("derive key");

    let mut header = [0u8; 14];
    header[..4].copy_from_slice(b"GBKF");
    header[4] = 2;
    header[5..9].copy_from_slice(&m_cost.to_le_bytes());
    header[9..13].copy_from_slice(&t_cost.to_le_bytes());
    header[13] = p_cost as u8;

    let cipher = Aes256Gcm::new_from_slice(&derived).expect("cipher");
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &payload_bytes,
                aad: b"vault-seed",
            },
        )
        .expect("encrypt v2 fixture");
    let mut blob = Vec::new();
    blob.extend_from_slice(&header);
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    assert_eq!(blob[4], 2);
    std::fs::write(dir.join("keystore"), blob).expect("write v2 fixture");
    seed_bytes
}

#[tokio::test]
async fn store_v2_envelope_is_upgraded_to_v3_and_opens() {
    let dir = scratch("store-v2-upgrade");
    let phrase = new_phrase();
    let seed = write_v2_fixture(&dir, &TEST_DEVICE_KEY, &phrase);
    let seed_path = dir.join("keystore");
    let v2_bytes = std::fs::read(&seed_path).expect("read v2 fixture");
    assert_eq!(v2_bytes[4], 2, "fixture must be GBKF v2");

    let mut vault = vault_for(&dir);
    vault
        .try_restore()
        .await
        .expect("restore must upgrade the v2 envelope");
    let upgraded = std::fs::read(&seed_path).expect("read upgraded envelope");
    assert_eq!(upgraded[4], 3, "on-disk envelope must be re-sealed as v3");
    assert_ne!(upgraded, v2_bytes, "re-seal must rewrite the file");
    assert!(vault.initialized.load(Ordering::SeqCst));

    let plaintext =
        keystore_core::vault::decrypt_with_password(&TEST_DEVICE_KEY, &upgraded, b"vault-seed")
            .expect("upgraded v3 envelope must decrypt");
    let payload: Value = serde_json::from_slice(&plaintext).expect("payload json");
    assert_eq!(payload["mnemonic"], json!(phrase));
    assert_eq!(payload["seed"], json!(hex::encode(seed)));

    // The header-bound AAD is enforced: relabelling v3 as v2 must fail auth.
    let mut downgraded = upgraded.clone();
    downgraded[4] = 2;
    assert!(
        keystore_core::vault::decrypt_with_password(&TEST_DEVICE_KEY, &downgraded, b"vault-seed")
            .is_err(),
        "v3 ciphertext must be bound to the v3 header AAD"
    );

    // Unlock hydrates the same plaintext and does not rewrite the v3 envelope.
    vault
        .unlock_with_password("")
        .await
        .expect("unlock after v2->v3 upgrade");
    assert_eq!(
        std::fs::read(&seed_path).expect("read envelope after unlock"),
        upgraded,
        "unlock must not rewrite an already-v3 envelope"
    );

    // A second restore is a no-op.
    let mut second = vault_for(&dir);
    second.try_restore().await.expect("second restore");
    assert_eq!(
        std::fs::read(&seed_path).expect("read envelope after second restore"),
        upgraded
    );

    let _ = std::fs::remove_dir_all(&dir);
}
