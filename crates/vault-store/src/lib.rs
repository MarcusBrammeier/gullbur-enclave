//! One encrypted store for non-seed vault state.
//!
//! Decision F6: labels, address book, UTXO freeze state, account registry,
//! price cache and pending transactions live in a single device-key-encrypted
//! file (`store.enc`, `GBAF` format, AES-256-GCM) with a `schema_version`
//! field and a transactional migration runner.
//!
//! Document shape:
//!
//! ```json
//! { "schema_version": 1, "sections": { "accounts": {}, "address_book": {}, ... } }
//! ```
//!
//! Opening a store whose `schema_version` is newer than [`CURRENT_SCHEMA_VERSION`]
//! is refused ([`StoreError::FutureVersion`]) — an older binary must never
//! rewrite a document it does not understand. A store older than the current
//! schema is upgraded in memory by [`migrate`]; any failing migration leaves
//! the document (and the file on disk) untouched.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

/// File name of the encrypted store inside the vault data directory.
pub const STORE_FILE: &str = "store.enc";

/// Schema version written by this binary. Bump this when adding a migration
/// to [`MIGRATIONS`].
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Top-level section names present in every store document (created empty on
/// a fresh store).
pub const SECTIONS: &[&str] = &[
    "accounts",
    "address_book",
    "fiat",
    "labels",
    "pending_txs",
    "price_cache",
    "utxo_freeze",
];

/// Section holding the encrypted account-label map (`account_id -> label`).
pub const LABELS_SECTION: &str = "labels";

/// Section holding the fiat-display preference (`{enabled, currency}`).
pub const FIAT_SECTION: &str = "fiat";

/// Section holding the cached fiat price snapshot (`PriceCache`).
pub const PRICE_CACHE_SECTION: &str = "price_cache";

/// Default quote currency for the fiat display (the only one fetched today).
pub const DEFAULT_FIAT_CURRENCY: &str = "usd";

fn default_fiat_currency() -> String {
    DEFAULT_FIAT_CURRENCY.to_string()
}

/// Persisted fiat-display preference stored in the encrypted `fiat` section.
///
/// Opt-in: `enabled` defaults to `false` (a missing/empty section yields the
/// default) and no price is ever fetched while it is off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiatSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_fiat_currency")]
    pub currency: String,
}

impl Default for FiatSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            currency: default_fiat_currency(),
        }
    }
}

impl FiatSettings {
    /// Normalise the quote currency: trimmed/lowercased, empty → `usd`.
    pub fn normalized(mut self) -> Self {
        let currency = self.currency.trim().to_ascii_lowercase();
        self.currency = if currency.is_empty() {
            default_fiat_currency()
        } else {
            currency
        };
        self
    }
}

/// Cached CoinGecko simple-price values keyed by CoinGecko coin id. Missing
/// coins are omitted from JSON (`None`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FiatPrices {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub litecoin: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ethereum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monero: Option<f64>,
}

impl FiatPrices {
    /// True when at least one coin price is present.
    pub fn any(&self) -> bool {
        self.bitcoin.is_some()
            || self.litecoin.is_some()
            || self.ethereum.is_some()
            || self.monero.is_some()
    }

    /// Look up a price by CoinGecko coin id (`bitcoin`, `litecoin`,
    /// `ethereum`, `monero`).
    pub fn get(&self, id: &str) -> Option<f64> {
        match id {
            "bitcoin" => self.bitcoin,
            "litecoin" => self.litecoin,
            "ethereum" => self.ethereum,
            "monero" => self.monero,
            _ => None,
        }
    }

    /// Set a price by CoinGecko coin id; unknown ids are ignored.
    pub fn set(&mut self, id: &str, value: f64) {
        match id {
            "bitcoin" => self.bitcoin = Some(value),
            "litecoin" => self.litecoin = Some(value),
            "ethereum" => self.ethereum = Some(value),
            "monero" => self.monero = Some(value),
            _ => {}
        }
    }

    /// Every present value must be finite and positive.
    pub fn is_valid(&self) -> bool {
        [self.bitcoin, self.litecoin, self.ethereum, self.monero]
            .into_iter()
            .flatten()
            .all(|value| value.is_finite() && value > 0.0)
    }
}

/// Cached fiat price snapshot stored in the encrypted `price_cache` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PriceCache {
    /// Unix timestamp (seconds) when the prices were fetched; 0 = no cache.
    #[serde(default)]
    pub fetched_at: u64,
    /// Human-readable source label (e.g. `"CoinGecko"`).
    #[serde(default)]
    pub source: String,
    /// Cached coin prices.
    #[serde(default)]
    pub prices: FiatPrices,
}

/// Section holding the encrypted address book (array of [`AddressBookEntry`]).
pub const ADDRESS_BOOK_SECTION: &str = "address_book";

/// Section holding tracked broadcast transactions (array of [`PendingTxEntry`]).
pub const PENDING_TXS_SECTION: &str = "pending_txs";

/// One saved recipient in the encrypted address book.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressBookEntry {
    /// Deterministic identifier (no random UUIDs: the caller derives it from
    /// the network and address so an updated entry keeps its id).
    pub id: String,
    /// Network id the address belongs to.
    pub network: String,
    /// Validated address for that network.
    pub address: String,
    /// Human-readable display name (1..=64 chars, trimmed by the caller).
    pub name: String,
    /// Unix timestamp (seconds) when the entry was first added.
    #[serde(default)]
    pub created_at: u64,
}

/// How a tracked broadcast transaction was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PendingTxKind {
    /// Native coin send (`vault.send_transaction` or raw broadcast).
    Native,
    /// ERC-20 token transfer (`vault.send_token`).
    Token,
    /// BTC P2WSH multisig spend.
    Multisig,
    /// RBF fee-bump replacement (`vault.replace_transaction` with broadcast).
    Replace,
}

/// Lifecycle status of a tracked broadcast transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PendingTxStatus {
    /// Broadcast but not yet seen with a confirmation.
    Pending,
    /// Seen in plugin history with at least one confirmation.
    Confirmed,
    /// Plugin history reported the transaction failed/dropped.
    Dropped,
}

/// One tracked broadcast transaction in the encrypted `pending_txs` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTxEntry {
    /// Transaction id returned by the broadcast call.
    pub txid: String,
    /// Network id the transaction was broadcast on.
    pub network: String,
    /// Owner address/account the transaction was sent from (may be empty for
    /// raw broadcasts where the caller supplied no owner).
    #[serde(default)]
    pub address: String,
    /// How the transaction was produced.
    pub kind: PendingTxKind,
    /// Raw base-unit amount string when known (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    /// Token contract address for `kind == Token` (optional; accepts `token`
    /// as a deserialization alias).
    #[serde(default, alias = "token", skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    /// Unix timestamp (seconds) when the entry was recorded.
    #[serde(default)]
    pub created_at: u64,
    /// Current reconciliation status.
    pub status: PendingTxStatus,
    /// Unix timestamp (seconds) of the last reconciliation attempt (`null`
    /// until the entry is listed/reconciled).
    #[serde(default)]
    pub last_checked: Option<u64>,
}

/// AAD bound into the AES-256-GCM envelope of `store.enc`.
const STORE_AAD: &[u8] = b"gullbur-store";

/// Errors emitted by the encrypted store.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("store I/O error: {0}")]
    Io(String),

    #[error("store crypto error: {0}")]
    Crypto(String),

    #[error("store is corrupt: {0}")]
    Corrupt(String),

    #[error(
        "store schema version {found} is newer than this binary supports (supported: {supported})"
    )]
    FutureVersion { found: u32, supported: u32 },

    #[error("store migration failed: {0}")]
    MigrationFailed(String),
}

/// A single schema migration: receives the document at the previous version
/// and transforms it in place into `target_version`. The runner stamps
/// `schema_version` after the function returns `Ok(())`.
pub type Migration = fn(&mut Value) -> Result<(), String>;

/// Shipped migration registry for the encrypted store: `(target_version, fn)`
/// pairs, applied in ascending target order.
///
/// Empty for `CURRENT_SCHEMA_VERSION = 1` (v1 is the first schema). To add a
/// v2 migration:
/// 1. bump [`CURRENT_SCHEMA_VERSION`] to `2`;
/// 2. write `fn migrate_v1_to_v2(doc: &mut Value) -> Result<(), String>` that
///    edits `doc["sections"]` (e.g. moves/reshapes fields) and returns `Ok(())`;
/// 3. append `(2, migrate_v1_to_v2)` to this list.
///
/// A registry with a gap (e.g. a v3 target without a v2 step) makes `open`
/// fail with [`StoreError::MigrationFailed`] when a document actually needs
/// that path.
pub const MIGRATIONS: &[(u32, Migration)] = &[];

/// The one encrypted store: a JSON document sealed with the 32-byte device
/// key at `path`.
pub struct EncryptedStore {
    path: PathBuf,
    key: [u8; 32],
    doc: Value,
}

fn fresh_doc() -> Value {
    let mut sections = Map::new();
    for name in SECTIONS {
        sections.insert((*name).to_string(), json!({}));
    }
    json!({
        "schema_version": CURRENT_SCHEMA_VERSION,
        "sections": Value::Object(sections),
    })
}

fn read_schema_version(doc: &Value) -> Result<u32, StoreError> {
    let raw = doc
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            StoreError::Corrupt("store document has no integer schema_version".to_string())
        })?;
    u32::try_from(raw)
        .map_err(|_| StoreError::Corrupt(format!("store schema_version {raw} is out of range")))
}

/// Run the migration chain against `doc`, transactionally.
///
/// The runner works on a clone of `doc`; migrations whose target version is
/// newer than the document are applied in ascending target order. Targets
/// must be contiguous — every step must advance `applied` by exactly one
/// (`target == applied + 1`); a gap or duplicate target fails with
/// [`StoreError::MigrationFailed`] (`"schema gap: ..."`) before any step is
/// committed. After each successful migration the clone's `schema_version`
/// is stamped with that target version. If any migration returns `Err`, the
/// caller's `doc` is left exactly as it was and
/// [`StoreError::MigrationFailed`] is returned. Only when every step succeeds
/// is `doc` replaced by the clone.
///
/// The upper bound is the migration registry's own targets: production
/// callers pass [`MIGRATIONS`] (aligned with [`CURRENT_SCHEMA_VERSION`]),
/// while tests pass synthetic registries that advance a document beyond the
/// shipped schema version. Documents newer than [`CURRENT_SCHEMA_VERSION`]
/// are refused by [`EncryptedStore::open`] before the runner is called.
pub fn migrate(doc: &mut Value, migrations: &[(u32, Migration)]) -> Result<(), StoreError> {
    if !doc.is_object() {
        return Err(StoreError::Corrupt(
            "store document is not a JSON object".to_string(),
        ));
    }
    let from = read_schema_version(doc)?;

    let mut working = doc.clone();
    let mut applied = from;
    let mut steps: Vec<(u32, Migration)> = migrations
        .iter()
        .copied()
        .filter(|(target, _)| *target > from)
        .collect();
    steps.sort_by_key(|(target, _)| *target);

    for (target, migration) in steps {
        let expected = applied.checked_add(1).ok_or_else(|| {
            StoreError::MigrationFailed("schema gap: schema version overflow".to_string())
        })?;
        if target != expected {
            return Err(StoreError::MigrationFailed(format!(
                "schema gap: expected migration to schema version {expected} after version {applied}, got target {target}"
            )));
        }
        migration(&mut working).map_err(|e| {
            StoreError::MigrationFailed(format!("migration to schema version {target} failed: {e}"))
        })?;
        working["schema_version"] = Value::from(target);
        applied = target;
    }

    *doc = working;
    Ok(())
}

impl EncryptedStore {
    /// Open the store at `path`, decrypting it with `device_key`.
    ///
    /// - Missing file → a fresh v`CURRENT_SCHEMA_VERSION` document with all
    ///   [`SECTIONS`] present as `{}` (nothing is written until [`save`]).
    /// - Existing file → decrypt (`GBAF`) and parse as JSON. A file without the
    ///   `GBAF` magic (e.g. legacy plaintext) or invalid JSON is
    ///   [`StoreError::Corrupt`]; a wrong device key is [`StoreError::Crypto`].
    /// - `schema_version > CURRENT_SCHEMA_VERSION` →
    ///   [`StoreError::FutureVersion`] (refused, nothing written).
    /// - `schema_version < CURRENT_SCHEMA_VERSION` → runs [`MIGRATIONS`]; a
    ///   failure (or a registry that does not reach the current version)
    ///   returns [`StoreError::MigrationFailed`] and leaves the file untouched.
    ///
    /// [`save`]: EncryptedStore::save
    pub fn open(path: impl Into<PathBuf>, device_key: &[u8; 32]) -> Result<Self, StoreError> {
        let path = path.into();
        let blob = match std::fs::read(&path) {
            Ok(blob) => blob,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    path,
                    key: *device_key,
                    doc: fresh_doc(),
                });
            }
            Err(e) => {
                return Err(StoreError::Io(format!("read {}: {e}", path.display())));
            }
        };

        let plaintext =
            match keystore_core::vault::decrypt_file_with_key(device_key, &blob, STORE_AAD) {
                Ok(Some(plaintext)) => plaintext,
                Ok(None) => {
                    return Err(StoreError::Corrupt(format!(
                        "{} is not a GBAF encrypted store blob",
                        path.display()
                    )));
                }
                Err(e) => {
                    return Err(StoreError::Crypto(format!(
                        "decrypt {}: {e}",
                        path.display()
                    )));
                }
            };

        let mut doc: Value = serde_json::from_slice(&plaintext)
            .map_err(|e| StoreError::Corrupt(format!("parse {} as JSON: {e}", path.display())))?;
        if !doc.is_object() {
            return Err(StoreError::Corrupt(format!(
                "{} does not contain a JSON object document",
                path.display()
            )));
        }

        let version = read_schema_version(&doc)?;
        if version > CURRENT_SCHEMA_VERSION {
            return Err(StoreError::FutureVersion {
                found: version,
                supported: CURRENT_SCHEMA_VERSION,
            });
        }
        if version < CURRENT_SCHEMA_VERSION {
            migrate(&mut doc, MIGRATIONS)?;
            let migrated = read_schema_version(&doc)?;
            if migrated != CURRENT_SCHEMA_VERSION {
                return Err(StoreError::MigrationFailed(format!(
                    "no migration path from schema version {version} to {CURRENT_SCHEMA_VERSION} (stopped at {migrated})"
                )));
            }
        }

        Ok(Self {
            path,
            key: *device_key,
            doc,
        })
    }

    /// The schema version of the in-memory document.
    pub fn schema_version(&self) -> u32 {
        read_schema_version(&self.doc).unwrap_or(0)
    }

    /// Borrow a section by name, if present.
    pub fn section(&self, name: &str) -> Option<&Value> {
        self.doc.get("sections").and_then(|s| s.get(name))
    }

    /// Insert or replace a section.
    pub fn set_section(&mut self, name: &str, value: Value) {
        if let Some(sections) = self.doc.get_mut("sections").and_then(Value::as_object_mut) {
            sections.insert(name.to_string(), value);
            return;
        }
        let mut sections = Map::new();
        sections.insert(name.to_string(), value);
        match self.doc.as_object_mut() {
            Some(obj) => {
                obj.insert("sections".to_string(), Value::Object(sections));
            }
            None => {
                self.doc = json!({ "sections": Value::Object(sections) });
            }
        }
    }

    /// Read the encrypted account-label map (`labels` section) as
    /// `account_id -> label`. A missing or empty section yields an empty map;
    /// a malformed section is [`StoreError::Corrupt`] (never a silent loss).
    pub fn labels(&self) -> Result<BTreeMap<String, String>, StoreError> {
        let Some(section) = self.section(LABELS_SECTION) else {
            return Ok(BTreeMap::new());
        };
        let Value::Object(map) = section else {
            return Err(StoreError::Corrupt(format!(
                "{LABELS_SECTION} section is not a JSON object"
            )));
        };
        let mut labels = BTreeMap::new();
        for (account_id, value) in map {
            let label = value.as_str().ok_or_else(|| {
                StoreError::Corrupt(format!(
                    "{LABELS_SECTION} section value for '{account_id}' is not a string"
                ))
            })?;
            labels.insert(account_id.clone(), label.to_string());
        }
        Ok(labels)
    }

    /// Set or clear one account label in the `labels` section. `None` (or an
    /// empty label) removes the entry. The caller validates/trims the label;
    /// the section format is `{ "<account_id>": "<label>" }`.
    pub fn set_label(&mut self, account_id: &str, label: Option<&str>) -> Result<(), StoreError> {
        let mut map = match self.section(LABELS_SECTION) {
            None => Map::new(),
            Some(Value::Object(map)) => map.clone(),
            Some(_) => {
                return Err(StoreError::Corrupt(format!(
                    "{LABELS_SECTION} section is not a JSON object"
                )));
            }
        };
        match label {
            Some(label) if !label.is_empty() => {
                map.insert(account_id.to_string(), Value::String(label.to_string()));
            }
            _ => {
                map.remove(account_id);
            }
        }
        self.set_section(LABELS_SECTION, Value::Object(map));
        Ok(())
    }

    /// Read the encrypted address book (`address_book` section). A missing or
    /// empty section yields an empty list; malformed entries are
    /// [`StoreError::Corrupt`].
    pub fn address_book(&self) -> Result<Vec<AddressBookEntry>, StoreError> {
        let Some(section) = self.section(ADDRESS_BOOK_SECTION) else {
            return Ok(Vec::new());
        };
        match section {
            Value::Object(map) if map.is_empty() => Ok(Vec::new()),
            Value::Array(_) => serde_json::from_value(section.clone()).map_err(|e| {
                StoreError::Corrupt(format!("{ADDRESS_BOOK_SECTION} section is malformed: {e}"))
            }),
            _ => Err(StoreError::Corrupt(format!(
                "{ADDRESS_BOOK_SECTION} section is not a JSON array"
            ))),
        }
    }

    /// Insert a new address-book entry, or update the `name` of the existing
    /// entry for the same `(network, address)` pair (preserving its `id` and
    /// `created_at`). Returns the stored entry. EVM `0x` addresses compare
    /// case-insensitively; all other addresses compare exactly.
    pub fn upsert_address_book_entry(
        &mut self,
        entry: AddressBookEntry,
    ) -> Result<AddressBookEntry, StoreError> {
        let mut entries = self.address_book()?;
        if let Some(existing) = entries.iter_mut().find(|candidate| {
            candidate.network == entry.network && same_address(&candidate.address, &entry.address)
        }) {
            existing.name = entry.name;
            let stored = existing.clone();
            self.write_address_book(&entries)?;
            return Ok(stored);
        }
        entries.push(entry.clone());
        self.write_address_book(&entries)?;
        Ok(entry)
    }

    /// Remove the address-book entry with `id`. Returns the removed entry, or
    /// `None` when no entry has that id.
    pub fn remove_address_book_entry(
        &mut self,
        id: &str,
    ) -> Result<Option<AddressBookEntry>, StoreError> {
        let mut entries = self.address_book()?;
        let Some(index) = entries.iter().position(|entry| entry.id == id) else {
            return Ok(None);
        };
        let removed = entries.remove(index);
        self.write_address_book(&entries)?;
        Ok(Some(removed))
    }

    fn write_address_book(&mut self, entries: &[AddressBookEntry]) -> Result<(), StoreError> {
        let value = serde_json::to_value(entries)
            .map_err(|e| StoreError::Corrupt(format!("serialize {ADDRESS_BOOK_SECTION}: {e}")))?;
        self.set_section(ADDRESS_BOOK_SECTION, value);
        Ok(())
    }

    /// Read the encrypted pending-transaction list (`pending_txs` section). A
    /// missing or empty section yields an empty list; malformed entries are
    /// [`StoreError::Corrupt`] (never a silent loss).
    pub fn pending_txs(&self) -> Result<Vec<PendingTxEntry>, StoreError> {
        let Some(section) = self.section(PENDING_TXS_SECTION) else {
            return Ok(Vec::new());
        };
        match section {
            Value::Object(map) if map.is_empty() => Ok(Vec::new()),
            Value::Array(_) => serde_json::from_value(section.clone()).map_err(|e| {
                StoreError::Corrupt(format!("{PENDING_TXS_SECTION} section is malformed: {e}"))
            }),
            _ => Err(StoreError::Corrupt(format!(
                "{PENDING_TXS_SECTION} section is not a JSON array"
            ))),
        }
    }

    /// Add a pending-transaction entry. An entry with the same `txid` is
    /// replaced in place (a re-broadcast/re-record keeps one row per txid).
    pub fn add_pending_tx(&mut self, entry: PendingTxEntry) -> Result<PendingTxEntry, StoreError> {
        let mut entries = self.pending_txs()?;
        if let Some(existing) = entries
            .iter_mut()
            .find(|candidate| candidate.txid == entry.txid)
        {
            *existing = entry.clone();
        } else {
            entries.push(entry.clone());
        }
        self.write_pending_txs(&entries)?;
        Ok(entry)
    }

    /// Replace an existing pending-transaction entry with the same `txid`.
    /// Returns the updated entry, or `None` when no entry has that txid.
    pub fn update_pending_tx(
        &mut self,
        entry: PendingTxEntry,
    ) -> Result<Option<PendingTxEntry>, StoreError> {
        let mut entries = self.pending_txs()?;
        let Some(existing) = entries
            .iter_mut()
            .find(|candidate| candidate.txid == entry.txid)
        else {
            return Ok(None);
        };
        *existing = entry.clone();
        self.write_pending_txs(&entries)?;
        Ok(Some(entry))
    }

    /// Remove the pending-transaction entry with `txid`. Returns the removed
    /// entry, or `None` when no entry has that txid.
    pub fn remove_pending_tx(&mut self, txid: &str) -> Result<Option<PendingTxEntry>, StoreError> {
        let mut entries = self.pending_txs()?;
        let Some(index) = entries.iter().position(|entry| entry.txid == txid) else {
            return Ok(None);
        };
        let removed = entries.remove(index);
        self.write_pending_txs(&entries)?;
        Ok(Some(removed))
    }

    fn write_pending_txs(&mut self, entries: &[PendingTxEntry]) -> Result<(), StoreError> {
        let value = serde_json::to_value(entries)
            .map_err(|e| StoreError::Corrupt(format!("serialize {PENDING_TXS_SECTION}: {e}")))?;
        self.set_section(PENDING_TXS_SECTION, value);
        Ok(())
    }

    /// Read the encrypted fiat-display preference (`fiat` section). A missing
    /// or empty section yields [`FiatSettings::default`] (disabled, `usd`); a
    /// malformed section is [`StoreError::Corrupt`].
    pub fn fiat_settings(&self) -> Result<FiatSettings, StoreError> {
        let Some(section) = self.section(FIAT_SECTION) else {
            return Ok(FiatSettings::default());
        };
        let Value::Object(map) = section else {
            return Err(StoreError::Corrupt(format!(
                "{FIAT_SECTION} section is not a JSON object"
            )));
        };
        if map.is_empty() {
            return Ok(FiatSettings::default());
        }
        let settings: FiatSettings = serde_json::from_value(section.clone()).map_err(|e| {
            StoreError::Corrupt(format!("{FIAT_SECTION} section is malformed: {e}"))
        })?;
        Ok(settings.normalized())
    }

    /// Persist the fiat-display preference in the encrypted `fiat` section.
    pub fn set_fiat_settings(&mut self, settings: &FiatSettings) -> Result<(), StoreError> {
        let settings = settings.clone().normalized();
        let value = serde_json::to_value(&settings)
            .map_err(|e| StoreError::Corrupt(format!("serialize {FIAT_SECTION}: {e}")))?;
        self.set_section(FIAT_SECTION, value);
        Ok(())
    }

    /// Read the cached fiat price snapshot (`price_cache` section). A missing
    /// or empty section yields [`PriceCache::default`] (fetched_at 0, empty
    /// source/prices); a malformed section is [`StoreError::Corrupt`].
    pub fn price_cache(&self) -> Result<PriceCache, StoreError> {
        let Some(section) = self.section(PRICE_CACHE_SECTION) else {
            return Ok(PriceCache::default());
        };
        let Value::Object(map) = section else {
            return Err(StoreError::Corrupt(format!(
                "{PRICE_CACHE_SECTION} section is not a JSON object"
            )));
        };
        if map.is_empty() {
            return Ok(PriceCache::default());
        }
        serde_json::from_value(section.clone()).map_err(|e| {
            StoreError::Corrupt(format!("{PRICE_CACHE_SECTION} section is malformed: {e}"))
        })
    }

    /// Persist the fiat price snapshot in the encrypted `price_cache` section.
    pub fn set_price_cache(&mut self, cache: &PriceCache) -> Result<(), StoreError> {
        let value = serde_json::to_value(cache)
            .map_err(|e| StoreError::Corrupt(format!("serialize {PRICE_CACHE_SECTION}: {e}")))?;
        self.set_section(PRICE_CACHE_SECTION, value);
        Ok(())
    }

    /// Serialize, encrypt with the device key, and atomically replace the file
    /// at `path`: temp file in the same directory → write → `sync_all` →
    /// rename over the target → fsync the directory.
    pub fn save(&self) -> Result<(), StoreError> {
        let plaintext = serde_json::to_vec(&self.doc)
            .map_err(|e| StoreError::Io(format!("serialize store: {e}")))?;
        let blob = keystore_core::vault::encrypt_file_with_key(&self.key, &plaintext, STORE_AAD)
            .map_err(|e| StoreError::Crypto(format!("encrypt store: {e}")))?;
        atomic_write(&self.path, &blob)
    }
}

/// Compare two addresses for address-book deduplication: EVM `0x` addresses
/// are case-insensitive (checksum casing); all other chains are exact.
fn same_address(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    if a.eq_ignore_ascii_case(b) && (a.starts_with("0x") || a.starts_with("0X")) {
        return true;
    }
    a == b
}

/// Guard for an exclusive lock file; removes the lock when dropped.
struct StoreLock {
    path: PathBuf,
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Create a fresh uniquely named temp file in `dir` with `create_new`
/// (`O_EXCL`) and mode 0600. Returns the open file and its path.
fn create_temp_file(dir: &Path, name: &str) -> Result<(std::fs::File, PathBuf), StoreError> {
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    for attempt in 0..64u32 {
        let candidate = dir.join(format!(
            "{name}.tmp.{}.{nanos}.{}.{attempt}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => return Ok((file, candidate)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(StoreError::Io(format!(
                    "create temp file {}: {err}",
                    candidate.display()
                )));
            }
        }
    }
    Err(StoreError::Io(format!(
        "could not create a unique temp file in {}",
        dir.display()
    )))
}

/// Write `bytes` to `path` atomically: take an exclusive lock file, create a
/// uniquely named temp file with `create_new` (0600), fsync it, rename over
/// the target, fsync the directory, then release the lock.
///
/// Concurrent writers are rejected while the lock file exists rather than
/// racing on a fixed `store.enc.tmp` name.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    use std::io::Write;

    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)
        .map_err(|e| StoreError::Io(format!("create {}: {e}", dir.display())))?;

    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| StoreError::Io(format!("invalid store path {}", path.display())))?;

    // O_EXCL lock file next to the target: a second writer fails cleanly.
    let lock_path = dir.join(format!("{name}.lock"));
    let mut lock_opts = std::fs::OpenOptions::new();
    lock_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        lock_opts.mode(0o600);
    }
    let mut lock_file = match lock_opts.open(&lock_path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(StoreError::Io(format!(
                "store {} is locked by another writer ({})",
                path.display(),
                lock_path.display()
            )));
        }
        Err(err) => {
            return Err(StoreError::Io(format!(
                "create lock {}: {err}",
                lock_path.display()
            )));
        }
    };
    let _lock = StoreLock {
        path: lock_path.clone(),
    };
    let _ = write!(lock_file, "{}", std::process::id());
    let _ = lock_file.sync_all();
    drop(lock_file);

    let (mut file, tmp) = create_temp_file(dir, name)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(StoreError::Io(format!("write {}: {err}", tmp.display())));
    }
    drop(file);

    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        StoreError::Io(format!("rename {}: {e}", path.display()))
    })?;

    if let Ok(dir_handle) = std::fs::File::open(dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "gullbur-vault-store-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn entry(txid: &str, status: PendingTxStatus) -> PendingTxEntry {
        PendingTxEntry {
            txid: txid.to_string(),
            network: "bitcoin-testnet".to_string(),
            address: "tb1qexample".to_string(),
            kind: PendingTxKind::Native,
            amount: Some("1000".to_string()),
            asset: None,
            created_at: 100,
            status,
            last_checked: None,
        }
    }

    #[test]
    fn pending_txs_add_list_update_remove_roundtrip_encrypted() {
        let dir = temp_dir("pending");
        let path = dir.join(STORE_FILE);
        let key = [0x42u8; 32];

        let mut store = EncryptedStore::open(&path, &key).expect("open fresh store");
        assert!(store.pending_txs().expect("empty section").is_empty());

        let first = entry("aa".repeat(32).as_str(), PendingTxStatus::Pending);
        store.add_pending_tx(first.clone()).expect("add first");
        let second = PendingTxEntry {
            txid: "bb".repeat(32),
            network: "sepolia".to_string(),
            address: "0xabc".to_string(),
            kind: PendingTxKind::Token,
            amount: Some("2500".to_string()),
            asset: Some("0xtoken".to_string()),
            created_at: 200,
            status: PendingTxStatus::Pending,
            last_checked: None,
        };
        store.add_pending_tx(second.clone()).expect("add second");

        // Same txid replaces in place (no duplicate row).
        let mut replacement = first.clone();
        replacement.amount = Some("2000".to_string());
        store
            .add_pending_tx(replacement.clone())
            .expect("replace same txid");
        let listed = store.pending_txs().expect("list");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0], replacement);
        assert_eq!(listed[1], second);

        // Update existing entry; unknown txid returns None without writing.
        let mut updated = replacement.clone();
        updated.status = PendingTxStatus::Confirmed;
        updated.last_checked = Some(300);
        let changed = store.update_pending_tx(updated.clone()).expect("update");
        assert_eq!(changed, Some(updated.clone()));
        let unknown = store
            .update_pending_tx(entry("cc".repeat(32).as_str(), PendingTxStatus::Confirmed))
            .expect("update unknown");
        assert_eq!(unknown, None);

        store.save().expect("save");
        let raw = std::fs::read(&path).expect("read store");
        assert!(raw.starts_with(b"GBAF"));
        assert!(
            !raw.windows(64)
                .any(|window| window == updated.txid.as_bytes())
        );
        assert!(!raw.windows(5).any(|window| window == b"0xabc"));

        let mut reopened = EncryptedStore::open(&path, &key).expect("reopen");
        assert_eq!(
            reopened.pending_txs().expect("list reopened"),
            vec![updated.clone(), second.clone()]
        );

        let removed = reopened
            .remove_pending_tx(&updated.txid)
            .expect("remove existing");
        assert_eq!(removed, Some(updated));
        assert_eq!(
            reopened
                .remove_pending_tx(&"cc".repeat(32))
                .expect("remove unknown"),
            None
        );
        assert_eq!(
            reopened.pending_txs().expect("list after remove"),
            vec![second]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_txs_malformed_section_is_corrupt() {
        let dir = temp_dir("pending-corrupt");
        let path = dir.join(STORE_FILE);
        let key = [0x43u8; 32];
        let mut store = EncryptedStore::open(&path, &key).expect("open fresh store");
        store.set_section(PENDING_TXS_SECTION, json!({ "unexpected": true }));
        match store.pending_txs() {
            Err(StoreError::Corrupt(msg)) => {
                assert!(msg.contains(PENDING_TXS_SECTION), "message: {msg}")
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }

        store.set_section(PENDING_TXS_SECTION, json!([{ "txid": "only-txid" }]));
        assert!(matches!(store.pending_txs(), Err(StoreError::Corrupt(_))));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fiat_settings_default_opt_in_and_roundtrip_encrypted() {
        let dir = temp_dir("fiat-settings");
        let path = dir.join(STORE_FILE);
        let key = [0x44u8; 32];

        let mut store = EncryptedStore::open(&path, &key).expect("open fresh store");
        assert_eq!(
            store.fiat_settings().expect("default settings"),
            FiatSettings::default()
        );
        assert!(!store.fiat_settings().expect("default").enabled);
        assert_eq!(store.fiat_settings().expect("default").currency, "usd");

        store
            .set_fiat_settings(&FiatSettings {
                enabled: true,
                currency: "  USD ".to_string(),
            })
            .expect("set settings");
        assert_eq!(
            store.fiat_settings().expect("read settings"),
            FiatSettings {
                enabled: true,
                currency: "usd".to_string(),
            }
        );
        store.save().expect("save");

        // Encrypted at rest: neither the section nor its values leak in clear.
        let raw = std::fs::read(&path).expect("read store");
        assert!(raw.starts_with(b"GBAF"));
        assert!(!raw.windows(4).any(|w| w == b"fiat"));
        assert!(!raw.windows(7).any(|w| w == b"\"usd\""));

        let reopened = EncryptedStore::open(&path, &key).expect("reopen");
        assert!(
            reopened.fiat_settings().expect("reopened settings").enabled,
            "fiat preference persists across reload"
        );

        let mut bad = reopened;
        bad.set_section(FIAT_SECTION, json!(["not", "an", "object"]));
        assert!(matches!(bad.fiat_settings(), Err(StoreError::Corrupt(_))));
        bad.set_section(FIAT_SECTION, json!({ "enabled": "yes" }));
        assert!(matches!(bad.fiat_settings(), Err(StoreError::Corrupt(_))));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn price_cache_roundtrip_encrypted_and_malformed_is_corrupt() {
        let dir = temp_dir("price-cache");
        let path = dir.join(STORE_FILE);
        let key = [0x45u8; 32];

        let mut store = EncryptedStore::open(&path, &key).expect("open fresh store");
        assert_eq!(
            store.price_cache().expect("default cache"),
            PriceCache::default()
        );
        let cache = PriceCache {
            fetched_at: 1_700_000_000,
            source: "CoinGecko".to_string(),
            prices: FiatPrices {
                bitcoin: Some(65_000.25),
                litecoin: Some(82.5),
                ethereum: Some(3_200.0),
                monero: Some(161.75),
            },
        };
        store.set_price_cache(&cache).expect("set cache");
        store.save().expect("save");

        let raw = std::fs::read(&path).expect("read store");
        assert!(raw.starts_with(b"GBAF"));
        assert!(
            !raw.windows(8).any(|w| w == b"CoinGecko"),
            "cached source must not appear in clear on disk"
        );
        assert!(
            !raw.windows(5).any(|w| w == b"65,00" || w == b"65000"),
            "cached prices must not appear in clear on disk"
        );

        let reopened = EncryptedStore::open(&path, &key).expect("reopen");
        assert_eq!(reopened.price_cache().expect("reopened cache"), cache);

        // Missing/omitted price fields are allowed.
        let mut partial = reopened;
        partial
            .set_price_cache(&PriceCache {
                fetched_at: 42,
                source: "CoinGecko".to_string(),
                prices: FiatPrices {
                    bitcoin: Some(1.0),
                    ..FiatPrices::default()
                },
            })
            .expect("partial cache");
        let read = partial.price_cache().expect("partial read");
        assert_eq!(read.prices.bitcoin, Some(1.0));
        assert_eq!(read.prices.ethereum, None);
        assert!(read.prices.any());
        assert!(read.prices.is_valid());
        assert_eq!(read.prices.get("bitcoin"), Some(1.0));

        let mut bad = EncryptedStore::open(&path, &key).expect("reopen for corrupt");
        bad.set_section(PRICE_CACHE_SECTION, json!([1, 2, 3]));
        assert!(matches!(bad.price_cache(), Err(StoreError::Corrupt(_))));
        bad.set_section(PRICE_CACHE_SECTION, json!({ "fetched_at": "soon" }));
        assert!(matches!(bad.price_cache(), Err(StoreError::Corrupt(_))));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn noop_migration(_doc: &mut Value) -> Result<(), String> {
        Ok(())
    }

    #[test]
    fn migrate_rejects_schema_gaps_and_duplicate_targets() {
        // Registry jumps from v1 to v3 without a v2 step.
        let mut doc = json!({"schema_version": 1, "sections": {}});
        let original = doc.clone();
        let gapped: &[(u32, Migration)] = &[(3, noop_migration)];
        match migrate(&mut doc, gapped) {
            Err(StoreError::MigrationFailed(msg)) => {
                assert!(msg.contains("schema gap"), "unexpected message: {msg}");
                assert!(msg.contains("2"), "must name the missing target: {msg}");
            }
            other => panic!("expected MigrationFailed, got {other:?}"),
        }
        assert_eq!(doc, original, "a gap must not apply any step");

        // Registry with v2 and v4 but no v3 also fails at the gap.
        let mut doc = json!({"schema_version": 1, "sections": {}});
        let original = doc.clone();
        let gapped: &[(u32, Migration)] = &[(2, noop_migration), (4, noop_migration)];
        match migrate(&mut doc, gapped) {
            Err(StoreError::MigrationFailed(msg)) => {
                assert!(msg.contains("schema gap"), "unexpected message: {msg}");
                assert!(msg.contains('3'), "unexpected message: {msg}");
            }
            other => panic!("expected MigrationFailed, got {other:?}"),
        }
        assert_eq!(doc, original, "failed gap must roll back earlier steps");

        // Duplicate target is also a gap (second v2 after applied = 2).
        let mut doc = json!({"schema_version": 1, "sections": {}});
        let duplicated: &[(u32, Migration)] = &[(2, noop_migration), (2, noop_migration)];
        match migrate(&mut doc, duplicated) {
            Err(StoreError::MigrationFailed(msg)) => {
                assert!(msg.contains("schema gap"), "unexpected message: {msg}")
            }
            other => panic!("expected MigrationFailed, got {other:?}"),
        }

        // Consecutive steps still succeed.
        let mut doc = json!({"schema_version": 1, "sections": {}});
        let ok: &[(u32, Migration)] = &[(2, noop_migration), (3, noop_migration)];
        migrate(&mut doc, ok).expect("consecutive migrations");
        assert_eq!(doc["schema_version"], json!(3));
    }

    #[test]
    fn atomic_write_rejects_concurrent_writer_via_lock_file() {
        let dir = temp_dir("lock");
        let path = dir.join(STORE_FILE);
        let key = [0x46u8; 32];
        let store = EncryptedStore::open(&path, &key).expect("fresh store");

        // Simulate another writer holding the lock.
        let lock = dir.join(format!("{STORE_FILE}.lock"));
        std::fs::write(&lock, b"1234").expect("pre-create lock");
        match store.save() {
            Err(StoreError::Io(msg)) => assert!(msg.contains("locked"), "message: {msg}"),
            other => panic!("expected Io lock error, got {other:?}"),
        }
        assert!(!path.exists(), "a refused save must not write the target");

        std::fs::remove_file(&lock).expect("release lock");
        store.save().expect("save after lock released");
        assert!(path.exists());
        assert!(!lock.exists(), "lock file is released after save");
        assert!(
            !std::fs::read_dir(&dir)
                .expect("read dir")
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().contains(".tmp.")),
            "no temp files may be left behind"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_temp_file_uses_unique_exclusive_names() {
        let dir = temp_dir("unique-tmp");
        let (f1, p1) = create_temp_file(&dir, STORE_FILE).expect("tmp 1");
        let (f2, p2) = create_temp_file(&dir, STORE_FILE).expect("tmp 2");
        assert_ne!(p1, p2, "temp names must be unique");
        assert!(p1.exists() && p2.exists());
        // Names include pid and a counter/time component rather than a fixed `.tmp`.
        assert_ne!(p1.file_name(), Some(std::ffi::OsStr::new("store.enc.tmp")));
        drop(f1);
        drop(f2);
        std::fs::remove_file(&p1).expect("cleanup");
        std::fs::remove_file(&p2).expect("cleanup");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
