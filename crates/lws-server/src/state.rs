//! In-memory LWS state, backed by [`crate::storage`] JSON files.
//!
//! The server keeps the per-account scan cursor and discovered outputs in
//! memory (loaded at startup) and persists every mutation atomically. All
//! methods take a short-lived `std::sync::Mutex` and never hold it across an
//! `.await`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use plugin_xmr::decode_standard_address_pub;
use tokio::sync::{Notify, Semaphore};

use crate::daemon::DaemonClient;
use crate::error::LwsError;
use crate::storage::{self, AccountRecord, AccountsFile, OutputsFile, StoredOutput};

/// Confirmations required before an output counts as unlocked/spendable.
pub const TRANSFER_LOCK_CONFIRMATIONS: u64 = 10;
/// Default fee-per-byte reported by `/get_unspent_outs` (piconero).
pub const DEFAULT_PER_BYTE_FEE: u64 = 20_000;
/// Default fee quantization mask reported by `/get_unspent_outs`.
pub const FEE_MASK: u64 = 10_000;
/// Default maximum number of blocks a single scan pass may cover per account
/// (a requested `start_height` below `tip - window` is clamped up to the floor).
pub const DEFAULT_MAX_SCAN_WINDOW: u64 = 20_000;
/// Default maximum number of registered accounts.
pub const DEFAULT_MAX_ACCOUNTS: usize = 1024;

/// Resource limits for the LWS server. Configurable via
/// [`AppState::open_with_limits`] (the binary exposes `--max-scan-window`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LwsLimits {
    /// Maximum block span a newly registered account may look back from the
    /// tip (`start_height >= tip - max_scan_window`).
    pub max_scan_window: u64,
    /// Cap on registered accounts (unauthenticated `/login` can create).
    pub max_accounts: usize,
    /// Maximum HTTP request body size in bytes.
    pub max_request_bytes: usize,
    /// Maximum `/get_random_outs` request body size in bytes.
    pub max_random_outs_request_bytes: usize,
    /// Maximum entries in a `/get_random_outs` `amounts` array.
    pub max_random_outs_amounts: usize,
    /// Maximum `/get_random_outs` `count` value.
    pub max_random_outs_count: u64,
    /// Maximum `tx_as_hex` length in bytes (hex characters) for `/submit_tx`.
    pub max_tx_hex_bytes: usize,
    /// Maximum concurrent daemon proxy calls (`/get_random_outs`, `/submit_tx`).
    pub max_concurrent_proxy: usize,
    /// Timeout in seconds for a single daemon proxy call.
    pub proxy_timeout_secs: u64,
    /// Sliding-window request cap per minute for unauthenticated `/login`.
    pub login_requests_per_minute: u32,
    /// Sliding-window request cap per minute for daemon proxy routes.
    pub proxy_requests_per_minute: u32,
}

impl Default for LwsLimits {
    fn default() -> Self {
        Self {
            max_scan_window: DEFAULT_MAX_SCAN_WINDOW,
            max_accounts: DEFAULT_MAX_ACCOUNTS,
            max_request_bytes: 2 * 1024 * 1024,
            max_random_outs_request_bytes: 16 * 1024,
            max_random_outs_amounts: 16,
            max_random_outs_count: 64,
            max_tx_hex_bytes: 1_048_576,
            max_concurrent_proxy: 16,
            proxy_timeout_secs: 25,
            login_requests_per_minute: 60,
            proxy_requests_per_minute: 240,
        }
    }
}

/// Balance-relevant view of one account (`/get_address_info`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressInfo {
    pub locked_funds: u64,
    pub total_received: u64,
    pub total_sent: u64,
    pub scanned_height: u64,
    pub scanned_block_height: u64,
    pub start_height: u64,
    pub transaction_height: u64,
    pub blockchain_height: u64,
}

/// One transaction row for `/get_address_txs`, aggregated from owned outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxSummary {
    pub id: u64,
    pub hash: String,
    pub timestamp: Option<u64>,
    pub total_received: u64,
    pub total_sent: u64,
    pub fee: Option<u64>,
    pub unlock_time: u64,
    pub height: u64,
    pub coinbase: bool,
    pub mempool: bool,
    pub mixin: u32,
}

/// History + scan state for one account (`/get_address_txs`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressTxs {
    pub total_received: u64,
    pub scanned_height: u64,
    pub scanned_block_height: u64,
    pub start_height: u64,
    pub transaction_height: u64,
    pub blockchain_height: u64,
    pub transactions: Vec<TxSummary>,
}

struct Store {
    accounts: BTreeMap<String, AccountRecord>,
    outputs: BTreeMap<String, Vec<StoredOutput>>,
    /// Daemon `get_info.height` (blocks = top block height + 1), last seen.
    chain_height: u64,
}

struct RateWindow {
    started: Option<Instant>,
    count: u32,
}

impl RateWindow {
    fn allow(&mut self, limit: u32) -> bool {
        if limit == 0 {
            return false;
        }
        let now = Instant::now();
        match self.started {
            Some(start) if now.duration_since(start) < Duration::from_secs(60) => {
                if self.count >= limit {
                    false
                } else {
                    self.count = self.count.saturating_add(1);
                    true
                }
            }
            _ => {
                self.started = Some(now);
                self.count = 1;
                true
            }
        }
    }
}

struct RateState {
    login: RateWindow,
    proxy: RateWindow,
}

impl Default for RateState {
    fn default() -> Self {
        Self {
            login: RateWindow {
                started: None,
                count: 0,
            },
            proxy: RateWindow {
                started: None,
                count: 0,
            },
        }
    }
}

struct Inner {
    data_dir: PathBuf,
    daemon_url: String,
    daemon: DaemonClient,
    store: Mutex<Store>,
    scan_notify: Notify,
    limits: LwsLimits,
    rate: Mutex<RateState>,
    proxy_permits: Arc<Semaphore>,
}

/// Shared handle to the LWS server state. Cheap to clone.
#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

/// Current Unix time in seconds (saturating to 0 before the epoch).
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Validate a standard Monero address on mainnet (`0x12`), stagenet (`0x18`)
/// or testnet (`0x35`). Rejects bad checksums, subaddresses and integrated
/// addresses.
pub fn validate_standard_address(address: &str) -> Result<(), LwsError> {
    decode_standard_address_pub(address.trim(), "")
        .map(|_| ())
        .map_err(|error| LwsError::InvalidAddress(error.to_string()))
}

/// Normalise and validate a view key hex string (64 hex chars, canonical
/// scalar). Returns the lowercase hex form. Error messages never include the
/// key value.
pub fn normalize_view_key(view_key_hex: &str) -> Result<String, LwsError> {
    let normalized = view_key_hex.trim().to_ascii_lowercase();
    if normalized.len() != 64 {
        return Err(LwsError::InvalidViewKey(
            "view key must be 64 hex characters".into(),
        ));
    }
    let bytes = hex::decode(&normalized)
        .map_err(|_| LwsError::InvalidViewKey("view key is not valid hex".into()))?;
    let mut array = [0u8; 32];
    if bytes.len() != 32 {
        return Err(LwsError::InvalidViewKey(
            "view key must decode to 32 bytes".into(),
        ));
    }
    array.copy_from_slice(&bytes);
    if Scalar::from_canonical_bytes(array).into_option().is_none() {
        return Err(LwsError::InvalidViewKey(
            "view key is not a canonical scalar".into(),
        ));
    }
    Ok(normalized)
}

/// Verify that `view_key * G` equals the view public key encoded in the
/// standard address. Rejecting a mismatch stops an unauthenticated caller from
/// registering a victim's address with a bogus view key (which would lock the
/// real owner out with a 403 forever after).
pub fn verify_view_key_matches_address(address: &str, view_key_hex: &str) -> Result<(), LwsError> {
    let (_spend_bytes, view_bytes) = decode_standard_address_pub(address.trim(), "")
        .map_err(|error| LwsError::InvalidAddress(error.to_string()))?;
    let view_scalar = parse_view_scalar(view_key_hex)?;
    let derived = (ED25519_BASEPOINT_POINT * view_scalar)
        .compress()
        .to_bytes();
    if derived != view_bytes {
        return Err(LwsError::InvalidViewKey(
            "view key does not match the address view public key".into(),
        ));
    }
    Ok(())
}

/// Parse a validated view key hex string into its scalar.
pub fn parse_view_scalar(view_key_hex: &str) -> Result<Scalar, LwsError> {
    let normalized = normalize_view_key(view_key_hex)?;
    let bytes = hex::decode(&normalized)
        .map_err(|_| LwsError::InvalidViewKey("view key is not valid hex".into()))?;
    let mut array = [0u8; 32];
    if bytes.len() != 32 {
        return Err(LwsError::InvalidViewKey(
            "view key must decode to 32 bytes".into(),
        ));
    }
    array.copy_from_slice(&bytes);
    Scalar::from_canonical_bytes(array)
        .into_option()
        .ok_or_else(|| LwsError::InvalidViewKey("view key is not a canonical scalar".into()))
}

/// Whether an output is locked (not yet spendable) at the given chain state.
///
/// * An output needs [`TRANSFER_LOCK_CONFIRMATIONS`] confirmations, where
///   `chain_height` is the daemon `get_info.height` (blocks) and the containing
///   block is at `output.height`, so confirmations = `chain_height - height`.
/// * `unlock_time == 0` means no time lock; values below 500,000,000 are block
///   heights (unlocked once the top height reaches it); larger values are Unix
///   timestamps (unlocked once `now_unix` reaches it).
pub fn is_output_locked(output: &StoredOutput, chain_height: u64, now_unix: u64) -> bool {
    let confirmations = chain_height.saturating_sub(output.height);
    if confirmations < TRANSFER_LOCK_CONFIRMATIONS {
        return true;
    }
    match output.unlock_time {
        0 => false,
        unlock_height if unlock_height < 500_000_000 => chain_height <= unlock_height,
        unlock_timestamp => unlock_timestamp > now_unix,
    }
}

/// Format Unix seconds as the ISO-8601 UTC string LWS expects
/// (`YYYY-MM-DDTHH:MM:SSZ`). Pure.
pub fn format_timestamp(unix_seconds: u64) -> String {
    let days = (unix_seconds / 86_400) as i64;
    let seconds_of_day = unix_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Days since 1970-01-01 to proleptic Gregorian `(year, month, day)`
/// (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

impl AppState {
    /// Open (or create) the data directory and load all persisted accounts and
    /// outputs with default [`LwsLimits`].
    pub fn open(data_dir: impl Into<PathBuf>, daemon_url: &str) -> Result<Self, LwsError> {
        Self::open_with_limits(data_dir, daemon_url, LwsLimits::default())
    }

    /// Open (or create) the data directory using explicit resource limits.
    pub fn open_with_limits(
        data_dir: impl Into<PathBuf>,
        daemon_url: &str,
        limits: LwsLimits,
    ) -> Result<Self, LwsError> {
        Self::open_with_proxy(data_dir, daemon_url, None, limits)
    }

    /// Open (or create) the data directory with an optional SOCKS5 proxy for
    /// all daemon traffic.
    pub fn open_with_proxy(
        data_dir: impl Into<PathBuf>,
        daemon_url: &str,
        proxy: Option<&str>,
        limits: LwsLimits,
    ) -> Result<Self, LwsError> {
        if limits.max_concurrent_proxy == 0 {
            return Err(LwsError::BadRequest(
                "max_concurrent_proxy must be at least 1".into(),
            ));
        }
        let data_dir = data_dir.into();
        storage::ensure_data_dir(&data_dir)?;
        let accounts_file = storage::load_accounts(&data_dir)?;
        let mut outputs = BTreeMap::new();
        for address in accounts_file.accounts.keys() {
            let outputs_file = storage::load_outputs(&data_dir, address)?;
            outputs.insert(address.clone(), outputs_file.outputs);
        }
        let daemon = DaemonClient::new_with_proxy(daemon_url, proxy)?;
        let daemon_url = daemon_url.trim().trim_end_matches('/').to_string();
        Ok(Self {
            inner: Arc::new(Inner {
                data_dir,
                daemon_url,
                daemon,
                store: Mutex::new(Store {
                    accounts: accounts_file.accounts,
                    outputs,
                    chain_height: 0,
                }),
                scan_notify: Notify::new(),
                proxy_permits: Arc::new(Semaphore::new(limits.max_concurrent_proxy)),
                limits,
                rate: Mutex::new(RateState::default()),
            }),
        })
    }

    /// Resource limits in effect for this server.
    pub fn limits(&self) -> &LwsLimits {
        &self.inner.limits
    }

    /// Maximum scan window (blocks) for newly registered accounts.
    pub fn max_scan_window(&self) -> u64 {
        self.inner.limits.max_scan_window
    }

    /// Consume one `/login` rate-limit token (`RateLimited` when exhausted).
    pub fn check_login_rate(&self) -> Result<(), LwsError> {
        let allowed = {
            let mut rate = self
                .inner
                .rate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            rate.login
                .allow(self.inner.limits.login_requests_per_minute)
        };
        if allowed {
            Ok(())
        } else {
            Err(LwsError::RateLimited(
                "/login rate limit exceeded; try again later".into(),
            ))
        }
    }

    /// Consume one daemon-proxy rate-limit token.
    pub fn check_proxy_rate(&self) -> Result<(), LwsError> {
        let allowed = {
            let mut rate = self
                .inner
                .rate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            rate.proxy
                .allow(self.inner.limits.proxy_requests_per_minute)
        };
        if allowed {
            Ok(())
        } else {
            Err(LwsError::RateLimited(
                "proxy rate limit exceeded; try again later".into(),
            ))
        }
    }

    async fn run_proxy_call<F, T>(&self, future: F) -> Result<T, LwsError>
    where
        F: std::future::Future<Output = Result<T, LwsError>>,
    {
        let permit = self
            .inner
            .proxy_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                LwsError::Overloaded("too many concurrent daemon proxy requests".into())
            })?;
        let timeout = Duration::from_secs(self.inner.limits.proxy_timeout_secs.max(1));
        let result = tokio::time::timeout(timeout, future)
            .await
            .map_err(|_| LwsError::Daemon("daemon proxy request timed out".into()))?;
        drop(permit);
        result
    }

    /// Bounded, timed proxy for `/get_random_outs` (validated params only).
    pub async fn proxy_get_outs(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, LwsError> {
        self.run_proxy_call(self.inner.daemon.get_outs(body)).await
    }

    /// Bounded, timed proxy for `/submit_tx`.
    pub async fn proxy_send_raw_transaction(
        &self,
        tx_as_hex: &str,
    ) -> Result<serde_json::Value, LwsError> {
        self.run_proxy_call(self.inner.daemon.send_raw_transaction(tx_as_hex))
            .await
    }

    /// Data directory on disk.
    pub fn data_dir(&self) -> &Path {
        &self.inner.data_dir
    }

    /// Configured daemon URL (normalised, no trailing slash).
    pub fn daemon_url(&self) -> &str {
        &self.inner.daemon_url
    }

    /// Daemon client.
    pub fn daemon(&self) -> &DaemonClient {
        &self.inner.daemon
    }

    fn lock_store(&self) -> MutexGuard<'_, Store> {
        self.inner
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Last observed daemon `get_info.height` (blocks; 0 until first sync).
    pub fn chain_height(&self) -> u64 {
        self.lock_store().chain_height
    }

    /// Record the daemon `get_info.height` (in-memory; not persisted).
    pub fn set_chain_height(&self, height: u64) {
        self.lock_store().chain_height = height;
    }

    /// Query the daemon tip and store it in memory.
    pub async fn refresh_chain_height(&self) -> Result<u64, LwsError> {
        let height = self.inner.daemon.get_info_height().await?;
        self.set_chain_height(height);
        Ok(height)
    }

    /// Wake the sync worker for an immediate scan.
    pub fn notify_scan(&self) {
        self.inner.scan_notify.notify_one();
    }

    /// Wait until [`AppState::notify_scan`] is called.
    pub async fn wait_notified(&self) {
        self.inner.scan_notify.notified().await;
    }

    /// Snapshot of all registered accounts (address, record).
    pub fn accounts_snapshot(&self) -> Vec<(String, AccountRecord)> {
        self.lock_store()
            .accounts
            .iter()
            .map(|(address, record)| (address.clone(), record.clone()))
            .collect()
    }

    /// Look up one account record.
    pub fn account(&self, address: &str) -> Option<AccountRecord> {
        self.lock_store().accounts.get(address.trim()).cloned()
    }

    /// Register an account (`/login` semantics).
    ///
    /// Returns `(record, new_address)`. An existing account is returned only
    /// when the view key matches; an unknown account is created only when
    /// `create_account` is true. `start_height` is the first block to scan
    /// and also initialises the exclusive cursor `scanned_to`.
    pub fn register_account(
        &self,
        address: &str,
        view_key_hex: &str,
        create_account: bool,
        generated_locally: bool,
        start_height: u64,
    ) -> Result<(AccountRecord, bool), LwsError> {
        let address = address.trim();
        validate_standard_address(address)?;
        let view_key_hex = normalize_view_key(view_key_hex)?;
        verify_view_key_matches_address(address, &view_key_hex)?;
        // Bound the lookback window and account count for the unauthenticated
        // registration surface.
        let floor = self
            .chain_height()
            .saturating_sub(1)
            .saturating_sub(self.inner.limits.max_scan_window);
        let start_height = start_height.max(floor);
        let mut store = self.lock_store();
        if let Some(existing) = store.accounts.get(address) {
            if existing.view_key_hex != view_key_hex {
                return Err(LwsError::Forbidden(
                    "view key does not match the registered account".into(),
                ));
            }
            return Ok((existing.clone(), false));
        }
        if !create_account {
            return Err(LwsError::Forbidden(
                "no account registered for this address".into(),
            ));
        }
        if store.accounts.len() >= self.inner.limits.max_accounts {
            return Err(LwsError::RateLimited(
                "maximum number of registered accounts reached".into(),
            ));
        }
        let record = AccountRecord {
            view_key_hex,
            start_height,
            created_at: now_unix(),
            scanned_to: start_height,
            generated_locally,
        };
        let mut next_accounts = store.accounts.clone();
        next_accounts.insert(address.to_string(), record.clone());
        storage::save_accounts(
            &self.inner.data_dir,
            &AccountsFile {
                accounts: next_accounts.clone(),
            },
        )?;
        store.accounts = next_accounts;
        Ok((record, true))
    }

    /// Check `(address, view_key)` credentials against the registered account.
    /// Unknown address or mismatched view key is `Forbidden`.
    pub fn authorize(&self, address: &str, view_key_hex: &str) -> Result<AccountRecord, LwsError> {
        let address = address.trim();
        let view_key_hex = normalize_view_key(view_key_hex)?;
        let store = self.lock_store();
        match store.accounts.get(address) {
            None => Err(LwsError::Forbidden(
                "no account registered for this address".into(),
            )),
            Some(record) if record.view_key_hex != view_key_hex => Err(LwsError::Forbidden(
                "view key does not match the registered account".into(),
            )),
            Some(record) => Ok(record.clone()),
        }
    }

    /// Store newly discovered outputs for an account without moving the scan
    /// cursor (used by tests and manual seeding). Returns how many were newly
    /// added (duplicates by `(txid, output_index)` are ignored).
    pub fn add_outputs(
        &self,
        address: &str,
        new_outputs: &[StoredOutput],
    ) -> Result<usize, LwsError> {
        self.store_outputs(address, new_outputs, None)
    }

    /// Store newly discovered outputs and advance the account's exclusive scan
    /// cursor to at least `scanned_to` (idempotent; deduped by outpoint).
    pub fn record_scanned(
        &self,
        address: &str,
        new_outputs: &[StoredOutput],
        scanned_to: u64,
    ) -> Result<usize, LwsError> {
        self.store_outputs(address, new_outputs, Some(scanned_to))
    }

    fn store_outputs(
        &self,
        address: &str,
        new_outputs: &[StoredOutput],
        scanned_to: Option<u64>,
    ) -> Result<usize, LwsError> {
        let address = address.trim();
        let mut store = self.lock_store();
        if !store.accounts.contains_key(address) {
            return Err(LwsError::Forbidden(
                "no account registered for this address".into(),
            ));
        }
        let mut next_outputs = store.outputs.get(address).cloned().unwrap_or_default();
        let mut added = 0usize;
        for output in new_outputs {
            let outpoint = output.outpoint();
            if next_outputs
                .iter()
                .any(|existing| existing.outpoint() == outpoint)
            {
                continue;
            }
            next_outputs.push(output.clone());
            added += 1;
        }
        next_outputs.sort_by(|left, right| {
            (left.height, left.txid.as_str(), left.output_index).cmp(&(
                right.height,
                right.txid.as_str(),
                right.output_index,
            ))
        });
        // Outputs first, then the cursor. A crash between the two writes makes
        // the next scan re-scan a chunk (deduped by outpoint), never loses data.
        storage::save_outputs(
            &self.inner.data_dir,
            address,
            &OutputsFile {
                outputs: next_outputs.clone(),
            },
        )?;
        if let Some(cursor) = scanned_to {
            let mut next_accounts = store.accounts.clone();
            if let Some(record) = next_accounts.get_mut(address)
                && cursor > record.scanned_to
            {
                record.scanned_to = cursor;
            }
            storage::save_accounts(
                &self.inner.data_dir,
                &AccountsFile {
                    accounts: next_accounts.clone(),
                },
            )?;
            store.accounts = next_accounts;
        }
        store.outputs.insert(address.to_string(), next_outputs);
        Ok(added)
    }

    /// Stored outputs for an account (all, including spent/locked).
    pub fn outputs(&self, address: &str) -> Vec<StoredOutput> {
        self.lock_store()
            .outputs
            .get(address.trim())
            .cloned()
            .unwrap_or_default()
    }

    /// Unspent outputs for `/get_unspent_outs` (all received outputs not marked
    /// spent; the LWS has no spend keys and cannot detect spends itself).
    pub fn unspent_outputs(&self, address: &str) -> Option<Vec<StoredOutput>> {
        let store = self.lock_store();
        store.accounts.get(address.trim())?;
        let outputs = store
            .outputs
            .get(address.trim())
            .cloned()
            .unwrap_or_default();
        Some(outputs.into_iter().filter(|output| !output.spent).collect())
    }

    /// Compute `/get_address_info` for a registered account.
    pub fn address_info(&self, address: &str) -> Option<AddressInfo> {
        let store = self.lock_store();
        let record = store.accounts.get(address.trim())?;
        let outputs = store
            .outputs
            .get(address.trim())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let chain_height = store.chain_height;
        let now = now_unix();
        let total_received = outputs
            .iter()
            .fold(0u64, |total, output| total.saturating_add(output.amount));
        let total_sent = outputs
            .iter()
            .filter(|output| output.spent)
            .fold(0u64, |total, output| total.saturating_add(output.amount));
        let locked_funds = outputs
            .iter()
            .filter(|output| !output.spent && is_output_locked(output, chain_height, now))
            .fold(0u64, |total, output| total.saturating_add(output.amount));
        let scanned = record.scanned_to.saturating_sub(1);
        Some(AddressInfo {
            locked_funds,
            total_received,
            total_sent,
            scanned_height: scanned,
            scanned_block_height: scanned,
            start_height: record.start_height,
            transaction_height: scanned,
            blockchain_height: chain_height,
        })
    }

    /// Compute `/get_address_txs` for a registered account. One transaction
    /// row per txid, newest first, aggregated from the stored owned outputs.
    pub fn address_txs(&self, address: &str) -> Option<AddressTxs> {
        let store = self.lock_store();
        let record = store.accounts.get(address.trim())?;
        let outputs = store
            .outputs
            .get(address.trim())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let chain_height = store.chain_height;

        struct Accumulator {
            height: u64,
            timestamp: Option<u64>,
            total_received: u64,
            total_sent: u64,
            unlock_time: u64,
        }
        let mut by_txid: BTreeMap<String, Accumulator> = BTreeMap::new();
        let mut total_received = 0u64;
        for output in outputs {
            total_received = total_received.saturating_add(output.amount);
            let hash = output.txid.to_ascii_lowercase();
            let entry = by_txid.entry(hash).or_insert_with(|| Accumulator {
                height: output.height,
                timestamp: output.timestamp,
                total_received: 0,
                total_sent: 0,
                unlock_time: output.unlock_time,
            });
            entry.height = entry.height.min(output.height);
            if entry.timestamp.is_none() {
                entry.timestamp = output.timestamp;
            }
            entry.unlock_time = entry.unlock_time.max(output.unlock_time);
            entry.total_received = entry.total_received.saturating_add(output.amount);
            if output.spent {
                entry.total_sent = entry.total_sent.saturating_add(output.amount);
            }
        }

        let mut rows: Vec<TxSummary> = by_txid
            .into_iter()
            .map(|(hash, entry)| TxSummary {
                id: 0,
                hash,
                timestamp: entry.timestamp,
                total_received: entry.total_received,
                total_sent: entry.total_sent,
                fee: None,
                unlock_time: entry.unlock_time,
                height: entry.height,
                coinbase: false,
                mempool: false,
                mixin: 0,
            })
            .collect();
        rows.sort_by(|left, right| {
            right
                .height
                .cmp(&left.height)
                .then_with(|| right.hash.cmp(&left.hash))
        });
        for (index, row) in rows.iter_mut().enumerate() {
            row.id = u64::try_from(index).unwrap_or(u64::MAX).saturating_add(1);
        }

        let scanned = record.scanned_to.saturating_sub(1);
        Some(AddressTxs {
            total_received,
            scanned_height: scanned,
            scanned_block_height: scanned,
            start_height: record.start_height,
            transaction_height: scanned,
            blockchain_height: chain_height,
            transactions: rows,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_output(amount: u64, height: u64, unlock_time: u64, spent: bool) -> StoredOutput {
        StoredOutput {
            txid: "aa".repeat(32),
            output_index: 0,
            amount,
            amount_key: "00".repeat(32),
            mask: "00".repeat(32),
            one_time_key: "00".repeat(32),
            tweak: "00".repeat(32),
            subaddress_major: 0,
            subaddress_minor: 0,
            unlock_time,
            global_index: None,
            commitment: "00".repeat(32),
            spent,
            height,
            timestamp: Some(1_751_229_872),
        }
    }

    #[test]
    fn format_timestamp_matches_iso8601_utc() {
        assert_eq!(format_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_timestamp(1_751_229_872), "2025-06-29T20:44:32Z");
        assert_eq!(format_timestamp(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_timestamp(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn output_lock_respects_confirmations_and_unlock_time() {
        // chain_height = blocks; confirmations = chain_height - height.
        let unlocked = sample_output(100, 90, 0, false);
        let fresh = sample_output(200, 91, 0, false);
        let height_locked = sample_output(300, 10, 100, false);
        let time_locked = sample_output(400, 10, 2_000_000_000, false);
        assert!(!is_output_locked(&unlocked, 100, 1_900_000_000));
        assert!(is_output_locked(&fresh, 100, 1_900_000_000));
        assert!(is_output_locked(&height_locked, 100, 1_900_000_000));
        assert!(!is_output_locked(&height_locked, 101, 1_900_000_000));
        assert!(is_output_locked(&time_locked, 100, 1_900_000_000));
        assert!(!is_output_locked(&time_locked, 100, 2_000_000_000));
    }

    #[test]
    fn view_key_validation_never_echoes_the_key() {
        let secret = Scalar::from(7u64).to_bytes();
        let hex_key = hex::encode(secret);
        assert_eq!(
            normalize_view_key(&format!("  {}  ", hex_key)).expect("normalize"),
            hex_key
        );
        assert!(parse_view_scalar(&hex_key).is_ok());

        let long_bad = "nothex".repeat(10);
        for bad in ["", "zz", "abcd", long_bad.as_str()] {
            let error = normalize_view_key(bad).expect_err("bad key rejected");
            assert!(matches!(error, LwsError::InvalidViewKey(_)));
            if !bad.is_empty() {
                assert!(
                    !error.to_string().contains(bad),
                    "error leaked input: {error}"
                );
            }
        }
    }
}
