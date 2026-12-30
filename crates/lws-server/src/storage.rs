//! JSON-file storage for accounts and scanned outputs.
//!
//! Layout under the data directory:
//!
//! * `accounts.json` — `{"accounts": {<address>: {view_key_hex, start_height,
//!   created_at, scanned_to, generated_locally}}`. `scanned_to` is an
//!   exclusive cursor: every block below it has been scanned for the account.
//! * `outputs/<address>.json` — `{"outputs": [StoredOutput, ...]}` where each
//!   entry is an `OwnedOutput`-equivalent (hex-encoded keys, plus `height` and
//!   the block `timestamp`).
//!
//! Every write goes through [`atomic_write`]: a temp file in the same
//! directory created with mode `0600`, `fsync`, then `rename`. Files are
//! `0600` on Unix because they contain view keys and wallet history. The data
//! directory is created lazily and a missing directory/file is tolerated.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use plugin_xmr::scan::OwnedOutput;
use serde::{Deserialize, Serialize};

use crate::error::LwsError;

/// File name of the account index inside the data directory.
pub const ACCOUNTS_FILE: &str = "accounts.json";
/// Subdirectory holding one outputs file per account.
pub const OUTPUTS_DIR: &str = "outputs";
/// Unix mode for every persisted file.
pub const PRIVATE_FILE_MODE: u32 = 0o600;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// One registered LWS account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    /// Hex-encoded 32-byte view secret (lowercase). Never logged.
    pub view_key_hex: String,
    /// First block height to scan for this account.
    pub start_height: u64,
    /// Registration time (Unix seconds).
    pub created_at: u64,
    /// Exclusive scan cursor: the next block height to scan.
    pub scanned_to: u64,
    /// Echo of the `generated_locally` flag supplied at `/login`.
    #[serde(default)]
    pub generated_locally: bool,
}

/// Contents of `accounts.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountsFile {
    #[serde(default)]
    pub accounts: BTreeMap<String, AccountRecord>,
}

/// A discovered output persisted with its block context.
///
/// Mirrors every field of [`OwnedOutput`] with hex-encoded 32-byte values plus
/// the containing block `height` and optional block `timestamp` (Unix seconds)
/// so transaction history can be reconstructed without extra state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredOutput {
    pub txid: String,
    pub output_index: u32,
    pub amount: u64,
    pub amount_key: String,
    pub mask: String,
    pub one_time_key: String,
    pub tweak: String,
    pub subaddress_major: u32,
    pub subaddress_minor: u32,
    pub unlock_time: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_index: Option<u64>,
    pub commitment: String,
    #[serde(default)]
    pub spent: bool,
    pub height: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u64>,
}

/// Contents of `outputs/<address>.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputsFile {
    #[serde(default)]
    pub outputs: Vec<StoredOutput>,
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    hex::encode(bytes)
}

fn decode_hex32(text: &str, what: &str) -> Result<[u8; 32], LwsError> {
    let bytes = hex::decode(text.trim())
        .map_err(|e| LwsError::Storage(format!("invalid {what} hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(LwsError::Storage(format!(
            "{what} must be 32 bytes (64 hex characters), got {} bytes",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

impl StoredOutput {
    /// Convert a scanned [`OwnedOutput`] into its persisted form.
    pub fn from_owned(output: OwnedOutput, height: u64, timestamp: Option<u64>) -> Self {
        Self {
            txid: encode_hex32(&output.txid),
            output_index: output.output_index,
            amount: output.amount,
            amount_key: encode_hex32(&output.amount_key),
            mask: encode_hex32(&output.mask),
            one_time_key: encode_hex32(&output.one_time_key),
            tweak: encode_hex32(&output.tweak),
            subaddress_major: output.subaddress_major,
            subaddress_minor: output.subaddress_minor,
            unlock_time: output.unlock_time,
            global_index: output.global_index,
            commitment: encode_hex32(&output.commitment),
            spent: output.spent,
            height,
            timestamp,
        }
    }

    /// Convert back into an [`OwnedOutput`].
    pub fn to_owned(&self) -> Result<OwnedOutput, LwsError> {
        Ok(OwnedOutput {
            txid: decode_hex32(&self.txid, "txid")?,
            output_index: self.output_index,
            amount: self.amount,
            amount_key: decode_hex32(&self.amount_key, "amount_key")?,
            mask: decode_hex32(&self.mask, "mask")?,
            one_time_key: decode_hex32(&self.one_time_key, "one_time_key")?,
            tweak: decode_hex32(&self.tweak, "tweak")?,
            subaddress_major: self.subaddress_major,
            subaddress_minor: self.subaddress_minor,
            unlock_time: self.unlock_time,
            global_index: self.global_index,
            commitment: decode_hex32(&self.commitment, "commitment")?,
            spent: self.spent,
        })
    }

    /// Outpoint key used for de-duplication.
    pub fn outpoint(&self) -> (String, u32) {
        (self.txid.to_ascii_lowercase(), self.output_index)
    }
}

/// Return the path of an account's outputs file.
///
/// Addresses are validated base58 strings (ASCII alphanumeric); anything else
/// is rejected so a malformed address can never escape the data directory.
pub fn outputs_path(data_dir: &Path, address: &str) -> Result<PathBuf, LwsError> {
    let address = address.trim();
    if address.is_empty() || !address.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(LwsError::InvalidAddress(
            "address is not a valid base58 string for storage".into(),
        ));
    }
    Ok(data_dir.join(OUTPUTS_DIR).join(format!("{address}.json")))
}

/// Create the data directory (and nothing else) if it does not exist.
pub fn ensure_data_dir(data_dir: &Path) -> Result<(), LwsError> {
    fs::create_dir_all(data_dir)?;
    Ok(())
}

fn temp_path(path: &Path) -> PathBuf {
    let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("lws");
    path.with_file_name(format!(".{name}.tmp.{}.{counter}", std::process::id()))
}

/// Atomically write `bytes` to `path` with mode `0600` (Unix).
///
/// Writes a uniquely named temp file in the destination directory, fsyncs it,
/// then renames it over the target. On any failure the temp file is removed
/// and the previous target file is left untouched.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), LwsError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = temp_path(path);
    {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(PRIVATE_FILE_MODE);
        }
        let mut file = options.open(&tmp)?;
        if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(error.into());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = fs::set_permissions(&tmp, fs::Permissions::from_mode(PRIVATE_FILE_MODE))
        {
            let _ = fs::remove_file(&tmp);
            return Err(error.into());
        }
    }
    if let Err(error) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(error.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Tighten an existing target that may have had broader permissions.
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_FILE_MODE));
    }
    Ok(())
}

/// Load `accounts.json`; a missing directory/file yields an empty index.
pub fn load_accounts(data_dir: &Path) -> Result<AccountsFile, LwsError> {
    let path = data_dir.join(ACCOUNTS_FILE);
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| LwsError::Storage(format!("{}: {e}", path.display()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(AccountsFile::default()),
        Err(error) => Err(error.into()),
    }
}

/// Persist `accounts.json` atomically (`0600`).
pub fn save_accounts(data_dir: &Path, accounts: &AccountsFile) -> Result<(), LwsError> {
    let bytes = serde_json::to_vec_pretty(accounts)?;
    atomic_write(&data_dir.join(ACCOUNTS_FILE), &bytes)
}

/// Load one account's outputs file; missing file yields an empty list.
pub fn load_outputs(data_dir: &Path, address: &str) -> Result<OutputsFile, LwsError> {
    let path = outputs_path(data_dir, address)?;
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| LwsError::Storage(format!("{}: {e}", path.display()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(OutputsFile::default()),
        Err(error) => Err(error.into()),
    }
}

/// Persist one account's outputs file atomically (`0600`).
pub fn save_outputs(data_dir: &Path, address: &str, outputs: &OutputsFile) -> Result<(), LwsError> {
    let path = outputs_path(data_dir, address)?;
    let bytes = serde_json::to_vec_pretty(outputs)?;
    atomic_write(&path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "gullbur-lws-storage-{name}-{}-{counter}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn sample_owned() -> OwnedOutput {
        OwnedOutput {
            txid: [0xab; 32],
            output_index: 3,
            amount: 1_234_567,
            amount_key: [0x01; 32],
            mask: [0x02; 32],
            one_time_key: [0x03; 32],
            tweak: [0x04; 32],
            subaddress_major: 0,
            subaddress_minor: 1,
            unlock_time: 42,
            global_index: Some(777),
            commitment: [0x05; 32],
            spent: false,
        }
    }

    #[test]
    fn stored_output_round_trips_through_owned_output() {
        let owned = sample_owned();
        let stored = StoredOutput::from_owned(owned.clone(), 123, Some(1_700_000_000));
        assert_eq!(stored.txid, "ab".repeat(32));
        assert_eq!(stored.height, 123);
        assert_eq!(stored.timestamp, Some(1_700_000_000));
        assert_eq!(stored.to_owned().expect("to_owned"), owned);
        assert_eq!(stored.outpoint(), ("ab".repeat(32), 3));
    }

    #[test]
    fn stored_output_rejects_bad_hex() {
        let mut stored = StoredOutput::from_owned(sample_owned(), 1, None);
        stored.txid = "zz".into();
        assert!(matches!(stored.to_owned(), Err(LwsError::Storage(_))));
        stored.txid = "ab".into();
        assert!(matches!(stored.to_owned(), Err(LwsError::Storage(_))));
    }

    #[test]
    fn missing_data_dir_is_tolerated_and_created_on_save() {
        let dir = temp_dir("missing");
        assert!(!dir.exists());
        let accounts = load_accounts(&dir).expect("missing accounts file is empty");
        assert!(accounts.accounts.is_empty());
        let outputs = load_outputs(&dir, "4Address").expect("missing outputs file is empty");
        assert!(outputs.outputs.is_empty());

        ensure_data_dir(&dir).expect("create data dir");
        assert!(dir.is_dir());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn accounts_round_trip_and_persist_mode_0600() {
        let dir = temp_dir("accounts");
        ensure_data_dir(&dir).expect("data dir");
        let mut accounts = AccountsFile::default();
        accounts.accounts.insert(
            "4Addr".into(),
            AccountRecord {
                view_key_hex: "11".repeat(32),
                start_height: 10,
                created_at: 1_700_000_000,
                scanned_to: 15,
                generated_locally: true,
            },
        );
        save_accounts(&dir, &accounts).expect("save accounts");
        let loaded = load_accounts(&dir).expect("load accounts");
        assert_eq!(loaded, accounts);

        let path = dir.join(ACCOUNTS_FILE);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "accounts.json must be mode 0600");
        }
        // No temp file is left behind.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn outputs_round_trip_and_atomic_overwrite() {
        let dir = temp_dir("outputs");
        let address = "4AddressForTest";
        let first = OutputsFile {
            outputs: vec![StoredOutput::from_owned(sample_owned(), 123, Some(1))],
        };
        save_outputs(&dir, address, &first).expect("save outputs");
        assert_eq!(
            load_outputs(&dir, address).expect("load outputs"),
            first,
            "first save round-trips"
        );

        let mut second_owned = sample_owned();
        second_owned.output_index = 9;
        let second = OutputsFile {
            outputs: vec![
                StoredOutput::from_owned(sample_owned(), 123, Some(1)),
                StoredOutput::from_owned(second_owned, 124, None),
            ],
        };
        save_outputs(&dir, address, &second).expect("overwrite outputs");
        let loaded = load_outputs(&dir, address).expect("load overwritten");
        assert_eq!(loaded.outputs.len(), 2);
        assert_eq!(loaded, second);

        let path = outputs_path(&dir, address).expect("outputs path");
        assert!(path.starts_with(dir.join(OUTPUTS_DIR)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "outputs file must be mode 0600");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn outputs_path_rejects_path_traversal() {
        let dir = Path::new("/tmp/lws");
        assert!(outputs_path(dir, "../escape").is_err());
        assert!(outputs_path(dir, "").is_err());
        assert!(outputs_path(dir, "4ValidAddress").is_ok());
    }

    #[test]
    fn atomic_write_replaces_existing_content() {
        let dir = temp_dir("atomic");
        let path = dir.join("file.json");
        atomic_write(&path, b"first").expect("first write");
        atomic_write(&path, b"second").expect("second write");
        assert_eq!(fs::read(&path).expect("read"), b"second");
        let _ = fs::remove_dir_all(&dir);
    }
}
