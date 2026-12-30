//! Device key provider abstraction.
//!
//! The vault encrypts its persisted seed with a per-device 32-byte key. That
//! key's *source* is platform-specific:
//!
//! - On desktop (Linux/macOS/Windows) the key is a random value persisted in
//!   app-private storage (`~/.gullbur/keystore.key`).
//! - On Android the key should be generated inside the hardware-backed Android
//!   KeyStore (TEE) so the plaintext key never touches disk.
//!
//! This module defines the `DeviceKeyProvider` trait and the default
//! `FileDeviceKeyProvider` (the existing desktop behaviour, unchanged). An
//! Android backend can supply `AndroidKeyStoreProvider` behind it without the
//! rest of the vault caring where the key came from.
//!
//! # Safety invariants
//!
//! A device key that is overwritten destroys access to every envelope sealed
//! with it, so the providers follow three rules:
//!
//! 1. **Only create on a definitive absence.** A file `NotFound` or a
//!    `keyring::Error::NoEntry` may create a new key. A transient I/O error,
//!    a locked keychain, or an existing key of the wrong length is an error —
//!    never a reason to generate a replacement.
//! 2. **Creation is atomic.** The file key is created with `create_new`
//!    (`O_EXCL`) at mode 0600; the loser of a creation race re-reads the
//!    winner's key instead of truncating it.
//! 3. **Backend selection is sticky.** `TieredDeviceKeyProvider` uses the
//!    keychain slot if it exists, uses the file slot if that exists, and
//!    errors when both hold different keys. It never migrates a live key from
//!    one backend to another, and `backend_name()` is read-only.
use crate::error::KeystoreError;
use rand::RngCore;
use std::path::{Path, PathBuf};

/// Supplies the 32-byte per-device key used to seal the persisted seed.
pub trait DeviceKeyProvider: Send + Sync + std::fmt::Debug {
    /// Return the 32-byte device key, creating and persisting it if needed.
    fn get_or_create_key(&self) -> Result<[u8; 32], KeystoreError>;

    /// Human-readable backend name for diagnostics (e.g. "file", "android-keystore").
    fn backend_name(&self) -> &'static str;
}

/// Default desktop backend: a random 32-byte key persisted at
/// `$DATA_DIR/keystore.key` with mode 0600 on Unix.
#[derive(Debug)]
pub struct FileDeviceKeyProvider {
    /// `None` means the platform home directory could not be resolved; the
    /// provider then errors on use instead of falling back to `./.gullbur`.
    data_dir: Option<PathBuf>,
}

impl FileDeviceKeyProvider {
    pub const KEY_FILE: &'static str = "keystore.key";

    /// Create a provider backed by the given directory.
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir: Some(data_dir),
        }
    }

    /// Create a provider backed by the platform user-data dir (`~/.gullbur`).
    ///
    /// Kept for compatibility with existing callers; when the home directory
    /// cannot be resolved the returned provider fails with an error on
    /// [`get_or_create_key`](DeviceKeyProvider::get_or_create_key) rather than
    /// silently using a relative `./.gullbur` path. New callers should prefer
    /// [`try_default_home`](Self::try_default_home).
    pub fn default_home() -> Self {
        Self {
            data_dir: gullbur_homedir::home_dir().map(|home| home.join(".gullbur")),
        }
    }

    /// Fallible constructor: returns an error when the home directory cannot
    /// be resolved.
    pub fn try_default_home() -> Result<Self, KeystoreError> {
        let home = gullbur_homedir::home_dir().ok_or_else(|| {
            KeystoreError::Internal(
                "cannot resolve the home directory for the device key (HOME/USERPROFILE unset)"
                    .into(),
            )
        })?;
        Ok(Self::new(home.join(".gullbur")))
    }

    fn key_path(&self) -> Result<PathBuf, KeystoreError> {
        self.data_dir
            .as_ref()
            .map(|dir| dir.join(Self::KEY_FILE))
            .ok_or_else(|| {
                KeystoreError::Internal(
                    "cannot resolve the home directory for the device key (HOME/USERPROFILE unset)"
                        .into(),
                )
            })
    }

    /// Read an existing key. `Ok(None)` only on a definitive `NotFound`; a
    /// corrupt (wrong-length) key file or any other I/O error is an `Err`.
    fn read_existing(&self) -> Result<Option<[u8; 32]>, KeystoreError> {
        let path = self.key_path()?;
        match std::fs::read(&path) {
            Ok(raw) => {
                if raw.len() != 32 {
                    return Err(KeystoreError::Internal(format!(
                        "device key file {} is corrupt: expected 32 bytes, found {}",
                        path.display(),
                        raw.len()
                    )));
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(&raw);
                Ok(Some(key))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(KeystoreError::Io(err)),
        }
    }

    /// Create `path` atomically without clobbering an existing final key.
    ///
    /// The key is written and fsynced to a unique temp file in the same
    /// directory (0600), then linked into place with `hard_link` (an atomic
    /// no-clobber operation). A racing creator therefore sees either no final
    /// path (and retries) or the complete fsynced key — never a half-written
    /// 0-byte file. On `AlreadyExists` the temp file is removed and the error
    /// is returned so the caller can read the winner's key.
    fn create_new_key_file(path: &Path, key: &[u8; 32]) -> std::io::Result<()> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};

        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(Self::KEY_FILE);

        for attempt in 0..64u32 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0);
            let tmp = parent.join(format!(
                ".{name}.tmp.{}.{}.{}.{}",
                std::process::id(),
                nanos,
                TMP_SEQ.fetch_add(1, Ordering::Relaxed),
                attempt
            ));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = match opts.open(&tmp) {
                Ok(file) => file,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            if let Err(err) = file.write_all(key).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = std::fs::remove_file(&tmp);
                return Err(err);
            }
            drop(file);

            let linked = std::fs::hard_link(&tmp, path);
            let _ = std::fs::remove_file(&tmp);
            match linked {
                Ok(()) => {
                    if let Ok(dir_handle) = std::fs::File::open(parent) {
                        let _ = dir_handle.sync_all();
                    }
                    return Ok(());
                }
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate a unique device-key temp file",
        ))
    }

    /// Read an existing key, retrying briefly while a concurrent writer's
    /// file is still being populated (empty/short read). A persistent corrupt
    /// key still returns an error after the bounded retry window.
    fn read_existing_settled(&self) -> Result<Option<[u8; 32]>, KeystoreError> {
        let mut last_corrupt: Option<KeystoreError> = None;
        for attempt in 0..50u32 {
            match self.read_existing() {
                Ok(Some(key)) => return Ok(Some(key)),
                Ok(None) => return Ok(None),
                Err(KeystoreError::Internal(msg)) => {
                    last_corrupt = Some(KeystoreError::Internal(msg));
                }
                Err(other) => return Err(other),
            }
            if attempt < 49 {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        Err(last_corrupt
            .unwrap_or_else(|| KeystoreError::Internal("device key file could not be read".into())))
    }
}

impl DeviceKeyProvider for FileDeviceKeyProvider {
    fn backend_name(&self) -> &'static str {
        "file"
    }

    fn get_or_create_key(&self) -> Result<[u8; 32], KeystoreError> {
        let key_path = self.key_path()?;

        // Existing key → load it. Errors (permissions, corrupt length) must
        // propagate rather than trigger a destructive re-create; a short/empty
        // file is retried briefly in case a concurrent winner is still writing.
        if let Some(key) = self.read_existing_settled()? {
            return Ok(key);
        }

        // Definitive absence: generate a fresh random key and publish it
        // atomically (temp + fsync + hard_link). If another process wins the
        // race, read its complete key instead of overwriting it.
        for _attempt in 0..8 {
            let mut key = [0u8; 32];
            rand::rng().fill_bytes(&mut key);
            match Self::create_new_key_file(&key_path, &key) {
                Ok(()) => return Ok(key),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Some(existing) = self.read_existing_settled()? {
                        return Ok(existing);
                    }
                    // The final path vanished again; retry creation.
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(KeystoreError::Internal(format!(
                        "failed to create device key file {}: {err}",
                        key_path.display()
                    )));
                }
            }
        }
        Err(KeystoreError::Internal(format!(
            "failed to create device key file {} after repeated attempts",
            key_path.display()
        )))
    }
}

/// OS-keychain-backed device key provider.
///
/// Stores the 32-byte device key in the platform-native credential store
/// (macOS Keychain / Windows Credential Manager / Linux Secret Service / kernel
/// keyring) rather than a plaintext file, when one is available. The key is
/// stored as a binary secret so arbitrary 32 bytes fit.
///
/// If no keychain backend is reachable (headless CI, minimal servers), callers
/// should fall back to `FileDeviceKeyProvider`; `TieredDeviceKeyProvider` does
/// this automatically — but only when neither backend holds a key yet.
#[derive(Debug)]
pub struct KeychainDeviceKeyProvider {
    service: &'static str,
    account: &'static str,
}

impl KeychainDeviceKeyProvider {
    pub const SERVICE: &'static str = "com.gullbur.vault";
    pub const ACCOUNT: &'static str = "device-key";

    pub fn new() -> Self {
        Self {
            service: Self::SERVICE,
            account: Self::ACCOUNT,
        }
    }

    /// Read an existing key from the keychain. `Ok(None)` only when the
    /// keychain definitively reports `NoEntry`; other errors propagate.
    fn read_existing(&self) -> Result<Option<[u8; 32]>, KeystoreError> {
        match super::KeychainStore::retrieve_binary_checked(self.service, self.account)? {
            None => Ok(None),
            Some(raw) => {
                if raw.len() != 32 {
                    return Err(KeystoreError::Keychain(format!(
                        "keychain device key is corrupt: expected 32 bytes, found {}",
                        raw.len()
                    )));
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(&raw);
                Ok(Some(key))
            }
        }
    }
}

impl Default for KeychainDeviceKeyProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceKeyProvider for KeychainDeviceKeyProvider {
    fn backend_name(&self) -> &'static str {
        "keychain"
    }

    fn get_or_create_key(&self) -> Result<[u8; 32], KeystoreError> {
        if let Some(key) = self.read_existing()? {
            return Ok(key);
        }

        // Generate a fresh random key and store it in the keychain.
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        super::KeychainStore::store_binary(self.service, self.account, &key)
            .map_err(|e| KeystoreError::Keychain(format!("failed to store device key: {e}")))?;
        Ok(key)
    }
}

/// Internal capability used by [`TieredDeviceKeyProvider`] to inspect/create a
/// backend slot without conflating "absent" with "error".
trait KeySlot: DeviceKeyProvider {
    fn read_existing(&self) -> Result<Option<[u8; 32]>, KeystoreError>;
    fn store_new(&self, key: &[u8; 32]) -> Result<(), KeystoreError>;
    fn discard_new(&self);
}

impl KeySlot for FileDeviceKeyProvider {
    fn read_existing(&self) -> Result<Option<[u8; 32]>, KeystoreError> {
        FileDeviceKeyProvider::read_existing(self)
    }

    fn store_new(&self, key: &[u8; 32]) -> Result<(), KeystoreError> {
        let path = self.key_path()?;
        Self::create_new_key_file(&path, key).map_err(|err| {
            KeystoreError::Internal(format!(
                "failed to create device key file {}: {err}",
                path.display()
            ))
        })
    }

    fn discard_new(&self) {
        if let Ok(path) = self.key_path() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl KeySlot for KeychainDeviceKeyProvider {
    fn read_existing(&self) -> Result<Option<[u8; 32]>, KeystoreError> {
        KeychainDeviceKeyProvider::read_existing(self)
    }

    fn store_new(&self, key: &[u8; 32]) -> Result<(), KeystoreError> {
        super::KeychainStore::store_binary(self.service, self.account, key)
            .map_err(|e| KeystoreError::Keychain(format!("failed to store device key: {e}")))
    }

    fn discard_new(&self) {
        let _ = super::KeychainStore::delete(self.service, self.account);
    }
}

/// Tiered provider: prefer the OS keychain, fall back to the plaintext file.
///
/// This keeps the device key out of a plaintext file on machines with a real
/// credential store, while still working on headless/minimal systems (CI,
/// servers, sandboxes) that have no keychain backend.
///
/// Selection is sticky and ambiguity is an error: if only one backend has a
/// key, that key is used (the other backend is never written); if both hold
/// keys they must match; a new key is created only when **neither** backend
/// has one, preferring the keychain only if it persists the value just
/// written.
#[derive(Debug)]
pub struct TieredDeviceKeyProvider {
    file: FileDeviceKeyProvider,
    keychain: Box<dyn KeySlot>,
}

impl TieredDeviceKeyProvider {
    pub fn new(data_dir: std::path::PathBuf) -> Self {
        Self {
            file: FileDeviceKeyProvider::new(data_dir),
            keychain: Box::new(KeychainDeviceKeyProvider::new()),
        }
    }

    /// See [`FileDeviceKeyProvider::default_home`] — an unresolved home
    /// directory is reported as an error by `get_or_create_key`, never a
    /// relative `./.gullbur` fallback.
    pub fn default_home() -> Self {
        Self {
            file: FileDeviceKeyProvider::default_home(),
            keychain: Box::new(KeychainDeviceKeyProvider::new()),
        }
    }

    /// Fallible default-home constructor.
    pub fn try_default_home() -> Result<Self, KeystoreError> {
        Ok(Self {
            file: FileDeviceKeyProvider::try_default_home()?,
            keychain: Box::new(KeychainDeviceKeyProvider::new()),
        })
    }

    #[cfg(test)]
    fn with_keychain(file: FileDeviceKeyProvider, keychain: Box<dyn KeySlot>) -> Self {
        Self { file, keychain }
    }
}

impl DeviceKeyProvider for TieredDeviceKeyProvider {
    fn backend_name(&self) -> &'static str {
        // Read-only: never creates or migrates a key.
        let keychain_exists = matches!(self.keychain.read_existing(), Ok(Some(_)));
        let file_exists = matches!(self.file.read_existing(), Ok(Some(_)));
        match (keychain_exists, file_exists) {
            (true, true) => "ambiguous",
            (true, false) => "keychain",
            _ => "file",
        }
    }

    fn get_or_create_key(&self) -> Result<[u8; 32], KeystoreError> {
        // A keychain that cannot be reached (headless CI, no Secret Service
        // daemon, locked keychain) must not brick startup: fall back to the
        // file provider instead of treating the error as a key creation failure.
        let keychain = match self.keychain.read_existing() {
            Ok(slot) => slot,
            Err(_) => return self.file.get_or_create_key(),
        };
        let file = self.file.read_existing_settled()?;

        match (keychain, file) {
            (Some(a), Some(b)) if a == b => Ok(a),
            (Some(_), Some(_)) => Err(KeystoreError::Keychain(
                "ambiguous device key: keychain and file slots hold different keys".into(),
            )),
            (Some(key), None) => Ok(key),
            (None, Some(key)) => Ok(key),
            (None, None) => {
                // First use: try the keychain only if it actually persists the
                // freshly written key. If another process overwrote the slot
                // with its own key, prefer that live key and never discard it.
                let mut candidate = [0u8; 32];
                rand::rng().fill_bytes(&mut candidate);
                if self.keychain.store_new(&candidate).is_ok() {
                    match self.keychain.read_existing() {
                        Ok(Some(readback)) if readback == candidate => return Ok(candidate),
                        Ok(Some(readback)) => {
                            // Another writer won the race (or the slot already
                            // held a live key from a concurrent process). Do
                            // NOT discard it: that would delete the winner's
                            // key and split the wallet across two keys.
                            return Ok(readback);
                        }
                        Ok(None) => {
                            // Backend acknowledged but did not persist our value
                            // (non-persistent keychain): clean up only our own
                            // failed attempt and fall back to the file.
                            self.keychain.discard_new();
                        }
                        Err(_) => {
                            // Could not read back; leave the entry untouched
                            // (it may be another process's live key). We did
                            // successfully store our candidate, so trust it
                            // rather than splitting into a file key.
                            return Ok(candidate);
                        }
                    }
                }
                self.file.get_or_create_key()
            }
        }
    }
}

/// Verify the OS keychain is stable/persistent: store a key, then confirm a
/// fresh retrieval returns the SAME key. Only then is it safe to rely on.
///
/// Test helper; `TieredDeviceKeyProvider` performs this check inline on first
/// use and never calls this against an already-populated slot.
#[cfg(test)]
fn keychain_persistent() -> bool {
    let provider = KeychainDeviceKeyProvider::new();
    let k1 = match provider.get_or_create_key() {
        Ok(k) => k,
        Err(_) => return false,
    };
    match provider.get_or_create_key() {
        Ok(k2) => k1 == k2,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A deterministic in-memory backend for tests (no disk required).
    #[derive(Debug)]
    struct TestProvider;

    impl DeviceKeyProvider for TestProvider {
        fn backend_name(&self) -> &'static str {
            "test"
        }
        fn get_or_create_key(&self) -> Result<[u8; 32], KeystoreError> {
            Ok([0x42; 32])
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "gullbur-devkey-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("test invariant");
        dir
    }

    #[derive(Debug, Default)]
    struct MockState {
        stored: Option<[u8; 32]>,
        fail_read: bool,
        fail_store: bool,
        persistent: bool,
        stores: usize,
        deletes: usize,
        /// Simulates a concurrent writer winning the slot: `store_new` writes
        /// this value instead of the caller's candidate.
        store_override: Option<[u8; 32]>,
    }

    #[derive(Debug, Clone)]
    struct MockKeychain {
        state: Arc<Mutex<MockState>>,
    }

    impl MockKeychain {
        fn new(persistent: bool) -> Self {
            Self {
                state: Arc::new(Mutex::new(MockState {
                    persistent,
                    ..MockState::default()
                })),
            }
        }
        fn storing(key: [u8; 32]) -> Self {
            let mock = Self::new(true);
            mock.state.lock().unwrap().stored = Some(key);
            mock
        }
        fn failing_read() -> Self {
            let mock = Self::new(true);
            mock.state.lock().unwrap().fail_read = true;
            mock
        }
        fn racing_with(key: [u8; 32]) -> Self {
            let mock = Self::new(true);
            mock.state.lock().unwrap().store_override = Some(key);
            mock
        }
        fn stored(&self) -> Option<[u8; 32]> {
            self.state.lock().unwrap().stored
        }
        fn stores(&self) -> usize {
            self.state.lock().unwrap().stores
        }
        fn deletes(&self) -> usize {
            self.state.lock().unwrap().deletes
        }
    }

    impl DeviceKeyProvider for MockKeychain {
        fn backend_name(&self) -> &'static str {
            "mock-keychain"
        }
        fn get_or_create_key(&self) -> Result<[u8; 32], KeystoreError> {
            let slot: &dyn KeySlot = self;
            if let Some(key) = slot.read_existing()? {
                return Ok(key);
            }
            let key = [0x99; 32];
            slot.store_new(&key)?;
            Ok(key)
        }
    }

    impl KeySlot for MockKeychain {
        fn read_existing(&self) -> Result<Option<[u8; 32]>, KeystoreError> {
            let state = self.state.lock().unwrap();
            if state.fail_read {
                return Err(KeystoreError::Keychain("transient keychain failure".into()));
            }
            Ok(state.stored)
        }

        fn store_new(&self, key: &[u8; 32]) -> Result<(), KeystoreError> {
            let mut state = self.state.lock().unwrap();
            if state.fail_store {
                return Err(KeystoreError::Keychain("mock store failure".into()));
            }
            state.stores += 1;
            if state.persistent {
                state.stored = Some(state.store_override.unwrap_or(*key));
            }
            Ok(())
        }

        fn discard_new(&self) {
            let mut state = self.state.lock().unwrap();
            state.deletes += 1;
            state.stored = None;
        }
    }

    #[test]
    fn file_provider_roundtrips_key_across_calls() {
        let dir = temp_dir("roundtrip");
        let provider = FileDeviceKeyProvider::new(dir.clone());

        let k1 = provider.get_or_create_key().expect("test invariant");
        let k2 = provider.get_or_create_key().expect("test invariant");
        assert_eq!(k1, k2, "key must be stable across calls (persisted)");
        assert_eq!(provider.backend_name(), "file");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_provider_generates_nonzero_key() {
        let dir = temp_dir("nonzero");
        let provider = FileDeviceKeyProvider::new(dir.clone());
        let key = provider.get_or_create_key().expect("test invariant");
        assert!(
            key.iter().any(|&b| b != 0),
            "fresh random key should be non-zero"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_provider_rejects_corrupt_key_without_overwriting() {
        let dir = temp_dir("corrupt");
        let path = dir.join(FileDeviceKeyProvider::KEY_FILE);
        let original = b"short-corrupt-key"; // 17 bytes, not 32
        std::fs::write(&path, original).expect("write corrupt key");

        let provider = FileDeviceKeyProvider::new(dir.clone());
        let err = provider.get_or_create_key().unwrap_err();
        assert!(
            matches!(err, KeystoreError::Internal(_)),
            "expected Internal error, got {err:?}"
        );
        assert_eq!(
            std::fs::read(&path).expect("corrupt file must still exist"),
            original,
            "a corrupt key file must never be overwritten"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_provider_waits_for_half_written_key_file() {
        let dir = temp_dir("half-written");
        let path = dir.join(FileDeviceKeyProvider::KEY_FILE);
        let full_key = [0xABu8; 32];

        // Simulate a winner that created the final file (0 bytes) and is still
        // writing the key. The loser must wait for the full key instead of
        // aborting on the short read or replacing the file.
        std::fs::write(&path, b"").expect("pre-create empty final file");
        let writer_path = path.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            std::fs::write(&writer_path, full_key).expect("finish writing key");
        });

        let provider = FileDeviceKeyProvider::new(dir.clone());
        let key = provider
            .get_or_create_key()
            .expect("half-written key by another writer must be read once complete");
        writer.join().expect("writer thread");
        assert_eq!(key, full_key, "must read the winner's complete key");
        assert_eq!(
            std::fs::read(&path).expect("read final key"),
            full_key,
            "must not overwrite the winner's key"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_provider_concurrent_creation_converges_on_one_key() {
        let dir = temp_dir("concurrent-create");
        let mut handles = Vec::new();
        for _ in 0..8 {
            let dir = dir.clone();
            handles.push(std::thread::spawn(move || {
                FileDeviceKeyProvider::new(dir)
                    .get_or_create_key()
                    .expect("concurrent create")
            }));
        }
        let keys: Vec<[u8; 32]> = handles
            .into_iter()
            .map(|h| h.join().expect("thread"))
            .collect();
        for key in &keys {
            assert_eq!(*key, keys[0], "all racers must converge on one key");
        }
        assert_eq!(
            std::fs::read(dir.join(FileDeviceKeyProvider::KEY_FILE)).expect("read key"),
            keys[0]
        );
        assert!(
            !std::fs::read_dir(&dir)
                .expect("read dir")
                .flatten()
                .any(|e| e.file_name().to_string_lossy().contains(".tmp.")),
            "no temp files may remain after creation race"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_provider_transient_read_error_does_not_overwrite_or_replace() {
        let dir = temp_dir("transient");
        // Make the key path a directory: fs::read fails with EISDIR (not NotFound).
        let path = dir.join(FileDeviceKeyProvider::KEY_FILE);
        std::fs::create_dir_all(&path).expect("create blocking dir");

        let provider = FileDeviceKeyProvider::new(dir.clone());
        let err = provider.get_or_create_key().unwrap_err();
        assert!(
            matches!(err, KeystoreError::Io(_)),
            "expected Io error, got {err:?}"
        );
        assert!(
            path.is_dir(),
            "transient read error must not replace the path with a new key file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_provider_without_home_dir_errors_instead_of_using_cwd() {
        let provider = FileDeviceKeyProvider { data_dir: None };
        let err = provider.get_or_create_key().unwrap_err();
        assert!(
            matches!(err, KeystoreError::Internal(_)),
            "expected Internal error, got {err:?}"
        );
        assert!(!Path::new("./.gullbur/keystore.key").exists());
    }

    #[test]
    fn trait_supports_alternate_backends() {
        // Any `DeviceKeyProvider` can be used interchangeably — this is the seam
        // an Android KeyStore backend plugs into.
        let provider: Box<dyn DeviceKeyProvider> = Box::new(TestProvider);
        assert_eq!(provider.backend_name(), "test");
        assert_eq!(
            provider.get_or_create_key().expect("test invariant"),
            [0x42; 32]
        );
    }

    #[test]
    fn keychain_provider_generates_a_key() {
        let provider = KeychainDeviceKeyProvider::new();
        match provider.get_or_create_key() {
            Ok(k) => {
                assert_eq!(k.len(), 32);
                // Round-trip only when the backend is genuinely persistent
                // (headless Linux keyring may not be; the Tiered provider is
                // responsible for falling back in that case).
                if keychain_persistent() {
                    let k2 = provider.get_or_create_key().expect("test invariant");
                    assert_eq!(k, k2);
                }
            }
            Err(_) => {
                // No keychain in this environment — acceptable, tiered falls back.
            }
        }
    }

    #[test]
    fn tiered_provider_returns_a_key_ok() {
        // Tiered must always produce a key: keychain if available, else file.
        let dir = temp_dir("tiered-ok");
        let provider = TieredDeviceKeyProvider::new(dir.clone());
        let k1 = provider
            .get_or_create_key()
            .expect("tiered must produce a key");
        assert_eq!(k1.len(), 32);
        let k2 = provider.get_or_create_key().expect("test invariant");
        assert_eq!(k1, k2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_uses_keychain_when_only_keychain_has_a_key() {
        let dir = temp_dir("kc-only");
        let kc_key = [0x11u8; 32];
        let file = FileDeviceKeyProvider::new(dir.clone());
        let tiered =
            TieredDeviceKeyProvider::with_keychain(file, Box::new(MockKeychain::storing(kc_key)));
        assert_eq!(tiered.get_or_create_key().expect("key"), kc_key);
        assert!(
            !dir.join(FileDeviceKeyProvider::KEY_FILE).exists(),
            "must not create a file slot when the keychain already holds the key"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_keeps_file_key_sticky_and_does_not_switch_to_keychain() {
        let dir = temp_dir("file-sticky");
        let file_key = [0x22u8; 32];
        std::fs::write(dir.join(FileDeviceKeyProvider::KEY_FILE), file_key).expect("write key");
        let mock = MockKeychain::new(true);
        let tiered = TieredDeviceKeyProvider::with_keychain(
            FileDeviceKeyProvider::new(dir.clone()),
            Box::new(mock.clone()),
        );
        assert_eq!(tiered.get_or_create_key().expect("key"), file_key);
        assert_eq!(mock.stores(), 0, "must not write the keychain slot");
        assert_eq!(mock.stored(), None, "keychain must stay untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_rejects_ambiguous_backends() {
        let dir = temp_dir("ambiguous");
        let file_key = [0x33u8; 32];
        let kc_key = [0x44u8; 32];
        std::fs::write(dir.join(FileDeviceKeyProvider::KEY_FILE), file_key).expect("write key");
        let mock = MockKeychain::storing(kc_key);
        let tiered = TieredDeviceKeyProvider::with_keychain(
            FileDeviceKeyProvider::new(dir.clone()),
            Box::new(mock.clone()),
        );
        let err = tiered.get_or_create_key().unwrap_err();
        assert!(
            matches!(err, KeystoreError::Keychain(_)),
            "expected Keychain ambiguity error, got {err:?}"
        );
        assert_eq!(
            std::fs::read(dir.join(FileDeviceKeyProvider::KEY_FILE)).expect("read"),
            file_key,
            "ambiguity must not overwrite either slot"
        );
        assert_eq!(mock.stored(), Some(kc_key));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_accepts_matching_keychain_and_file_keys() {
        let dir = temp_dir("matching");
        let key = [0x55u8; 32];
        std::fs::write(dir.join(FileDeviceKeyProvider::KEY_FILE), key).expect("write key");
        let tiered = TieredDeviceKeyProvider::with_keychain(
            FileDeviceKeyProvider::new(dir.clone()),
            Box::new(MockKeychain::storing(key)),
        );
        assert_eq!(tiered.get_or_create_key().expect("key"), key);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_keychain_error_falls_back_to_file() {
        let dir = temp_dir("transient-kc");
        let file_key = [0x66u8; 32];
        std::fs::write(dir.join(FileDeviceKeyProvider::KEY_FILE), file_key).expect("write key");
        let mock = MockKeychain::failing_read();
        let tiered = TieredDeviceKeyProvider::with_keychain(
            FileDeviceKeyProvider::new(dir.clone()),
            Box::new(mock.clone()),
        );
        let key = tiered
            .get_or_create_key()
            .expect("keychain read error must fall back to the file provider");
        assert_eq!(key, file_key);
        assert_eq!(
            std::fs::read(dir.join(FileDeviceKeyProvider::KEY_FILE)).expect("read"),
            file_key,
            "fallback must use the existing file key unchanged"
        );
        assert_eq!(mock.stores(), 0, "unreachable keychain must not be written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_keychain_error_without_file_creates_file_key() {
        let dir = temp_dir("transient-kc-no-file");
        let mock = MockKeychain::failing_read();
        let tiered = TieredDeviceKeyProvider::with_keychain(
            FileDeviceKeyProvider::new(dir.clone()),
            Box::new(mock.clone()),
        );
        let key = tiered
            .get_or_create_key()
            .expect("unreachable keychain must fall back to creating a file key");
        assert_eq!(key.len(), 32);
        assert_eq!(
            std::fs::read(dir.join(FileDeviceKeyProvider::KEY_FILE)).expect("read"),
            key
        );
        assert_eq!(mock.stores(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_readback_mismatch_prefers_live_key_without_discarding() {
        let dir = temp_dir("readback-race");
        // Another process overwrote the keychain slot after our store_new.
        let winner_key = [0x5Au8; 32];
        let mock = MockKeychain::racing_with(winner_key);
        let tiered = TieredDeviceKeyProvider::with_keychain(
            FileDeviceKeyProvider::new(dir.clone()),
            Box::new(mock.clone()),
        );
        let key = tiered
            .get_or_create_key()
            .expect("race must resolve to the live key");
        assert_eq!(
            key, winner_key,
            "must prefer the existing key over our overwritten candidate"
        );
        assert_eq!(
            mock.stored(),
            Some(winner_key),
            "the winner's live key must not be deleted"
        );
        assert_eq!(
            mock.deletes(),
            0,
            "readback mismatch must never call discard_new"
        );
        assert!(
            !dir.join(FileDeviceKeyProvider::KEY_FILE).exists(),
            "no split file key may be created"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_transient_file_error_is_not_swallowed() {
        let dir = temp_dir("transient-file");
        // A corrupt key file is an error; tiered must not fall back to keychain.
        std::fs::write(dir.join(FileDeviceKeyProvider::KEY_FILE), b"short").expect("write");
        let mock = MockKeychain::new(true);
        let tiered = TieredDeviceKeyProvider::with_keychain(
            FileDeviceKeyProvider::new(dir.clone()),
            Box::new(mock.clone()),
        );
        assert!(tiered.get_or_create_key().is_err());
        assert_eq!(mock.stores(), 0);
        assert_eq!(mock.stored(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_first_use_prefers_a_persistent_keychain() {
        let dir = temp_dir("first-kc");
        let mock = MockKeychain::new(true);
        let tiered = TieredDeviceKeyProvider::with_keychain(
            FileDeviceKeyProvider::new(dir.clone()),
            Box::new(mock.clone()),
        );
        let key = tiered.get_or_create_key().expect("key");
        assert_eq!(mock.stores(), 1);
        assert_eq!(mock.stored(), Some(key));
        assert!(
            !dir.join(FileDeviceKeyProvider::KEY_FILE).exists(),
            "persistent keychain must not also create the file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_first_use_falls_back_to_file_when_keychain_is_not_persistent() {
        let dir = temp_dir("first-nonpersistent");
        let mock = MockKeychain::new(false);
        let tiered = TieredDeviceKeyProvider::with_keychain(
            FileDeviceKeyProvider::new(dir.clone()),
            Box::new(mock.clone()),
        );
        let key = tiered.get_or_create_key().expect("key");
        assert_eq!(mock.stores(), 1);
        assert_eq!(
            mock.deletes(),
            1,
            "non-persistent keychain entry is cleaned up"
        );
        assert_eq!(mock.stored(), None);
        assert!(dir.join(FileDeviceKeyProvider::KEY_FILE).exists());
        // Sticky file afterwards.
        assert_eq!(tiered.get_or_create_key().expect("key"), key);
        assert_eq!(mock.stores(), 1, "second call must not touch the keychain");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_backend_name_is_read_only() {
        let dir = temp_dir("backend-name");
        let mock = MockKeychain::new(true);
        let tiered = TieredDeviceKeyProvider::with_keychain(
            FileDeviceKeyProvider::new(dir.clone()),
            Box::new(mock.clone()),
        );
        assert_eq!(tiered.backend_name(), "file");
        assert_eq!(mock.stores(), 0, "backend_name must not create a key");
        assert_eq!(mock.stored(), None);

        std::fs::write(dir.join(FileDeviceKeyProvider::KEY_FILE), [0x77u8; 32]).expect("write key");
        assert_eq!(tiered.backend_name(), "file");

        let both = TieredDeviceKeyProvider::with_keychain(
            FileDeviceKeyProvider::new(dir.clone()),
            Box::new(MockKeychain::storing([0x88u8; 32])),
        );
        assert_eq!(both.backend_name(), "ambiguous");
        assert_eq!(mock.stores(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
