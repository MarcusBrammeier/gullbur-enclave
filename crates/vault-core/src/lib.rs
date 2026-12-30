//! Gullbúr Enclave — Vault Engine
//!
//! The vault-core is the headless orchestrator that ties together
//! all the modular crates. It hosts blockchain plugins, manages
//! the IPC server lifecycle, coordinates the Tor daemon, and
//! exposes a unified API for the Tauri desktop shell.
//!
//! ## Architecture
//!
//! ```text
//! Tauri Desktop Shell (Svelte 5)
//!         │
//!         ▼
//!    vault-core (this crate)
//!    ┌──────────────────────────┐
//!    │  PluginHost              │
//!    │  ├── BtcPlugin           │
//!    │  ├── EvmPlugin           │
//!    │  └── XmrPlugin           │
//!    ├──────────────────────────┤
//!    │  VaultManager            │
//!    │  ├── crypto-core         │
//!    │  ├── keystore-core       │
//!    │  └── auth-core           │
//!    ├──────────────────────────┤
//!    │  IpcLifecycle            │
//!    │  ├── ipc-core (internal) │
//!    │  └── Extension bridge    │
//!    ├──────────────────────────┤
//!    │  TorManager              │
//!    │  └── tor-daemon          │
//!    └──────────────────────────┘
//! ```

pub mod beta_gate;
pub mod capabilities;
pub mod error;
pub mod external_sign;
pub mod fiat;
pub mod host;
pub mod ipc_handlers;
pub mod ledger;
pub mod lifecycle;
pub mod migrate;
pub mod tor;

// Split-out micro-crates, re-exported under their original `vault_core::*`
// module paths so callers keep working unchanged.
pub use session_policy;
pub use vault_approval as approval;
pub use vault_capability as capability;
pub use vault_store as store;
pub use vault_trust as trust;
pub use xmr_host::downloader as xmr_downloader;
pub use xmr_host::wallet_rpc as xmr_wallet_rpc;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use zeroize::{Zeroize, Zeroizing};

pub use error::VaultError;

/// Minimum passphrase length for newly initialized wallets (`vault.initialize`).
pub const MIN_PASSPHRASE_LEN: usize = 8;

/// Persisted seed path relative to ~/.gullbur/
const SEED_FILE: &str = "keystore";

/// Minimum plausible size of a sealed blob: v2 header is magic(4) + version(1) + m_cost(4) + t_cost(4) +
/// p_cost(1) + salt(16) + nonce(12) = 42 bytes, plus a 16-byte GCM tag. Anything shorter cannot be a blob
/// and must be reported as corruption, not as a bad password.
const MIN_SEALED_BLOB: usize = 42 + 16;

/// Persistence target for the sealed seed written by `vault.initialize`.
///
/// Shared by the vault lifecycle and the IPC handler registry so the IPC handler
/// seals the seed exactly as [`Vault::initialize`] does: JSON `{seed, mnemonic}`
/// encrypted with Argon2id under the per-device key (OS keychain or the 0600
/// `keystore.key` fallback) and written atomically (0600 from creation) to
/// `<data_dir>/keystore`. No plaintext seed or mnemonic ever hits disk.
#[derive(Clone)]
pub struct SeedPersistence {
    data_dir: Option<std::path::PathBuf>,
    key_provider: Arc<dyn keystore_core::DeviceKeyProvider>,
    /// Optional shared in-memory cache of the sealed blob (the `Vault`'s
    /// `encrypted_seed`). When present, unsealing uses this copy before
    /// falling back to the persisted file — required for imported keystores
    /// (`open_vault_from_path` / `open_vault_from_bytes`) that were never
    /// written to the default data directory.
    sealed_cache: Option<Arc<RwLock<Option<Vec<u8>>>>>,
}

/// Plaintext material unsealed from the persisted keystore for an unlock.
/// Zeroized on drop and never logged.
pub struct SeedPayload {
    pub seed: Zeroizing<Vec<u8>>,
    pub mnemonic: Zeroizing<String>,
    /// Whether the wallet was initialized with a non-empty BIP-39 passphrase.
    /// `None` for pre-flag payloads (decided by re-deriving with `""`).
    pub passphrase_protected: Option<bool>,
}

impl SeedPersistence {
    /// Build a persistence target from an optional data directory (defaults to
    /// `~/.gullbur`) and a device-key provider.
    pub fn new(
        data_dir: Option<std::path::PathBuf>,
        key_provider: Arc<dyn keystore_core::DeviceKeyProvider>,
    ) -> Self {
        Self {
            data_dir,
            key_provider,
            sealed_cache: None,
        }
    }

    /// Share an in-memory sealed-blob cache (the vault's `encrypted_seed`).
    pub fn with_sealed_seed(mut self, cache: Arc<RwLock<Option<Vec<u8>>>>) -> Self {
        self.sealed_cache = Some(cache);
        self
    }

    /// Default production behaviour: `~/.gullbur` sealed with the tiered
    /// keychain → file device-key provider.
    pub fn default_home() -> Self {
        Self::new(
            None,
            Arc::new(keystore_core::TieredDeviceKeyProvider::default_home()),
        )
    }

    /// Isolate persistence to a specific data directory (file-backed device key
    /// in the same directory). Used by tests and explicit data-dir embeddings.
    pub fn for_data_dir(dir: impl Into<std::path::PathBuf>) -> Self {
        let dir = dir.into();
        Self::new(
            Some(dir.clone()),
            Arc::new(keystore_core::FileDeviceKeyProvider::new(dir)),
        )
    }

    fn resolve_dir(&self) -> Result<std::path::PathBuf, VaultError> {
        self.data_dir
            .clone()
            .or_else(|| gullbur_homedir::home_dir().map(|h| h.join(".gullbur")))
            .ok_or_else(|| VaultError::KeystoreError("cannot resolve home directory".to_string()))
    }

    /// Path of the encrypted non-seed store (`<data_dir>/store.enc`).
    pub fn store_path(&self) -> Result<std::path::PathBuf, VaultError> {
        Ok(self.resolve_dir()?.join(vault_store::STORE_FILE))
    }

    /// Whether a persisted keystore blob already exists on disk for this
    /// persistence target. Used to refuse `vault.initialize` over an existing
    /// wallet instead of overwriting it.
    pub fn keystore_exists(&self) -> Result<bool, VaultError> {
        let dir = self.resolve_dir()?;
        Ok(dir.join(SEED_FILE).exists())
    }

    /// Beta gate rooted at this persistence target's data directory (falls
    /// back to `<home>/.gullbur` only when no directory can be resolved).
    pub fn beta_gate(&self) -> crate::beta_gate::BetaGate {
        match self.resolve_dir() {
            Ok(dir) => crate::beta_gate::BetaGate::new(dir),
            Err(_) => crate::beta_gate::BetaGate::default_home(),
        }
    }

    fn store_device_key(&self) -> Result<[u8; 32], VaultError> {
        self.key_provider
            .get_or_create_key()
            .map_err(|e| VaultError::KeystoreError(e.to_string()))
    }

    /// Open the encrypted store for reading. A missing store file yields a
    /// fresh empty document without touching the device key (reads must not
    /// create key material); an existing store is decrypted under the device
    /// key and any corruption/wrong key surfaces as an error, never empty data.
    pub fn open_store_for_read(&self) -> Result<vault_store::EncryptedStore, VaultError> {
        let path = self.store_path()?;
        if !path.exists() {
            return vault_store::EncryptedStore::open(&path, &[0u8; 32])
                .map_err(|e| VaultError::StoreError(e.to_string()));
        }
        let key = self.store_device_key()?;
        vault_store::EncryptedStore::open(&path, &key)
            .map_err(|e| VaultError::StoreError(e.to_string()))
    }

    /// Open the encrypted store for a write. Always resolves the device key so
    /// a missing store is created encrypted under it (no plaintext fallback).
    pub fn open_store_for_write(&self) -> Result<vault_store::EncryptedStore, VaultError> {
        let path = self.store_path()?;
        let key = self.store_device_key()?;
        vault_store::EncryptedStore::open(&path, &key)
            .map_err(|e| VaultError::StoreError(e.to_string()))
    }

    /// Seal `{seed, mnemonic}` under the device key and persist it atomically
    /// (0600). Returns the sealed blob. Errors propagate: a wallet that cannot
    /// persist its seed must fail loudly rather than look initialized.
    pub fn persist(
        &self,
        seed_512: &[u8; 64],
        mnemonic: &str,
        passphrase_protected: bool,
    ) -> Result<Vec<u8>, VaultError> {
        let payload = serde_json::json!({
            "seed": hex::encode(seed_512),
            "mnemonic": mnemonic,
            "passphrase_protected": passphrase_protected,
        });
        let keystore_bytes =
            serde_json::to_vec(&payload).map_err(|e| VaultError::KeystoreError(e.to_string()))?;
        let vault_key = self
            .key_provider
            .get_or_create_key()
            .map_err(|e| VaultError::KeystoreError(e.to_string()))?;
        let encrypted =
            keystore_core::vault::encrypt_with_password(&vault_key, &keystore_bytes, b"vault-seed")
                .map_err(|e| VaultError::KeystoreError(e.to_string()))?;
        let dir = self.resolve_dir()?;
        write_seed_atomic(&dir, &encrypted)?;
        if let Some(cache) = &self.sealed_cache
            && let Ok(mut guard) = cache.try_write()
        {
            *guard = Some(encrypted.clone());
        }
        Ok(encrypted)
    }

    /// Return the sealed blob: the shared in-memory cache first (imported
    /// keystores), otherwise the persisted `<data_dir>/keystore` file.
    pub fn load_sealed_blob(&self) -> Result<Option<Vec<u8>>, VaultError> {
        if let Some(cache) = &self.sealed_cache
            && let Ok(guard) = cache.try_read()
            && let Some(blob) = guard.as_ref()
        {
            return Ok(Some(blob.clone()));
        }
        let dir = self.resolve_dir()?;
        read_seed_at(&dir)
    }

    /// Decrypt and parse a sealed blob into zeroizing plaintext material.
    pub fn unseal_blob(&self, blob: &[u8]) -> Result<SeedPayload, VaultError> {
        let vault_key = self
            .key_provider
            .get_or_create_key()
            .map_err(|e| VaultError::KeystoreError(e.to_string()))?;
        let decrypted =
            keystore_core::vault::decrypt_with_password(&vault_key, blob, b"vault-seed").map_err(
                |e| {
                    tracing::warn!("Failed to decrypt persisted keystore: {e}");
                    VaultError::KeystoreError(e.to_string())
                },
            )?;
        let payload: serde_json::Value = serde_json::from_slice(&decrypted)
            .map_err(|e| VaultError::KeystoreError(format!("Keystore parse failed: {e}")))?;
        let seed_hex = payload["seed"]
            .as_str()
            .ok_or_else(|| VaultError::KeystoreError("Missing seed in keystore".into()))?;
        let seed_bytes = hex::decode(seed_hex)
            .map_err(|e| VaultError::KeystoreError(format!("Invalid seed hex: {e}")))?;
        if seed_bytes.len() != 64 {
            return Err(VaultError::KeystoreError(format!(
                "Invalid seed length: {} bytes (expected 64)",
                seed_bytes.len()
            )));
        }
        let mnemonic = payload["mnemonic"]
            .as_str()
            .ok_or_else(|| VaultError::KeystoreError("Missing mnemonic in keystore".into()))?;
        let passphrase_protected = payload
            .get("passphrase_protected")
            .and_then(|v| v.as_bool());
        Ok(SeedPayload {
            seed: Zeroizing::new(seed_bytes),
            mnemonic: Zeroizing::new(mnemonic.to_string()),
            passphrase_protected,
        })
    }

    /// Load and unseal the current sealed blob, if any.
    pub fn unseal_current(&self) -> Result<Option<SeedPayload>, VaultError> {
        match self.load_sealed_blob()? {
            Some(blob) => Ok(Some(self.unseal_blob(&blob)?)),
            None => Ok(None),
        }
    }
}

/// Write the encrypted seed blob atomically.
///
/// temp file in the same directory → write → fsync → rename → fsync the directory. A crash at any point
/// leaves either the old complete blob or the new one; never a half-written file. Errors are propagated:
/// a wallet that cannot persist its seed must say so, not continue quietly.
fn write_seed_atomic(dir: &std::path::Path, blob: &[u8]) -> Result<(), VaultError> {
    use std::io::Write;

    std::fs::create_dir_all(dir)
        .map_err(|e| VaultError::KeystoreError(format!("create {}: {e}", dir.display())))?;

    let target = dir.join(SEED_FILE);
    let tmp = dir.join(format!("{SEED_FILE}.tmp"));

    // Create with owner-only permissions from the start, so the blob is never briefly world-readable.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| VaultError::KeystoreError(format!("open {}: {e}", tmp.display())))?;

    file.write_all(blob)
        .map_err(|e| VaultError::KeystoreError(format!("write {}: {e}", tmp.display())))?;
    file.sync_all()
        .map_err(|e| VaultError::KeystoreError(format!("fsync {}: {e}", tmp.display())))?;
    drop(file);

    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        VaultError::KeystoreError(format!("rename {}: {e}", target.display()))
    })?;

    // fsync the directory so the rename itself is durable.
    if let Ok(dir_handle) = std::fs::File::open(dir) {
        let _ = dir_handle.sync_all();
    }

    Ok(())
}

/// Whether a persisted keystore blob is already the current v3 (GBKF version 3,
/// header-bound AAD) format. Any v2, pre-v2 or malformed blob returns false so
/// the re-seal path either upgrades it or fails closed on decrypt.
fn keystore_envelope_is_current_v3(blob: &[u8]) -> bool {
    blob.len() >= 5 && &blob[..4] == b"GBKF" && blob[4] == 3
}

/// Read the persisted blob, distinguishing "no vault yet" from "the vault file is damaged".
fn read_seed_at(dir: &std::path::Path) -> Result<Option<Vec<u8>>, VaultError> {
    let path = dir.join(SEED_FILE);
    let blob = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(VaultError::KeystoreError(format!(
                "read {}: {e}",
                path.display()
            )));
        }
    };

    if blob.len() < MIN_SEALED_BLOB {
        return Err(VaultError::Corrupt(format!(
            "{} is {} bytes, shorter than the {} byte header — the write was interrupted",
            path.display(),
            blob.len(),
            MIN_SEALED_BLOB
        )));
    }

    // v2 blobs start with the magic; if it is present, the declared header must fit the file.
    if blob.starts_with(b"GBKF") && blob.len() < 42 {
        return Err(VaultError::Corrupt(format!(
            "{} has a v2 header prefix but only {} bytes",
            path.display(),
            blob.len()
        )));
    }

    Ok(Some(blob))
}

/// The central vault engine — single entry point for all operations.
pub struct Vault {
    /// Plugin host managing all blockchain integrations
    pub plugin_host: Arc<RwLock<host::PluginHost>>,
    /// IPC server handle (started on `launch()`)
    ipc_handle: Option<tokio::task::JoinHandle<()>>,
    /// Whether the vault has been initialized with a seed
    pub initialized: Arc<AtomicBool>,
    /// Raw 64-byte BIP-39 seed (stored after initialization; zeroized on drop)
    pub seed: Arc<RwLock<Option<Zeroizing<Vec<u8>>>>>,
    /// BIP-39 mnemonic phrase (for display/recovery)
    mnemonic: Arc<RwLock<Option<String>>>,
    /// Encrypted seed blob (salt || nonce || ciphertext)
    encrypted_seed: Arc<RwLock<Option<Vec<u8>>>>,
    /// Approval queue for user-consent gating of state-changing operations
    pub approval_queue: Arc<RwLock<approval::ApprovalQueue>>,
    /// Tor SOCKS5 proxy controller: persisted preference, plugin proxy
    /// propagation and honest daemon status.
    pub tor: Arc<tor::TorController>,
    /// Authentication state machine for hardware gating
    pub auth_manager: Arc<auth_core::AuthManager>,
    /// Per-call capability tokens: minted on unlock, presented in
    /// `params.__capability`, revoked when the vault locks.
    pub capabilities: Arc<crate::capability::CapabilityAuthority>,
    /// Beta gate state (`<data_dir>/beta-gate.json`): mainnet network calls are
    /// refused by the dispatch guard until the user acknowledges the beta warning.
    beta_gate: Arc<crate::beta_gate::BetaGate>,
    /// The single authorization path: the vault's registered IPC handler map with
    /// `auth_rule` / `auth_guard` installed, backed by this vault's shared state.
    /// Used by [`Vault::dispatch_registered`] (Tauri commands, isolation bridge).
    dispatcher: crate::ipc_handlers::VaultDispatcher,
    /// Optional monero-wallet-rpc URL for real balance queries
    xmr_wallet_rpc_url: Option<String>,
    /// Where the sealed seed lives. `None` means the default `~/.gullbur`.
    ///
    /// Tests must not share a directory: two suites writing different seeds to the same path raced and
    /// failed 2/73 in parallel while passing serially (D-TEST-ISO).
    data_dir: Option<std::path::PathBuf>,
    /// Source of the per-device key used to seal the persisted seed.
    /// Defaults to `TieredDeviceKeyProvider` (OS keychain → file fallback);
    /// Android injects a hardware KeyStore-backed provider via `with_key_provider`.
    key_provider: Arc<dyn keystore_core::DeviceKeyProvider>,
    /// Whether the caller explicitly injected a key provider. `with_data_dir`
    /// only installs a directory-scoped file provider when this is false.
    key_provider_explicit: bool,
}

impl Vault {
    /// Create a new, uninitialized vault instance.
    pub fn new() -> Self {
        let plugin_host = Arc::new(RwLock::new(host::PluginHost::new()));
        let initialized = Arc::new(AtomicBool::new(false));
        let seed: Arc<RwLock<Option<Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(None));
        let mnemonic: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
        let approval_queue = Arc::new(RwLock::new(approval::ApprovalQueue::new()));
        let auth_manager = Arc::new(auth_core::AuthManager::new());
        let capabilities = Arc::new(crate::capability::CapabilityAuthority::new());
        let beta_gate = Arc::new(crate::beta_gate::BetaGate::default_home());
        let key_provider: Arc<dyn keystore_core::DeviceKeyProvider> =
            Arc::new(keystore_core::TieredDeviceKeyProvider::default_home());
        // The sealed blob cache is shared between the Vault and its handler
        // registrations so a restored-but-locked vault can unseal on unlock
        // without keeping plaintext seed/mnemonic in memory.
        let encrypted_seed: Arc<RwLock<Option<Vec<u8>>>> = Arc::new(RwLock::new(None));
        // Real Tor controller (persisted preference + proxy propagation). Apply
        // any persisted ON preference to the host before plugins register.
        let tor = Arc::new(tor::TorController::default_home());
        if let Ok(host) = plugin_host.try_read() {
            tor.sync_host(&host);
        }
        // Build the registered handler map once, against the same Arcs this vault owns,
        // so its dispatch guard verifies tokens minted by every unlock path on this vault
        // and `vault.initialize` persists the sealed seed to the same data directory.
        let dispatcher = crate::ipc_handlers::VaultDispatcher::new_with_persistence(
            Arc::clone(&plugin_host),
            Arc::clone(&seed),
            Arc::clone(&mnemonic),
            Arc::clone(&initialized),
            Arc::clone(&approval_queue),
            Arc::clone(&auth_manager),
            Arc::clone(&capabilities),
            Arc::clone(&beta_gate),
            SeedPersistence::new(None, Arc::clone(&key_provider))
                .with_sealed_seed(Arc::clone(&encrypted_seed)),
            Arc::clone(&tor),
        );
        Self {
            plugin_host,
            ipc_handle: None,
            initialized,
            seed,
            mnemonic,
            encrypted_seed,
            approval_queue,
            tor,
            auth_manager,
            capabilities,
            beta_gate,
            dispatcher,
            xmr_wallet_rpc_url: None,
            data_dir: None,
            key_provider,
            key_provider_explicit: false,
        }
    }

    /// Dispatch a JSON method + params through the registered vault handler map and its
    /// `auth_rule` / `auth_guard` capability check — the same single authorization path
    /// the WebSocket IPC server uses.
    ///
    /// The Tauri command surface and the encrypted isolation bridge call this instead of
    /// duplicating handler bodies or validation, so there is one authorization story.
    /// Returns the handler's JSON result or the JSON-RPC error (e.g. `-32002` with
    /// `data.capability` = `"missing"` / `"invalid"` for a protected method).
    pub async fn dispatch_registered(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ipc_protocol::RpcError> {
        self.dispatcher.dispatch(method, params).await
    }

    /// Builder: inject an alternate device-key provider (used by Android to
    /// source the seed-wrapping key from the hardware KeyStore).
    pub fn with_key_provider(
        mut self,
        provider: Box<dyn keystore_core::DeviceKeyProvider>,
    ) -> Self {
        self.key_provider = Arc::from(provider);
        self.key_provider_explicit = true;
        self.rebuild_dispatcher();
        tracing::info!("Vault using device-key backend: {}", self.backend_name());
        self
    }

    /// Rebuild the registered handler map so the dispatch guard and seed
    /// persistence see this vault's current beta gate, data directory and key
    /// provider.
    fn rebuild_dispatcher(&mut self) {
        self.dispatcher = crate::ipc_handlers::VaultDispatcher::new_with_persistence(
            Arc::clone(&self.plugin_host),
            Arc::clone(&self.seed),
            Arc::clone(&self.mnemonic),
            Arc::clone(&self.initialized),
            Arc::clone(&self.approval_queue),
            Arc::clone(&self.auth_manager),
            Arc::clone(&self.capabilities),
            Arc::clone(&self.beta_gate),
            SeedPersistence::new(self.data_dir.clone(), Arc::clone(&self.key_provider))
                .with_sealed_seed(Arc::clone(&self.encrypted_seed)),
            Arc::clone(&self.tor),
        );
    }

    /// Persistence target matching this vault's data dir and device-key provider.
    fn seed_persistence(&self) -> SeedPersistence {
        SeedPersistence::new(self.data_dir.clone(), Arc::clone(&self.key_provider))
            .with_sealed_seed(Arc::clone(&self.encrypted_seed))
    }

    /// Name of the active device-key backend (diagnostics).
    pub fn backend_name(&self) -> &'static str {
        self.key_provider.backend_name()
    }

    /// Initialize the vault with a seed phrase (or generate a new BIP-39 wallet if empty).
    ///
    /// Flow: BIP-39 mnemonic generation → PBKDF2 seed → crypto-core key derivation
    /// → keystore-core persistence → wallet-plugin registration → returns the master `KeyHandle`.
    pub async fn initialize(
        &mut self,
        seed_phrase: &str,
        passphrase: &str,
    ) -> Result<crypto_core::KeyHandle, VaultError> {
        if self.initialized.load(Ordering::SeqCst) {
            return Err(VaultError::AlreadyInitialized);
        }
        if self.seed_persistence().keystore_exists()? {
            return Err(VaultError::AlreadyInitialized);
        }
        if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
            return Err(VaultError::InvalidPassphrase(
                "passphrase too short".to_string(),
            ));
        }

        // 1. BIP-39: Generate or parse mnemonic, derive 512-bit seed with passphrase
        let (mnemonic_str, seed_512): (String, [u8; 64]) = if seed_phrase.is_empty() {
            // Generate a new BIP-39 mnemonic (24 words)
            let phrase = crypto_core::keys::generate_mnemonic(
                crypto_core::MnemonicStrength::TwentyFourWords,
            )
            .map_err(|e| VaultError::CryptoError(e.to_string()))?;
            let phrase_str = phrase.to_string();
            let seed = crypto_core::keys::mnemonic_to_seed(phrase.as_words(), passphrase)
                .map_err(|e| VaultError::CryptoError(e.to_string()))?;
            (phrase_str, *seed)
        } else {
            // Parse an existing BIP-39 mnemonic
            let phrase = crypto_core::keys::mnemonic_from_string(seed_phrase)
                .map_err(|e| VaultError::CryptoError(e.to_string()))?;
            let phrase_str = phrase.to_string();
            let seed = crypto_core::keys::mnemonic_to_seed(phrase.as_words(), passphrase)
                .map_err(|e| VaultError::CryptoError(e.to_string()))?;
            (phrase_str, *seed)
        };

        // 2. Derive the master secp256k1 key (using BIP-44 path)
        let master_key = crypto_core::keys::derive_bip44_eth_key(&seed_512, 0)
            .map_err(|e| VaultError::CryptoError(e.to_string()))?;

        // 3. Encrypt seed and persist via keystore-core — stores {seed, mnemonic}.
        //     Atomic (temp + fsync + rename + dir fsync), 0600, error-propagating:
        //     a wallet that cannot persist its seed must fail loudly rather than
        //     continue as if it had.
        let encrypted =
            self.seed_persistence()
                .persist(&seed_512, &mnemonic_str, !passphrase.is_empty())?;

        *self.seed.write().await = Some(Zeroizing::new(seed_512.to_vec()));
        *self.mnemonic.write().await = Some(mnemonic_str);
        *self.encrypted_seed.write().await = Some(encrypted);

        // 4. Register default blockchain plugins
        {
            let mut host = self.plugin_host.write().await;
            host.set_xmr_wallet_rpc_url(self.xmr_wallet_rpc_url.clone());
            host.initialize_default_plugins();
        }
        if self.tor.enabled() {
            self.tor.ensure_daemon();
        }

        self.initialized.store(true, Ordering::SeqCst);
        tracing::info!("Vault initialized successfully via BIP-39");
        Ok(crypto_core::KeyHandle {
            key_id: "bip44-eth-0".to_string(),
            key_type: crypto_core::KeyType::Secp256k1,
            public_key: master_key.public_key().to_sec1_bytes().to_vec(),
        })
    }

    /// Create a wallet account for the given network at the given derivation index.
    ///
    /// Reads the seed stored after initialization and delegates to the plugin host.
    pub async fn create_account(
        &self,
        network: &str,
        index: u32,
    ) -> Result<wallet_plugin::Account, VaultError> {
        let seed_guard = self.seed.read().await;
        let seed = seed_guard.as_ref().ok_or(VaultError::NotInitialized)?;

        let host = self.plugin_host.read().await;
        host.create_account(seed, index, network)
            .await
            .map_err(VaultError::PluginError)
    }

    /// Launch the vault sub-systems (IPC WebSocket server ± Tor daemon).
    pub async fn launch(&mut self, ipc_port: u16, tor_port: Option<u16>) -> Result<(), VaultError> {
        self.launch_with_token_dir(ipc_port, tor_port, None).await
    }

    /// Like [`Vault::launch`], with an explicit directory for the IPC one-time
    /// auth token file (desktop app cache dir on Android/mobile).
    pub async fn launch_with_token_dir(
        &mut self,
        ipc_port: u16,
        tor_port: Option<u16>,
        token_dir: Option<std::path::PathBuf>,
    ) -> Result<(), VaultError> {
        let mut lm = lifecycle::LifecycleManager::new()
            .with_ipc_port(ipc_port)
            .with_ipc_socket(ipc_core::server::default_socket_path())
            .with_capabilities(Arc::clone(&self.capabilities))
            .with_seed_persistence(self.seed_persistence())
            .with_tor_controller(Arc::clone(&self.tor));
        if let Some(dir) = token_dir {
            lm = lm.with_token_dir(dir);
        }
        if let Some(tp) = tor_port {
            lm = lm.with_tor_port(tp);
        }
        self.ipc_handle = Some(
            lm.start(
                Arc::clone(&self.plugin_host),
                Arc::clone(&self.seed),
                Arc::clone(&self.mnemonic),
                Arc::clone(&self.initialized),
                Arc::clone(&self.approval_queue),
                Arc::clone(&self.auth_manager),
            )
            .await?,
        );
        tracing::info!("Vault sub-systems launched on port {}", ipc_port);
        Ok(())
    }

    /// Take the IPC server handle for external lifecycle tracking.
    /// After calling this, the vault no longer owns the handle and
    /// `shutdown()` will NOT abort the server — the caller is responsible.
    pub fn take_ipc_handle(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        self.ipc_handle.take()
    }

    /// Shut down the vault, stopping IPC and Tor daemon.
    pub async fn shutdown(&mut self) -> Result<(), VaultError> {
        if let Some(handle) = self.ipc_handle.take() {
            handle.abort();
        }
        self.tor.shutdown().await;
        // Zeroize plaintext seed/mnemonic and the cached sealed blob.
        self.wipe_plaintext_secrets().await;
        {
            let mut e = self.encrypted_seed.write().await;
            if let Some(ref mut enc_bytes) = *e {
                enc_bytes.fill(0);
            }
            *e = None;
        }
        tracing::info!("Vault shut down");
        Ok(())
    }

    /// Wipe the in-memory plaintext seed and mnemonic (zeroize and clear).
    ///
    /// The sealed blob stays resident in `encrypted_seed` so a later unlock
    /// can re-derive the plaintext after verifying the credential.
    pub async fn wipe_plaintext_secrets(&self) {
        {
            let mut seed_guard = self.seed.write().await;
            if let Some(mut seed) = seed_guard.take() {
                seed.zeroize();
                drop(seed);
            }
        }
        {
            let mut mnemonic_guard = self.mnemonic.write().await;
            if let Some(mut phrase) = mnemonic_guard.take() {
                phrase.zeroize();
                drop(phrase);
            }
        }
    }

    /// Lock the vault and wipe every unlocked-window secret/authorization:
    /// auth state, capability tokens, pending approvals, plaintext seed and
    /// mnemonic. Returns the number of cancelled approval requests.
    pub async fn lock_and_wipe(&self) -> usize {
        self.auth_manager.lock();
        self.capabilities.revoke_all();
        let cancelled = self.approval_queue.write().await.cancel_all();
        self.wipe_plaintext_secrets().await;
        cancelled
    }

    /// Re-populate the plaintext seed/mnemonic from the sealed blob after a
    /// successful unlock (the vault keeps no plaintext while locked).
    pub async fn hydrate_unlocked_secrets(&self) -> Result<(), VaultError> {
        if self.seed.read().await.is_some() && self.mnemonic.read().await.is_some() {
            return Ok(());
        }
        let payload = self
            .seed_persistence()
            .unseal_current()?
            .ok_or(VaultError::NotInitialized)?;
        *self.seed.write().await = Some(Zeroizing::new(payload.seed.to_vec()));
        *self.mnemonic.write().await = Some(payload.mnemonic.to_string());
        Ok(())
    }

    /// Load and return the persisted encrypted seed from any data directory.
    pub fn load_persisted_seed_in(dir: &std::path::Path) -> Result<Option<Vec<u8>>, VaultError> {
        read_seed_at(dir)
    }

    /// Load and return the persisted encrypted seed from disk, if any.
    ///
    /// Legacy convenience wrapper: swallows a damaged file. Prefer
    /// [`Vault::load_persisted_seed_checked`] anywhere the distinction matters.
    pub fn load_persisted_seed() -> Option<Vec<u8>> {
        Self::load_persisted_seed_checked().ok().flatten()
    }

    /// Point this vault at an explicit data directory instead of `~/.gullbur`.
    pub fn with_data_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        let dir = dir.into();
        self.data_dir = Some(dir.clone());
        self.beta_gate = Arc::new(crate::beta_gate::BetaGate::new(&dir));
        // Re-point the Tor controller at the same data directory (keeping the
        // configured port) so `tor.json` lives beside the seed/beta gate.
        self.tor = Arc::new(tor::TorController::new(
            Some(dir.clone()),
            self.tor.socks_port(),
        ));
        if let Ok(host) = self.plugin_host.try_read() {
            self.tor.sync_host(&host);
        }
        // A data directory scopes both the sealed seed and (unless explicitly
        // injected later via `with_key_provider`) its device key file.
        if !self.key_provider_explicit {
            self.key_provider = Arc::new(keystore_core::FileDeviceKeyProvider::new(dir));
        }
        // Rebuild the handler map so the dispatch guard reads the beta gate from
        // the same data directory as the seed, and seed persistence matches.
        self.rebuild_dispatcher();
        self
    }

    /// The directory this vault persists to.
    pub fn data_dir(&self) -> Option<std::path::PathBuf> {
        self.data_dir
            .clone()
            .or_else(|| gullbur_homedir::home_dir().map(|h| h.join(".gullbur")))
    }

    /// Load the persisted encrypted seed, reporting a damaged vault file as `Corrupt` rather than
    /// returning `None` (which the UI would show as "no vault") or letting a truncated blob reach the
    /// decrypt path (which the UI would show as "wrong password").
    pub fn load_persisted_seed_checked() -> Result<Option<Vec<u8>>, VaultError> {
        let home = gullbur_homedir::home_dir().ok_or_else(|| {
            VaultError::KeystoreError("cannot resolve home directory".to_string())
        })?;
        read_seed_at(&home.join(".gullbur"))
    }

    /// Load the per-device keystore key via the injected `DeviceKeyProvider`
    /// (desktop: file-backed; Android: hardware KeyStore).
    fn device_key(&self) -> Result<[u8; 32], VaultError> {
        self.key_provider
            .get_or_create_key()
            .map_err(|e| VaultError::KeystoreError(e.to_string()))
    }

    /// Migration #1 — re-seal a legacy persisted keystore envelope with the
    /// current v3 Argon2id header-bound-AAD format, writing it atomically.
    ///
    /// Upgrades both:
    /// - pre-v2 blobs (no `GBKF` magic, fast HKDF layout), and
    /// - v2 blobs (`GBKF` version byte `2`, Argon2id with caller-AAD only).
    ///
    /// Returns `Ok(true)` when an upgrade was written, `Ok(false)` when there
    /// is no persisted envelope or it is already v3 (idempotent). Any failure
    /// (read, re-seal, or atomic write) is an `Err`: callers must refuse to
    /// complete the unlock/restore rather than proceed on a legacy envelope
    /// they could not upgrade.
    fn maybe_reseal_legacy_envelope(&self) -> Result<bool, VaultError> {
        let dir = self.data_dir().ok_or_else(|| {
            VaultError::KeystoreError("cannot resolve home directory".to_string())
        })?;
        let path = dir.join(SEED_FILE);
        let blob = match read_seed_at(&dir)? {
            Some(blob) => blob,
            None => return Ok(false),
        };
        if keystore_envelope_is_current_v3(&blob) {
            return Ok(false);
        }

        let vault_key = self.device_key()?;
        let resealed = keystore_core::vault::reseal_with_password(&vault_key, &blob, b"vault-seed")
            .map_err(|e| {
                VaultError::KeystoreError(format!(
                    "legacy envelope re-seal failed for {}: {e}",
                    path.display()
                ))
            })?;
        write_seed_atomic(&dir, &resealed)?;
        tracing::info!(
            "upgraded legacy vault envelope to v3 header-bound AAD at {}",
            path.display()
        );
        Ok(true)
    }

    /// Attempt to restore vault state from a persisted keystore on disk (or a
    /// sealed blob injected via [`Vault::set_encrypted_seed`]).
    ///
    /// Called after Vault::new() when the async runtime is available.
    /// This is a best-effort restore:
    /// - If no keystore exists, it's a fresh start — silently ok.
    /// - If the keystore cannot be decrypted, the restore is refused (`Err`).
    /// - On success the vault is marked initialized and only the *sealed* blob
    ///   is kept resident (`encrypted_seed`); the plaintext seed and mnemonic
    ///   are NOT loaded while locked — they are re-derived on a successful
    ///   unlock, so a locked vault holds no plaintext key material in memory.
    pub async fn try_restore(&mut self) -> Result<(), VaultError> {
        let cached = self.encrypted_seed.read().await.clone();
        let (mut encrypted, from_disk) = match cached {
            Some(blob) => (blob, false),
            None => {
                let dir = self.data_dir().ok_or_else(|| {
                    VaultError::KeystoreError("cannot resolve home directory".to_string())
                })?;
                match read_seed_at(&dir)? {
                    Some(blob) => (blob, true),
                    None => return Ok(()),
                }
            }
        };

        if from_disk {
            // Migration #1: upgrade a legacy fast-KDF envelope before restoring.
            // A failed re-seal refuses the restore — never finish restoring while
            // the persisted envelope could not be upgraded.
            self.maybe_reseal_legacy_envelope()?;
            let dir = self.data_dir().ok_or_else(|| {
                VaultError::KeystoreError("cannot resolve home directory".to_string())
            })?;
            if let Some(blob) = read_seed_at(&dir)? {
                encrypted = blob;
            }
        }

        // Validate the blob decrypts to a well-formed payload; the plaintext is
        // dropped (and zeroized) immediately so the locked vault keeps none.
        let persistence = self.seed_persistence();
        drop(persistence.unseal_blob(&encrypted)?);

        *self.encrypted_seed.write().await = Some(encrypted);
        self.wipe_plaintext_secrets().await;

        {
            let mut host = self.plugin_host.write().await;
            host.initialize_default_plugins();
        }
        if self.tor.enabled() {
            self.tor.ensure_daemon();
        }

        self.initialized.store(true, Ordering::SeqCst);
        tracing::info!(
            "Vault state restored from persisted keystore (locked; plaintext not resident)"
        );
        Ok(())
    }

    /// Get the BIP-39 mnemonic phrase (for seed re-export in Settings).
    /// Returns None if not initialized or while the vault is locked (the
    /// plaintext is not resident until unlock).
    pub async fn get_mnemonic(&self) -> Option<String> {
        self.mnemonic.read().await.clone()
    }

    /// Unlock the vault with the BIP-39 passphrase.
    ///
    /// Verifies the typed passphrase by re-deriving the seed from the stored
    /// mnemonic and comparing to the stored seed. The passphrase is **never
    /// stored** — only a correct one reproduces the seed. On success, the
    /// auth manager transitions to `PasswordUnlocked` (perms = signable), the
    /// plaintext seed/mnemonic are hydrated into memory, and failed-attempt
    /// throttling resets. On a wrong passphrase the vault stays locked and a
    /// failed attempt is recorded (1s doubling to 30s after 3 failures).
    pub async fn unlock_with_password(&self, passphrase: &str) -> Result<(), VaultError> {
        // Must be initialized and currently locked.
        if !self.initialized.load(Ordering::SeqCst) {
            return Err(VaultError::NotInitialized);
        }
        if self.auth_manager.status().can_sign() {
            return Err(VaultError::Internal("Already unlocked".into()));
        }
        if let Some(seconds) = self.auth_manager.unlock_retry_after_seconds() {
            return Err(VaultError::Internal(format!(
                "Too many attempts, retry in {seconds}s"
            )));
        }

        // Load the plaintext material from memory, or unseal it temporarily
        // from the sealed blob when the vault was restored in a locked state.
        let (phrase, stored_seed, passphrase_protected) = {
            let existing_phrase = self.mnemonic.read().await.clone();
            let existing_seed = self.seed.read().await.clone();
            match (existing_phrase, existing_seed) {
                (Some(phrase), Some(seed)) => (Zeroizing::new(phrase), seed, None),
                _ => {
                    let payload = self
                        .seed_persistence()
                        .unseal_current()?
                        .ok_or_else(|| VaultError::Internal("No mnemonic stored".into()))?;
                    (payload.mnemonic, payload.seed, payload.passphrase_protected)
                }
            }
        };

        // Re-derive the seed from the mnemonic + typed passphrase.
        let words = crypto_core::keys::mnemonic_from_string(&phrase)
            .map_err(|e| VaultError::CryptoError(e.to_string()))?;
        let derived = crypto_core::keys::mnemonic_to_seed(words.as_words(), passphrase)
            .map_err(|e| VaultError::CryptoError(e.to_string()))?;

        // Constant-time compare of the 64-byte seed (avoids short-circuit
        // timing side channels that could leak passphrase correctness).
        let matches = bool::from(stored_seed.as_slice().ct_eq(derived.as_slice()));
        if !matches {
            if passphrase.is_empty() && passphrase_protected != Some(false) {
                tracing::warn!(
                    "password unlock: wallet requires a passphrase; empty passphrase rejected"
                );
                return Err(VaultError::Internal("Passphrase required".into()));
            }
            let delay = self.auth_manager.record_unlock_failure();
            tracing::warn!(
                "password unlock: passphrase did not reproduce the seed (failure #{}, backoff {}s)",
                self.auth_manager.unlock_failure_count(),
                delay
            );
            return Err(VaultError::Internal("Incorrect passphrase".into()));
        }
        self.auth_manager.reset_unlock_failures();

        // Migration #1: the passphrase reproduced the seed, but a legacy
        // fast-KDF envelope must be re-sealed with Argon2id before we report
        // an unlock. Failure refuses the unlock and leaves the vault locked.
        self.maybe_reseal_legacy_envelope()?;

        self.auth_manager
            .try_password()
            .map_err(|e| VaultError::Internal(e.to_string()))?;
        self.auth_manager.touch();

        // Hydrate the plaintext now that the credential is verified.
        if self.seed.read().await.is_none() {
            *self.seed.write().await = Some(Zeroizing::new(stored_seed.to_vec()));
        }
        if self.mnemonic.read().await.is_none() {
            *self.mnemonic.write().await = Some(phrase.to_string());
        }
        tracing::info!("vault unlocked via password");
        Ok(())
    }

    /// Unlock the vault via biometric. Ensures a fresh biometric prompt.
    pub async fn unlock_biometric(&self) -> Result<(), VaultError> {
        if !self.initialized.load(Ordering::SeqCst) {
            return Err(VaultError::NotInitialized);
        }
        // Prepare plaintext from the sealed blob before changing auth state so
        // an unseal failure cannot leave the vault unlocked without secrets.
        let pending = if self.seed.read().await.is_none() || self.mnemonic.read().await.is_none() {
            Some(
                self.seed_persistence()
                    .unseal_current()?
                    .ok_or(VaultError::NotInitialized)?,
            )
        } else {
            None
        };
        self.auth_manager
            .try_biometric()
            .map_err(|e| VaultError::Internal(e.to_string()))?;
        if let Some(payload) = pending {
            *self.seed.write().await = Some(Zeroizing::new(payload.seed.to_vec()));
            *self.mnemonic.write().await = Some(payload.mnemonic.to_string());
        }
        self.auth_manager.touch();
        tracing::info!("vault unlocked via biometric");
        Ok(())
    }

    /// Enable or disable Tor SOCKS5 proxy routing for plugin HTTP clients.
    ///
    /// Persists the preference (`<data_dir>/tor.json`), applies/clears the
    /// proxy on every registered plugin, best-effort starts/stops the managed
    /// `tor-daemon`, and returns the honest status (including whether the
    /// configured SOCKS port is actually listening).
    pub async fn set_tor_enabled(&self, enabled: bool) -> Result<tor::TorStatus, VaultError> {
        self.tor
            .set_enabled(&self.plugin_host, enabled)
            .await
            .map_err(VaultError::Internal)
    }

    /// Current Tor status snapshot (preference, build wiring, proxy, daemon probe).
    pub fn tor_status(&self) -> tor::TorStatus {
        self.tor.status()
    }

    /// Whether the Tor preference is currently enabled.
    pub fn tor_enabled(&self) -> bool {
        self.tor.enabled()
    }

    /// Enable/disable testnet-only enforcement. While enabled, the engine
    /// refuses create-account / sign / broadcast on mainnet networks.
    pub async fn set_testnet_only(&self, enabled: bool) -> Result<(), VaultError> {
        let host = self.plugin_host.read().await;
        host.set_testnet_only(enabled);
        tracing::info!("testnet-only enforcement -> {enabled}");
        Ok(())
    }

    /// Current testnet-only enforcement flag.
    pub async fn testnet_only_enabled(&self) -> bool {
        self.plugin_host.read().await.testnet_only_enabled()
    }

    /// Configure a monero-wallet-rpc URL for real XMR balance queries.
    /// Set before `initialize()` for it to take effect.
    pub fn with_xmr_wallet_rpc(mut self, url: impl Into<String>) -> Self {
        self.xmr_wallet_rpc_url = Some(url.into());
        self
    }

    /// Inject an encrypted seed blob (for restoring from file).
    /// The encrypted seed must be in the format (salt || nonce || ciphertext).
    /// Call this before `try_restore()` to bypass the default keystore path.
    pub fn set_encrypted_seed(&self, encrypted: Vec<u8>) {
        // SAFETY: This is called during vault initialization, before any
        // concurrent async access to encrypted_seed. The tokio RwLock
        // get_mut() is safe in this context because we hold no other
        // references and we're in a synchronous setup path.
        *self
            .encrypted_seed
            .try_write()
            .expect("try_restore not yet running") = Some(encrypted);
    }
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vault_new_is_uninitialized() {
        let vault = Vault::new();
        assert!(!vault.initialized.load(Ordering::SeqCst));
        assert!(vault.ipc_handle.is_none());
    }

    #[tokio::test]
    async fn vault_initialize_sets_flag() {
        // Generate a valid BIP-39 mnemonic
        let phrase =
            crypto_core::keys::generate_mnemonic(crypto_core::MnemonicStrength::TwelveWords)
                .expect("test invariant");
        let (mut vault, dir) = isolated_vault();
        vault
            .initialize(&phrase.to_string(), "test-passphrase")
            .await
            .expect("test invariant");
        assert!(vault.initialized.load(Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A vault isolated to its own temp directory.
    ///
    /// Without this, every test that initializes a vault writes to the real `~/.gullbur`, and the device-key
    /// fallback collides too: two suites run in parallel produced different seeds at the same path and
    /// failed 2/73 while passing 73/73 serially.
    fn isolated_vault() -> (Vault, std::path::PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ge-vault-test-{nanos}"));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let provided = dir.clone();
        let vault = Vault::new().with_data_dir(&dir).with_key_provider(Box::new(
            keystore_core::FileDeviceKeyProvider::new(provided),
        ));
        (vault, dir)
    }

    #[tokio::test]
    async fn vault_initialize_returns_bip44_key() {
        let phrase =
            crypto_core::keys::generate_mnemonic(crypto_core::MnemonicStrength::TwelveWords)
                .expect("test invariant");
        let (mut vault, dir) = isolated_vault();
        let key = vault
            .initialize(&phrase.to_string(), "test-passphrase")
            .await
            .expect("test invariant");
        assert_eq!(key.key_type, crypto_core::KeyType::Secp256k1);
        assert!(key.key_id.contains("bip44"));
        assert!(!key.public_key.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_initialize_generates_seed() {
        let (mut vault, dir) = isolated_vault();
        vault
            .initialize("", "test-passphrase")
            .await
            .expect("test invariant");
        assert!(vault.initialized.load(Ordering::SeqCst));
        assert!(vault.seed.read().await.is_some());
        assert!(vault.encrypted_seed.read().await.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn initialize_rejects_passphrase_shorter_than_minimum() {
        let (mut vault, dir) = isolated_vault();
        for weak in ["", "short", "1234567"] {
            let err = vault
                .initialize("", weak)
                .await
                .expect_err("weak passphrase must be rejected");
            assert!(
                matches!(err, VaultError::InvalidPassphrase(_)),
                "expected InvalidPassphrase for {weak:?}, got {err:?}"
            );
            assert!(!vault.initialized.load(Ordering::SeqCst));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lock_and_wipe_wipes_plaintext_and_unlock_hydrates_it_again() {
        let (mut vault, dir) = isolated_vault();
        vault
            .initialize("", "correct horse battery staple")
            .await
            .expect("initialize");
        let original_seed = vault
            .seed
            .read()
            .await
            .as_ref()
            .expect("seed after initialize")
            .to_vec();
        assert!(vault.mnemonic.read().await.is_some());

        let _ = vault.lock_and_wipe().await;
        assert!(vault.seed.read().await.is_none(), "lock must wipe seed");
        assert!(
            vault.mnemonic.read().await.is_none(),
            "lock must wipe mnemonic"
        );
        assert!(vault.auth_manager.status().is_locked());

        // Wrong passphrase must fail while the sealed blob remains available.
        assert!(
            vault
                .unlock_with_password("wrong-passphrase")
                .await
                .is_err()
        );
        assert!(vault.seed.read().await.is_none());

        vault
            .unlock_with_password("correct horse battery staple")
            .await
            .expect("unlock hydrates secrets");
        assert_eq!(
            vault.seed.read().await.as_ref().expect("seed").as_slice(),
            original_seed.as_slice()
        );
        assert!(vault.mnemonic.read().await.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn try_restore_leaves_no_plaintext_resident_while_locked() {
        let (mut first, dir) = isolated_vault();
        first
            .initialize("", "correct horse battery staple")
            .await
            .expect("initialize");
        drop(first);

        let mut restored = Vault::new().with_data_dir(&dir);
        restored.try_restore().await.expect("try_restore");
        assert!(restored.initialized.load(Ordering::SeqCst));
        assert!(
            restored.seed.read().await.is_none(),
            "restored locked vault must not retain plaintext seed"
        );
        assert!(
            restored.mnemonic.read().await.is_none(),
            "restored locked vault must not retain plaintext mnemonic"
        );
        assert!(restored.encrypted_seed.read().await.is_some());

        // Empty passphrase for a passphrase-protected wallet is rejected.
        let err = restored
            .unlock_with_password("")
            .await
            .expect_err("empty passphrase must be rejected");
        assert!(err.to_string().contains("Passphrase required"), "{err}");
        assert!(restored.seed.read().await.is_none());

        restored
            .unlock_with_password("correct horse battery staple")
            .await
            .expect("unlock restored vault");
        assert!(restored.seed.read().await.is_some());
        assert!(restored.mnemonic.read().await.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn try_restore_honors_injected_encrypted_seed() {
        let dir_a = std::env::temp_dir().join(format!(
            "ge-vault-import-a-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let dir_b = std::env::temp_dir().join(format!(
            "ge-vault-import-b-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let mut source = Vault::new()
            .with_data_dir(&dir_a)
            .with_key_provider(Box::new(TestKeyProvider));
        source
            .initialize("", "correct horse battery staple")
            .await
            .expect("initialize source");
        let expected_seed = source.seed.read().await.as_ref().expect("seed").to_vec();
        let blob = source
            .encrypted_seed
            .read()
            .await
            .clone()
            .expect("sealed blob");
        drop(source);

        let mut imported = Vault::new()
            .with_data_dir(&dir_b)
            .with_key_provider(Box::new(TestKeyProvider));
        imported.set_encrypted_seed(blob);
        imported.try_restore().await.expect("restore imported blob");
        assert!(imported.initialized.load(Ordering::SeqCst));
        assert!(imported.seed.read().await.is_none());
        imported
            .unlock_with_password("correct horse battery staple")
            .await
            .expect("unlock imported blob");
        assert_eq!(
            imported
                .seed
                .read()
                .await
                .as_ref()
                .expect("seed")
                .as_slice(),
            expected_seed.as_slice()
        );
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    async fn test_create_account_fails_when_not_initialized() {
        let vault = Vault::new();
        let result = vault.create_account("bitcoin", 0).await;
        assert!(result.is_err());
    }

    /// A deterministic DeviceKeyProvider — stands in for an Android KeyStore
    /// backend and proves the injected provider is actually used for sealing.
    #[derive(Debug)]
    struct TestKeyProvider;

    impl keystore_core::DeviceKeyProvider for TestKeyProvider {
        fn backend_name(&self) -> &'static str {
            "test-keystore"
        }
        fn get_or_create_key(&self) -> Result<[u8; 32], keystore_core::KeystoreError> {
            Ok([0x99; 32])
        }
    }

    #[tokio::test]
    async fn vault_uses_injected_key_provider() {
        // Default backend on desktop is file-backed.
        let vault = Vault::new();
        assert_eq!(vault.backend_name(), "file");

        // Inject a KeyStore-style provider — the vault must now report it.
        let vault = Vault::new().with_key_provider(Box::new(TestKeyProvider));
        assert_eq!(vault.backend_name(), "test-keystore");

        // End-to-end: initialize with the injected provider seals a keystore
        // that decrypts back to the same seed via the SAME provider.
        let phrase =
            crypto_core::keys::generate_mnemonic(crypto_core::MnemonicStrength::TwelveWords)
                .expect("test invariant");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ge-vault-injected-{nanos}"));
        let mut vault = Vault::new()
            .with_data_dir(&dir)
            .with_key_provider(Box::new(TestKeyProvider));
        vault
            .initialize(&phrase.to_string(), "test-passphrase")
            .await
            .expect("test invariant");

        let encrypted = vault.encrypted_seed.read().await.clone().expect("sealed");
        // Decrypt with the injected provider's fixed key — must round-trip.
        let decrypted =
            keystore_core::vault::decrypt_with_password(&[0x99; 32], &encrypted, b"vault-seed")
                .expect("provider key must decrypt the sealed seed");
        let payload: serde_json::Value = serde_json::from_slice(&decrypted).expect("payload json");
        assert!(
            payload["mnemonic"]
                .as_str()
                .map(|s| !s.is_empty())
                .unwrap_or(false),
            "sealed seed restores the mnemonic"
        );
    }

    /// The Tauri surface dispatches through `Vault::dispatch_registered`, which must
    /// consult the same `auth_rule` / `auth_guard` as the WS registry: locked → -32002,
    /// unlocked without a capability → -32002 `data.capability = "missing"`, valid
    /// capability from this vault's authority → the handler actually runs.
    #[tokio::test]
    async fn dispatch_registered_enforces_the_auth_guard_for_the_tauri_surface() {
        let vault = Vault::new();
        let params = serde_json::json!({ "network": "ethereum", "signed_tx_hex": "zz" });

        // Locked: protected method is refused before any handler runs.
        let err = vault
            .dispatch_registered("vault.broadcast_transaction", params.clone())
            .await
            .expect_err("locked vault must reject a protected method");
        assert_eq!(err.code, -32002);

        // Ambient unlock without a per-call capability → capability "missing".
        vault.auth_manager.try_biometric().expect("test invariant");
        let err = vault
            .dispatch_registered("vault.broadcast_transaction", params.clone())
            .await
            .expect_err("missing capability must be rejected");
        assert_eq!(err.code, -32002);
        let data = err.data.expect("capability error data");
        assert_eq!(data["capability"], "missing");
        assert_eq!(data["required_level"], "biometric_unlocked");

        // Invalid token → capability "invalid".
        let err = vault
            .dispatch_registered(
                "vault.broadcast_transaction",
                serde_json::json!({
                    "network": "ethereum",
                    "signed_tx_hex": "zz",
                    "__capability": "not-a-real-token",
                }),
            )
            .await
            .expect_err("invalid capability must be rejected");
        assert_eq!(err.code, -32002);
        assert_eq!(err.data.expect("data")["capability"], "invalid");

        // Valid capability minted by this vault's authority → guard passes and the
        // handler runs (the handler's own invalid-hex error, not a -32002).
        let token = vault
            .capabilities
            .issue(auth_core::AuthStatus::BiometricUnlocked);
        let err = vault
            .dispatch_registered(
                "vault.broadcast_transaction",
                serde_json::json!({
                    "network": "ethereum",
                    "signed_tx_hex": "zz",
                    "__capability": token,
                }),
            )
            .await
            .expect_err("handler rejects malformed hex");
        assert_eq!(err.code, -32000);
        assert!(
            err.message.contains("Invalid hex"),
            "expected the handler's error, got: {}",
            err.message
        );
    }

    /// H-9: a token minted for method A must be rejected on method B at the
    /// real dispatcher boundary (same `-32002` / capability `"invalid"` shape
    /// as an invalid token).
    #[tokio::test]
    async fn dispatch_registered_rejects_a_scoped_token_for_another_method() {
        let vault = Vault::new();
        vault.auth_manager.try_biometric().expect("test invariant");
        let token = vault.capabilities.issue_scoped(
            auth_core::AuthStatus::BiometricUnlocked,
            ["vault.get_balance"],
        );

        // Method B (out of scope) is rejected by the guard before the handler.
        let err = vault
            .dispatch_registered(
                "vault.create_account",
                serde_json::json!({
                    "network": "sepolia",
                    "index": 0,
                    "__capability": token,
                }),
            )
            .await
            .expect_err("token minted for get_balance must be rejected on create_account");
        assert_eq!(err.code, -32002);
        let data = err.data.expect("capability error data");
        assert_eq!(data["capability"], "invalid");
        assert_eq!(data["required_level"], "biometric_unlocked");

        // Method A (in scope) passes the guard and reaches its handler body.
        let outcome = vault
            .dispatch_registered(
                "vault.get_balance",
                serde_json::json!({
                    "network": "sepolia",
                    "address": "0x0000000000000000000000000000000000000000",
                    "__capability": token,
                }),
            )
            .await;
        match outcome {
            Ok(_) => {}
            Err(err) => assert_ne!(
                err.code, -32002,
                "in-scope method must pass the guard, got: {err:?}"
            ),
        }
    }
}

#[cfg(test)]
mod seed_persist_tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ge-seed-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn atomic_write_leaves_no_temp_and_is_owner_only() {
        let dir = scratch("ok");
        let blob = vec![0xABu8; 64];
        write_seed_atomic(&dir, &blob).expect("write");
        let target = dir.join(SEED_FILE);
        assert!(target.exists(), "target missing");
        assert!(
            !dir.join(format!("{SEED_FILE}.tmp")).exists(),
            "temp file left behind"
        );
        assert_eq!(std::fs::read(&target).expect("read"), blob);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "seed blob must be owner-only");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overwrite_replaces_content() {
        let dir = scratch("over");
        write_seed_atomic(&dir, &vec![1u8; 64]).expect("first");
        write_seed_atomic(&dir, &vec![2u8; 80]).expect("second");
        assert_eq!(
            std::fs::read(dir.join(SEED_FILE)).expect("read"),
            vec![2u8; 80]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncated_blob_is_corrupt_not_missing() {
        let dir = scratch("trunc");
        std::fs::write(dir.join(SEED_FILE), b"GBKF\x02short").expect("seed truncated write");
        match read_seed_at(&dir) {
            Err(VaultError::Corrupt(msg)) => {
                assert!(msg.contains("shorter"), "unexpected message: {msg}")
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn absent_file_is_none_not_corrupt() {
        let dir = scratch("none");
        assert!(matches!(read_seed_at(&dir), Ok(None)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn impossible_directory_errors_instead_of_succeeding() {
        let dir = scratch("impossible");
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").expect("blocker");
        let res = write_seed_atomic(&blocker.join("sub"), &[0u8; 64]);
        assert!(
            res.is_err(),
            "writing under a regular file must fail, not pass"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
