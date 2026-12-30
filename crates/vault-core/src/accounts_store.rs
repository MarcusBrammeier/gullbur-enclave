//! Account persistence and stored-account management for [`PluginHost`].
//!
//! Encrypted `accounts.json` load/save (device-key AES-256-GCM, plaintext
//! refused), the XMR scan-state file wiring, and the host methods that create,
//! list, or look up derived, watch-only, multisig, and hardware accounts.

use std::path::PathBuf;

use keystore_core::DeviceKeyProvider;
use keystore_core::vault;
use wallet_plugin::{Account, HardwareInfo, MultisigInfo, MultisigSpec, PluginError};

use super::PluginHost;

/// Path for persisted accounts, relative to ~/.gullbur/
pub(super) const ACCOUNTS_FILE: &str = "accounts.json";
/// AAD binding the encrypted accounts file to its context.
const ACCOUNTS_AAD: &[u8] = b"gullbur-accounts";
/// Encrypted local-scanner state file, relative to ~/.gullbur/.
const XMR_SCAN_STATE_FILE: &str = "xmr-scan-state.enc";

/// Accounts file path under a given home directory (`<home>/.gullbur/accounts.json`).
pub(super) fn accounts_path_in(home: &std::path::Path) -> PathBuf {
    home.join(".gullbur").join(ACCOUNTS_FILE)
}

/// Compare two addresses for account lookups.
///
/// EVM hex addresses are case-insensitive (EIP-55 checksum casing), and Bech32
/// addresses are valid in all-lowercase or all-uppercase form (BIP-173), so
/// both spellings compare equal. Base58/XMR addresses remain case-sensitive.
pub(super) fn addresses_equal(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    if a == b {
        return true;
    }
    if a.eq_ignore_ascii_case(b) {
        let lower = a.to_ascii_lowercase();
        let is_evm = lower.starts_with("0x");
        let is_bech32 = ["bc1", "tb1", "bcrt1", "ltc1", "tltc1"]
            .iter()
            .any(|prefix| lower.starts_with(prefix));
        if is_evm || is_bech32 {
            return true;
        }
    }
    false
}

/// Encrypted XMR scan-state path under a given home directory
/// (`<home>/.gullbur/xmr-scan-state.enc`).
pub(super) fn xmr_scan_state_path(home: &std::path::Path) -> PathBuf {
    home.join(".gullbur").join(XMR_SCAN_STATE_FILE)
}

/// Device key under a given home directory (`<home>/.gullbur/keystore.key`).
pub(super) fn device_key_in(
    home: &std::path::Path,
) -> Result<[u8; 32], keystore_core::KeystoreError> {
    keystore_core::FileDeviceKeyProvider::new(home.join(".gullbur")).get_or_create_key()
}

/// Load accounts from `<home>/.gullbur/accounts.json`.
///
/// The file is AES-256-GCM encrypted at rest (device-key). Decryption must
/// succeed and parse as JSON; a plaintext JSON file (legacy format or a
/// tampered/downgraded file) is **never** accepted — loading fails closed to
/// an empty account list. Returns an empty vec if the file is missing,
/// unreadable, not an encrypted device-key blob, fails authentication, or
/// does not parse.
pub(super) fn load_accounts_from_home(home: &std::path::Path) -> Vec<Account> {
    let path = accounts_path_in(home);
    let raw = match std::fs::read(&path) {
        Ok(r) => r,
        Err(_) => return vec![],
    };

    let key = match device_key_in(home) {
        Ok(key) => key,
        Err(error) => {
            tracing::warn!(
                "refusing to load accounts {}: device key unavailable: {error}",
                path.display()
            );
            return vec![];
        }
    };

    match vault::decrypt_file_with_key(&key, &raw, ACCOUNTS_AAD) {
        Ok(Some(plaintext)) => match serde_json::from_slice::<Vec<Account>>(&plaintext) {
            Ok(accounts) => accounts,
            Err(error) => {
                tracing::warn!(
                    "refusing to load accounts {}: decrypted payload is not valid JSON: {error}",
                    path.display()
                );
                vec![]
            }
        },
        Ok(None) => {
            tracing::warn!(
                "refusing to load accounts {}: file is not an encrypted device-key blob (plaintext fallback disabled)",
                path.display()
            );
            vec![]
        }
        Err(error) => {
            tracing::warn!(
                "refusing to load accounts {}: decryption/authentication failed: {error}",
                path.display()
            );
            vec![]
        }
    }
}

/// Load accounts from `~/.gullbur/accounts.json`.
pub(super) fn load_accounts_from_disk() -> Vec<Account> {
    match gullbur_homedir::home_dir() {
        Some(h) => load_accounts_from_home(&h),
        None => vec![],
    }
}

/// Save accounts to `<home>/.gullbur/accounts.json`, encrypted at rest.
pub(super) fn save_accounts_to_home(home: &std::path::Path, accounts: &[Account]) {
    let path = accounts_path_in(home);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let json = match serde_json::to_vec(accounts) {
        Ok(j) => j,
        Err(_) => return,
    };
    // Encrypt with the device key; on key failure, skip writing rather than
    // silently dropping to plaintext (defense-in-depth: never write secrets
    // unencrypted once the encrypted path exists).
    if let Ok(key) = device_key_in(home)
        && let Ok(blob) = vault::encrypt_file_with_key(&key, &json, ACCOUNTS_AAD)
    {
        let _ = std::fs::write(&path, &blob);
        // Encrypted secret-adjacent file: owner-only on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

/// Save accounts to `~/.gullbur/accounts.json`, encrypted at rest.
pub(super) fn save_accounts_to_disk(accounts: &[Account]) {
    if let Some(h) = gullbur_homedir::home_dir() {
        save_accounts_to_home(&h, accounts);
    }
}

/// Attach encrypted local-scanner persistence to an XMR plugin using
/// `<home>/.gullbur/xmr-scan-state.enc` and the device key
/// (`<home>/.gullbur/keystore.key`). If the home directory or device key is
/// unavailable, logs a warning and returns the plugin with in-memory state so
/// the XMR feature still works.
#[cfg(feature = "plugins")]
pub fn attach_xmr_scan_state(plugin: plugin_xmr::XmrPlugin) -> plugin_xmr::XmrPlugin {
    match gullbur_homedir::home_dir() {
        Some(home) => attach_xmr_scan_state_in(&home, plugin),
        None => {
            tracing::warn!("XMR scan-state persistence disabled: home directory unavailable");
            plugin
        }
    }
}

/// [`attach_xmr_scan_state`] for an explicit home directory (testable without
/// mutating the process-wide home).
#[cfg(feature = "plugins")]
pub(super) fn attach_xmr_scan_state_in(
    home: &std::path::Path,
    plugin: plugin_xmr::XmrPlugin,
) -> plugin_xmr::XmrPlugin {
    match device_key_in(home) {
        Ok(key) => plugin.with_scan_state(xmr_scan_state_path(home), key),
        Err(e) => {
            tracing::warn!("XMR scan-state persistence disabled: device key unavailable: {e}");
            plugin
        }
    }
}

impl PluginHost {
    pub async fn create_account(
        &self,
        seed: &[u8],
        index: u32,
        network: &str,
    ) -> Result<Account, PluginError> {
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let account = Self::plugin_create_account(&plugin, seed, index, network).await?;
        {
            let mut accts = self
                .accounts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            accts.push(account.clone());
            if self.persist_accounts {
                save_accounts_to_disk(&accts);
            }
        }
        Ok(account)
    }

    /// List all accounts (derived and watch-only) known to the host.
    pub fn list_accounts(&self) -> Vec<Account> {
        self.accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Add an address-only (watch-only) account after validating the network
    /// and address through the routed plugin.
    ///
    /// A watch-only account carries no key material: it can show balances and
    /// history but can never send or sign. It lives in the same persisted
    /// `accounts.json` list as derived accounts with `watch_only: true`.
    pub async fn add_watch_only_account(
        &self,
        network: &str,
        address: &str,
        label: Option<String>,
    ) -> Result<Account, PluginError> {
        let address = address.trim();
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let valid = plugin.validate_address(address, network).await?;
        if !valid {
            return Err(PluginError::InvalidAddress(format!(
                "address is not valid for network '{network}'"
            )));
        }
        let label = label
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let mut accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if accts
            .iter()
            .any(|acct| acct.network == network && addresses_equal(&acct.address, address))
        {
            return Err(PluginError::InvalidAddress(
                "account already exists for this network and address".to_string(),
            ));
        }
        let account = Account {
            id: format!("watch-only:{network}:{address}"),
            network: network.to_string(),
            address: address.to_string(),
            path: None,
            label,
            index: 0,
            watch_only: true,
            multisig: None,
            hardware: None,
        };
        accts.push(account.clone());
        if self.persist_accounts {
            save_accounts_to_disk(&accts);
        }
        Ok(account)
    }

    /// Create an m-of-n P2WSH multisig descriptor through the routed plugin and
    /// persist a watch-only account for its address.
    ///
    /// The returned account carries the canonicalized descriptor in
    /// [`Account::multisig`], so `build_multisig_spend` can recover the full
    /// [`MultisigSpec`] from the stored address alone.
    pub async fn create_multisig(
        &self,
        network: &str,
        m: u8,
        pubkeys: Vec<Vec<u8>>,
        label: Option<String>,
    ) -> Result<(MultisigSpec, Account), PluginError> {
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let spec = plugin.create_multisig(network, m, pubkeys).await?;
        let label = label
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let mut accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if accts
            .iter()
            .any(|acct| acct.network == network && addresses_equal(&acct.address, &spec.address))
        {
            return Err(PluginError::InvalidAddress(
                "account already exists for this network and address".to_string(),
            ));
        }
        let account = Account {
            id: format!("watch-only:{network}:{}", spec.address),
            network: network.to_string(),
            address: spec.address.clone(),
            path: None,
            label,
            index: 0,
            watch_only: true,
            multisig: Some(MultisigInfo {
                m: spec.m,
                n: spec.n,
                pubkeys: spec.pubkeys.iter().map(hex::encode).collect(),
                witness_script: hex::encode(&spec.witness_script),
            }),
            hardware: None,
        };
        accts.push(account.clone());
        if self.persist_accounts {
            save_accounts_to_disk(&accts);
        }
        Ok((spec, account))
    }

    /// Recover the stored [`MultisigSpec`] for a watch-only multisig account
    /// from its persisted metadata. Returns `None` when the address is unknown,
    /// is not a multisig account, or its stored hex metadata is malformed.
    pub fn multisig_spec_for(&self, network: &str, address: &str) -> Option<MultisigSpec> {
        let accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let acct = accts.iter().find(|acct| {
            acct.network == network
                && acct.multisig.is_some()
                && addresses_equal(&acct.address, address)
        })?;
        let info = acct.multisig.as_ref()?;
        let pubkeys = info
            .pubkeys
            .iter()
            .map(hex::decode)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let witness_script = hex::decode(&info.witness_script).ok()?;
        Some(MultisigSpec {
            m: info.m,
            n: info.n,
            pubkeys,
            witness_script,
            address: acct.address.clone(),
            network: acct.network.clone(),
        })
    }
    /// Add a hardware-wallet account imported from a device (currently the
    /// Ledger Ethereum app).
    ///
    /// Rejects duplicate addresses (`account already exists`), fills in a
    /// default `Ledger <n>` label when none is supplied, and persists the
    /// account in the same encrypted `accounts.json` as derived/watch-only
    /// accounts.
    pub fn add_hardware_account(
        &self,
        network: &str,
        address: &str,
        path: &str,
        pubkey: String,
        label: Option<String>,
    ) -> Result<Account, PluginError> {
        if self.resolve(network).is_none() {
            return Err(PluginError::UnsupportedNetwork(network.to_string()));
        }
        let address = address.trim();
        let label = label
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let mut accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if accts
            .iter()
            .any(|acct| addresses_equal(&acct.address, address))
        {
            return Err(PluginError::InvalidAddress(
                "account already exists".to_string(),
            ));
        }
        let label = label.unwrap_or_else(|| {
            let existing = accts.iter().filter(|acct| acct.hardware.is_some()).count();
            format!("Ledger {}", existing + 1)
        });
        let account = Account {
            id: format!("hw:ledger:{address}"),
            network: network.to_string(),
            address: address.to_string(),
            path: Some(path.to_string()),
            label: Some(label),
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: Some(HardwareInfo {
                kind: "ledger".to_string(),
                path: path.to_string(),
                pubkey,
            }),
        };
        accts.push(account.clone());
        if self.persist_accounts {
            save_accounts_to_disk(&accts);
        }
        Ok(account)
    }
}
