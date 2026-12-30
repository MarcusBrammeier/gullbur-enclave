//! Watch-only, hardware, multisig and testnet-only guards for [`PluginHost`].
//!
//! Pure predicates over the stored account list plus the testnet-only
//! enforcement flag that refuses mainnet operations while enabled.

use wallet_plugin::PluginError;

use super::PluginHost;
use super::accounts_store::addresses_equal;

/// Error message for any attempt to sign or send from a hardware-wallet
/// account. Device signing is not implemented yet (only address import is).
pub const HARDWARE_SIGNING_UNSUPPORTED: &str = "hardware-account signing is not implemented yet";

impl PluginHost {
    /// Whether `address` is a watch-only account (no key material, cannot sign
    /// or send).
    pub fn is_watch_only_address(&self, address: &str) -> bool {
        let accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        accts
            .iter()
            .any(|acct| acct.watch_only && addresses_equal(&acct.address, address))
    }

    /// Whether `address` is a stored BTC P2WSH multisig account (carries
    /// `multisig` metadata). Used to tag pending broadcast entries as
    /// `multisig` when the caller passes the multisig owner address.
    pub fn is_multisig_address(&self, address: &str) -> bool {
        let accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        accts
            .iter()
            .any(|acct| acct.multisig.is_some() && addresses_equal(&acct.address, address))
    }

    /// Whether `address` belongs to a hardware-wallet account. Hardware
    /// accounts have no local key material and cannot sign until device
    /// signing is implemented.
    pub fn is_hardware_address(&self, address: &str) -> bool {
        let accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        accts
            .iter()
            .any(|acct| acct.hardware.is_some() && addresses_equal(&acct.address, address))
    }
    /// Set testnet-only enforcement. While true, create/sign/broadcast refuse
    /// mainnet networks.
    pub fn set_testnet_only(&self, enabled: bool) {
        self.testnet_only
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
    }

    /// Current testnet-only enforcement flag.
    pub fn testnet_only_enabled(&self) -> bool {
        self.testnet_only.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Refuse mainnet operations while testnet-only is set.
    ///
    /// Network ids are resolved through [`crate::beta_gate::find_network_spec`]
    /// so CAIP-2/CAIP-10 spellings (`eip155:8453`) are subject to the same
    /// testnet-only enforcement as plugin network ids (`base`).
    pub(crate) fn ensure_testnet_ok(&self, network: &str) -> Result<(), PluginError> {
        if !self.testnet_only_enabled() {
            return Ok(());
        }
        if let Some(spec) = crate::beta_gate::find_network_spec(self, network) {
            if spec.is_testnet {
                return Ok(());
            }
            return Err(PluginError::UnsupportedNetwork(format!(
                "network '{network}' is mainnet; disable testnet-only mode to use it"
            )));
        }
        Ok(())
    }
}
