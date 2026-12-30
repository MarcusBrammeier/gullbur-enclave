//! Ledger hardware-wallet adapter for the vault.
//!
//! The vault never touches `gullbur_ledger` devices directly from handlers:
//! it goes through [`LedgerManager`], which owns the transport factory. The
//! default factory opens the first Ledger HID interface via
//! [`LinuxHidraw::open`]; tests inject a scripted `MockTransport` factory with
//! [`LedgerManager::with_factory`] so account-import behaviour is covered
//! without a physical device.

use std::sync::Arc;

use gullbur_ledger::{LedgerError, LinuxHidraw, Transport};

/// Factory that opens a device transport or explains why no device is usable.
pub type LedgerTransportFactory =
    Arc<dyn Fn() -> Result<Box<dyn Transport>, LedgerError> + Send + Sync>;

/// Opens Ledger devices for the vault and wraps the stateless ETH address
/// command used by `vault.ledger_import_evm_account`.
#[derive(Clone)]
pub struct LedgerManager {
    factory: Option<LedgerTransportFactory>,
}

impl LedgerManager {
    /// Production manager: opens the first Ledger hidraw interface.
    pub fn new() -> Self {
        Self { factory: None }
    }

    /// Test/embedding seam: use a custom transport factory instead of the
    /// real hidraw discovery. The factory is called once per operation.
    pub fn with_factory(factory: LedgerTransportFactory) -> Self {
        Self {
            factory: Some(factory),
        }
    }

    /// Opens a device transport. Returns [`LedgerError::NoDevice`] when no
    /// Ledger interface is present, or the factory's error for fake devices.
    pub fn open(&self) -> Result<Box<dyn Transport>, LedgerError> {
        match &self.factory {
            Some(factory) => factory(),
            None => LinuxHidraw::open().map(|transport| Box::new(transport) as Box<dyn Transport>),
        }
    }

    /// Whether a Ledger device can currently be opened.
    pub fn available(&self) -> bool {
        self.open().is_ok()
    }

    /// Reads the Ethereum address and uncompressed public key at `path` from
    /// the device (Ethereum app, `GET_PUBLIC_KEY`). With `display = true` the
    /// device shows the address and waits for confirmation.
    ///
    /// Returns `(address_with_0x, pubkey_hex)`.
    pub fn eth_public_key(
        &self,
        path: &str,
        display: bool,
    ) -> Result<(String, String), LedgerError> {
        let mut transport = self.open()?;
        let address = gullbur_ledger::eth::get_address(transport.as_mut(), path, display)?;
        Ok((address.address, hex::encode(address.pubkey)))
    }
}

impl Default for LedgerManager {
    fn default() -> Self {
        Self::new()
    }
}
