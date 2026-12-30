//! Ledger hardware-wallet packet layer (L1 foundation).
//!
//! This crate speaks the Ledger HID/APDU wire protocol and the stateless
//! commands of the Bitcoin and Ethereum apps. It does not hold keys and is not
//! a signer by itself; the vault integration (hardware [`SignerHandle`] and
//! approval flow) is the next layer.
//!
//! * [`transport::Transport`] — 64-byte HID reports; [`transport::LinuxHidraw`]
//!   discovers and opens `/dev/hidrawN` for Ledger vendor id `0x2c97`.
//! * [`framing`] — `channel 0x0101`, tag `0x05`, 2-byte sequence, 2-byte length
//!   prefix.
//! * [`apdu`] — short APDU encoding and [`apdu::exchange`] with `SW 0x9000`
//!   checking.
//! * [`btc`] — `GET_EXTENDED_PUBKEY` / `GET_MASTER_FINGERPRINT`, PSBT stub.
//! * [`eth`] — `GET_PUBLIC_KEY`, `GET_APP_CONFIGURATION`,
//!   `SIGN_TRANSACTION` chunk framing and signature parsing.
//!
//! See `docs/LEDGER.md` for the wire protocol sources, what is verified versus
//! assumed, and what comes next.
//!
//! [`SignerHandle`]: https://github.com/MarcusBrammeier/gullbur-enclave

#![forbid(unsafe_code)]

pub mod apdu;
pub mod btc;
pub mod error;
pub mod eth;
pub mod framing;
pub mod mock;
pub mod path;
pub mod transport;

pub(crate) mod base58check;

pub use apdu::{Apdu, exchange};
pub use error::{LedgerError, SW_DENY, SW_OK, status_name};
pub use path::{HARDENED_BIT, encode_bip32_path, encode_path_components, parse_bip32_path};
pub use transport::{LEDGER_VENDOR_ID, LinuxHidraw, Transport, discover_hidraw};
