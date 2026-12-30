//! In-house Bitcoin primitives — a drop-in replacement for the parts of
//! `rust-bitcoin` this workspace uses.
//!
//! Pure Rust: hashes via `sha2`/`ripemd`, public keys via `k256`. No C crypto.
//! Base58Check, bech32 (BIP-173, segwit v0 P2WPKH), consensus encoding and
//! script serialization are implemented here.
//!
//! Semantics deliberately mirror rust-bitcoin 0.32 so the plugin port is
//! mechanical:
//! - [`Txid`] stores bytes in internal (wire) order; `Display`/`FromStr` use the
//!   reversed display order used by explorers; consensus encoding is raw
//!   internal bytes.
//! - [`Transaction`] encodes the segwit marker/flag (`0x00 0x01`) iff at least
//!   one input carries a non-empty witness; [`Transaction::txid`] hashes the
//!   legacy (witness-stripped) encoding.
//! - [`Address`] parses into the `NetworkUnchecked` state and validates with
//!   [`Address::require_network`], matching rust-bitcoin's parse/validate flow.

pub mod address;
pub mod amount;
pub mod consensus;
pub mod ecdsa;
pub mod hash;
pub mod key;
pub mod network;
pub mod psbt;
pub mod script;
pub mod sighash;
pub mod tx;

pub use address::{Address, AddressError};
pub use amount::{Amount, AmountError, LockTime, Sequence};
pub use consensus::{deserialize, serialize};
pub use ecdsa::{EcdsaError, Signature};
pub use hash::{
    PubkeyHash, ScriptHash, Txid, TxidParseError, WPubkeyHash, WScriptHash, hash160, ripemd160,
    sha256, sha256d,
};
pub use key::{CompressedPublicKey, PublicKey, PublicKeyError};
pub use network::{AddressParams, Network, NetworkKind};
pub use psbt::Psbt;
pub use script::ScriptBuf;
pub use sighash::{EcdsaSighashType, LegacySighash, SegwitV0Sighash, SighashCache, SighashError};
pub use tx::{OutPoint, Transaction, TxIn, TxOut, Version, Witness};

// rust-bitcoin-compatible module paths used by the plugins today.
pub use address::{base58, bech32};
pub use hash::hashes;
pub mod absolute {
    pub use crate::amount::LockTime;
}
pub mod transaction {
    pub use crate::tx::Version;
}
