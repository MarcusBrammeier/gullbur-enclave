//! In-house BIP-39 mnemonics and BIP-32 hierarchical deterministic keys.
//!
//! Replaces the `bip39` and `bip32` crates with a small, auditable
//! implementation over the workspace's existing primitives (`hmac`, `sha2`,
//! `ripemd`, `k256`, `rand`). No C crypto, no new external crates.
//!
//! Scope and limits:
//! - BIP-39: English 2048-word list only. Word counts 12/15/18/21/24
//!   (entropy 16/20/24/28/32 bytes), checksum validation and
//!   PBKDF2-HMAC-SHA512 seed derivation (2048 rounds).
//! - NFKD normalization is **not** implemented. All words and passphrases are
//!   required to be ASCII: ASCII is unchanged by NFKD, so every ASCII input
//!   produces the BIP-39-canonical result. Non-ASCII input is rejected with
//!   [`MnemonicError::NonAscii`] rather than silently deriving a wrong seed.
//! - BIP-32: secp256k1 extended private/public keys, hardened and normal child
//!   derivation, Base58Check `xprv`/`xpub` serialization and parsing.

mod base58;
pub mod mnemonic;
pub mod wordlist;
pub mod xprv;

pub use mnemonic::{Mnemonic, MnemonicError};
pub use wordlist::WORDS;
pub use xprv::{ChildNumber, XPrv, XPrvError, XPub};
