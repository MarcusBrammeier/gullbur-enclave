//! Public keys backed by pure-Rust `k256`.

use std::fmt;

use crate::hash::{PubkeyHash, WPubkeyHash, hash160};
use k256::elliptic_curve::sec1::ToSec1Point;

/// Error decoding a SEC1 public key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PublicKeyError {
    /// The bytes were not a valid SEC1 secp256k1 public key.
    #[error("invalid SEC1 public key")]
    InvalidPublicKey,
    /// A compressed key must be exactly 33 bytes.
    #[error("compressed public key must be 33 bytes, got {0}")]
    InvalidLength(usize),
}

/// A secp256k1 public key (full SEC1 key, compressed on serialization).
///
/// Mirrors the parts of rust-bitcoin's `PublicKey` the plugins use: construction
/// from SEC1 bytes or a secret key, compressed serialization, and hash160
/// pubkey hashes. Signing/verification helpers are added in a later packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    /// The wrapped `k256` public key.
    pub inner: k256::PublicKey,
}

impl PublicKey {
    /// Wrap an existing `k256` public key.
    pub fn new(inner: k256::PublicKey) -> Self {
        Self { inner }
    }

    /// Parse a SEC1 public key (33-byte compressed or 65-byte uncompressed).
    pub fn from_slice(data: &[u8]) -> Result<Self, PublicKeyError> {
        k256::PublicKey::from_sec1_bytes(data)
            .map(|inner| Self { inner })
            .map_err(|_| PublicKeyError::InvalidPublicKey)
    }

    /// Derive the public key from a `k256` secret key.
    pub fn from_secret_key(secret: &k256::SecretKey) -> Self {
        Self {
            inner: secret.public_key(),
        }
    }

    /// Borrow the wrapped key.
    pub fn inner(&self) -> &k256::PublicKey {
        &self.inner
    }

    /// Serialize as a compressed SEC1 public key (33 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_sec1_point(true).as_bytes().to_vec()
    }

    /// Alias for [`PublicKey::to_bytes`].
    pub fn serialize(&self) -> Vec<u8> {
        self.to_bytes()
    }

    /// HASH160 of the compressed public key (legacy P2PKH).
    pub fn pubkey_hash(&self) -> PubkeyHash {
        PubkeyHash::from_byte_array(hash160(&self.to_bytes()))
    }

    /// HASH160 of the compressed public key for witness programs (P2WPKH).
    pub fn wpubkey_hash(&self) -> WPubkeyHash {
        WPubkeyHash::from_byte_array(hash160(&self.to_bytes()))
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.to_bytes()))
    }
}

impl std::hash::Hash for PublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.to_bytes().hash(state);
    }
}

impl PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PublicKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.to_bytes().cmp(&other.to_bytes())
    }
}

/// A public key used in a compressed (33-byte) context such as P2WPKH.
///
/// Mirrors rust-bitcoin's `CompressedPublicKey(pub PublicKey)` tuple struct so
/// existing `CompressedPublicKey(pubkey)` call sites port mechanically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompressedPublicKey(pub PublicKey);

impl CompressedPublicKey {
    /// Parse a 33-byte compressed SEC1 public key.
    pub fn from_slice(data: &[u8]) -> Result<Self, PublicKeyError> {
        if data.len() != 33 {
            return Err(PublicKeyError::InvalidLength(data.len()));
        }
        PublicKey::from_slice(data).map(Self)
    }

    /// Wrap any valid public key; serialization always compresses to 33 bytes.
    pub fn from_public_key(key: PublicKey) -> Self {
        Self(key)
    }

    /// Derive the compressed public key from a `k256` secret key.
    pub fn from_secret_key(secret: &k256::SecretKey) -> Self {
        Self(PublicKey::from_secret_key(secret))
    }

    /// Serialize as a 33-byte compressed SEC1 public key.
    pub fn to_bytes(&self) -> [u8; 33] {
        let bytes = self.0.to_bytes();
        let mut out = [0u8; 33];
        out.copy_from_slice(&bytes);
        out
    }

    /// Alias for [`CompressedPublicKey::to_bytes`].
    pub fn serialize(&self) -> [u8; 33] {
        self.to_bytes()
    }

    /// HASH160 of the compressed public key (legacy P2PKH).
    pub fn pubkey_hash(&self) -> PubkeyHash {
        self.0.pubkey_hash()
    }

    /// HASH160 of the compressed public key (P2WPKH witness program).
    pub fn wpubkey_hash(&self) -> WPubkeyHash {
        self.0.wpubkey_hash()
    }
}

impl From<CompressedPublicKey> for PublicKey {
    fn from(key: CompressedPublicKey) -> Self {
        key.0
    }
}

impl From<&CompressedPublicKey> for PublicKey {
    fn from(key: &CompressedPublicKey) -> Self {
        key.0
    }
}

impl From<PublicKey> for CompressedPublicKey {
    fn from(key: PublicKey) -> Self {
        Self(key)
    }
}

impl fmt::Display for CompressedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G_COMPRESSED: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const G_UNCOMPRESSED: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

    #[test]
    fn generator_parses_and_hashes() {
        let bytes = hex::decode(G_COMPRESSED).expect("test vector");
        let pk = PublicKey::from_slice(&bytes).expect("valid key");
        assert_eq!(pk.to_bytes(), bytes);
        assert_eq!(pk.serialize(), bytes);
        assert_eq!(
            hex::encode(pk.pubkey_hash().as_byte_array()),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
        assert_eq!(
            hex::encode(pk.wpubkey_hash().as_byte_array()),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
        assert_eq!(pk.inner().to_sec1_point(true).as_bytes(), bytes.as_slice());
    }

    #[test]
    fn uncompressed_sec1_is_accepted_and_serialized_compressed() {
        let pk = PublicKey::from_slice(&hex::decode(G_UNCOMPRESSED).expect("test vector"))
            .expect("valid uncompressed key");
        assert_eq!(
            hex::encode(pk.to_bytes()),
            G_COMPRESSED,
            "PublicKey::to_bytes always emits compressed SEC1"
        );
        assert_eq!(
            hex::encode(pk.pubkey_hash().as_byte_array()),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
    }

    #[test]
    fn secret_key_one_derives_generator() {
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let sk = k256::SecretKey::from_slice(&secret).expect("test secret");
        let pk = PublicKey::from_secret_key(&sk);
        assert_eq!(hex::encode(pk.to_bytes()), G_COMPRESSED);
        let cpk = CompressedPublicKey::from_secret_key(&sk);
        assert_eq!(hex::encode(cpk.to_bytes()), G_COMPRESSED);
        assert_eq!(cpk.serialize(), cpk.to_bytes());
        assert_eq!(
            hex::encode(cpk.pubkey_hash().as_byte_array()),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
    }

    #[test]
    fn compressed_public_key_parsing_and_conversions() {
        let bytes = hex::decode(G_COMPRESSED).expect("test vector");
        let cpk = CompressedPublicKey::from_slice(&bytes).expect("valid key");
        assert_eq!(cpk.to_bytes().as_slice(), bytes.as_slice());
        let pk: PublicKey = cpk.into();
        assert_eq!(pk.to_bytes(), bytes);
        let cpk2: CompressedPublicKey = pk.into();
        assert_eq!(cpk2, cpk);
        assert_eq!(CompressedPublicKey::from_public_key(pk), cpk);
        assert_eq!(
            hex::encode(cpk.wpubkey_hash().as_byte_array()),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
    }

    #[test]
    fn invalid_keys_are_rejected() {
        assert_eq!(
            PublicKey::from_slice(&[]),
            Err(PublicKeyError::InvalidPublicKey)
        );
        assert_eq!(
            PublicKey::from_slice(&[0u8; 33]),
            Err(PublicKeyError::InvalidPublicKey)
        );
        assert_eq!(
            CompressedPublicKey::from_slice(&[0u8; 32]),
            Err(PublicKeyError::InvalidLength(32))
        );
        // Valid SEC1 point with wrong tag/short length is rejected.
        let mut bad = hex::decode(G_COMPRESSED).expect("test vector");
        bad.truncate(32);
        assert_eq!(
            CompressedPublicKey::from_slice(&bad),
            Err(PublicKeyError::InvalidLength(32))
        );
    }
}
