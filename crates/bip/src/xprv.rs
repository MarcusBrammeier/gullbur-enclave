//! BIP-32 hierarchical deterministic keys over secp256k1.
//!
//! Master key: `I = HMAC-SHA512(key = "Bitcoin seed", data = seed)`,
//! `k = I_L` (must be a valid non-zero scalar below the curve order) and
//! `chain_code = I_R`.
//!
//! Child derivation (CKDpriv):
//! - hardened: `I = HMAC-SHA512(chain_code, 0x00 || k_par || ser32(i + 2^31))`
//! - normal:   `I = HMAC-SHA512(chain_code, serP(point(k_par)) || ser32(i))`
//! - `k_child = (I_L + k_par) mod n`, `chain_code_child = I_R`,
//!   `parent_fingerprint = HASH160(serP(point(k_par)))[..4]`.
//!
//! Serialization is Base58Check over 78 bytes:
//! `version || depth || parent_fingerprint || child_number || chain_code || key`.

use crate::base58;
use hmac::{Hmac, KeyInit, Mac};
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{NonZeroScalar, ProjectivePoint, PublicKey, SecretKey};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256, Sha512};
use std::fmt;
use std::str::FromStr;

/// `xprv` version bytes (mainnet extended private key).
const XPRV_VERSION: [u8; 4] = [0x04, 0x88, 0xAD, 0xE4];
/// `xpub` version bytes (mainnet extended public key).
const XPUB_VERSION: [u8; 4] = [0x04, 0x88, 0xB2, 0x1E];
/// Length of the binary extended-key payload before the Base58Check checksum.
const SERIALIZED_LEN: usize = 78;
/// Bit that marks a child number as hardened (index >= 2^31).
const HARDENED_BIT: u32 = 1 << 31;

/// Errors from BIP-32 key construction, derivation and parsing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XPrvError {
    /// Seed length outside BIP-32's 16..=64 byte range.
    #[error("invalid BIP-32 seed length: {0} bytes (expected 16..=64)")]
    SeedLength(usize),
    /// Child index at or above 2^31 (reserved for the hardened bit).
    #[error("invalid child number: index {0} must be less than 2^31")]
    ChildNumber(u32),
    /// Deriving below depth 255 would overflow the one-byte depth field.
    #[error("derivation depth exceeds 255")]
    DepthExceeded,
    /// Hardened derivation needs the private key; an xpub cannot do it.
    #[error("hardened derivation is not possible from an extended public key")]
    HardenedFromPublic,
    /// A derived or supplied key is not a valid secp256k1 scalar.
    #[error("key material is not a valid secp256k1 scalar")]
    InvalidKey,
    /// The string is not a well-formed extended key of the expected kind.
    #[error("invalid extended key: {0}")]
    InvalidExtendedKey(&'static str),
}

/// A BIP-32 child number: an unhardened index plus a hardened flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChildNumber {
    index: u32,
    hardened: bool,
}

impl ChildNumber {
    /// Create a child number. `index` must be below 2^31; hardened children
    /// have the high bit set only in the wire encoding (`raw`).
    pub fn new(index: u32, hardened: bool) -> Result<Self, XPrvError> {
        if index >= HARDENED_BIT {
            return Err(XPrvError::ChildNumber(index));
        }
        Ok(Self { index, hardened })
    }

    /// Interpret a raw BIP-32 child number (`ser32(i)` on the wire).
    pub fn from_raw(raw: u32) -> Self {
        Self {
            index: raw & !HARDENED_BIT,
            hardened: raw & HARDENED_BIT != 0,
        }
    }

    /// The wire encoding: `index` with the high bit set when hardened.
    pub fn raw(self) -> u32 {
        if self.hardened {
            self.index | HARDENED_BIT
        } else {
            self.index
        }
    }

    /// The unhardened index (always below 2^31).
    pub fn index(self) -> u32 {
        self.index
    }

    /// Whether this is a hardened child.
    pub fn hardened(self) -> bool {
        self.hardened
    }
}

/// A BIP-32 extended private key (secp256k1).
#[derive(Clone)]
pub struct XPrv {
    private_key: SecretKey,
    chain_code: [u8; 32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

impl XPrv {
    /// Create the master key from a seed of 16..=64 bytes.
    pub fn from_seed(seed: &[u8]) -> Result<Self, XPrvError> {
        if !(16..=64).contains(&seed.len()) {
            return Err(XPrvError::SeedLength(seed.len()));
        }
        let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(b"Bitcoin seed")
            .map_err(|_| XPrvError::InvalidKey)?;
        mac.update(seed);
        let out = mac.finalize().into_bytes();
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&out[..32]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&out[32..]);
        let private_key = secret_key_from_bytes(&key_bytes)?;
        Ok(Self {
            private_key,
            chain_code,
            depth: 0,
            parent_fingerprint: [0u8; 4],
            child_number: 0,
        })
    }

    /// Derive the child key at `child` (CKDpriv).
    pub fn derive_child(&self, child: ChildNumber) -> Result<Self, XPrvError> {
        let depth = self.depth.checked_add(1).ok_or(XPrvError::DepthExceeded)?;
        let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(&self.chain_code)
            .map_err(|_| XPrvError::InvalidKey)?;
        if child.hardened() {
            mac.update(&[0x00]);
            let key_bytes: [u8; 32] = self.private_key.to_bytes().into();
            mac.update(&key_bytes);
        } else {
            mac.update(&self.public_key());
        }
        mac.update(&child.raw().to_be_bytes());
        let out = mac.finalize().into_bytes();
        let mut tweak_bytes = [0u8; 32];
        tweak_bytes.copy_from_slice(&out[..32]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&out[32..]);

        let tweak = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(tweak_bytes.into()))
            .ok_or(XPrvError::InvalidKey)?;
        let sum = self.private_key.to_nonzero_scalar().as_ref() + tweak.as_ref();
        let child_scalar =
            Option::<NonZeroScalar>::from(NonZeroScalar::new(sum)).ok_or(XPrvError::InvalidKey)?;
        let private_key: SecretKey = child_scalar.into();

        Ok(Self {
            private_key,
            chain_code,
            depth,
            parent_fingerprint: self.fingerprint(),
            child_number: child.raw(),
        })
    }

    /// A copy of the derived private key.
    pub fn private_key(&self) -> SecretKey {
        self.private_key.clone()
    }

    /// The SEC1-compressed public key (33 bytes).
    pub fn public_key(&self) -> [u8; 33] {
        compressed_public_key(&self.private_key)
    }

    /// The matching extended public key.
    pub fn to_public(&self) -> XPub {
        XPub::from(self)
    }

    /// This key's own fingerprint: `HASH160(public_key)[..4]`.
    pub fn fingerprint(&self) -> [u8; 4] {
        fingerprint_of(&self.public_key())
    }

    /// The 32-byte chain code.
    pub fn chain_code(&self) -> [u8; 32] {
        self.chain_code
    }

    /// Derivation depth (0 for the master key).
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// Fingerprint of the parent key (zeros for the master key).
    pub fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    /// Raw child number of this key (0 for the master key).
    pub fn child_number(&self) -> u32 {
        self.child_number
    }

    /// The 78-byte serialized payload before Base58Check.
    fn payload(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(SERIALIZED_LEN);
        payload.extend_from_slice(&XPRV_VERSION);
        payload.push(self.depth);
        payload.extend_from_slice(&self.parent_fingerprint);
        payload.extend_from_slice(&self.child_number.to_be_bytes());
        payload.extend_from_slice(&self.chain_code);
        payload.push(0x00);
        let key_bytes: [u8; 32] = self.private_key.to_bytes().into();
        payload.extend_from_slice(&key_bytes);
        payload
    }
}

impl PartialEq for XPrv {
    fn eq(&self, other: &Self) -> bool {
        self.private_key.to_bytes() == other.private_key.to_bytes()
            && self.chain_code == other.chain_code
            && self.depth == other.depth
            && self.parent_fingerprint == other.parent_fingerprint
            && self.child_number == other.child_number
    }
}

impl Eq for XPrv {}

impl fmt::Debug for XPrv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XPrv")
            .field("depth", &self.depth)
            .field("parent_fingerprint", &self.parent_fingerprint)
            .field("child_number", &self.child_number)
            .field("chain_code", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl fmt::Display for XPrv {
    /// Base58Check `xprv...` serialization.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&base58::encode_check(&self.payload()))
    }
}

impl FromStr for XPrv {
    type Err = XPrvError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let payload = base58::decode_check(s)
            .map_err(|_| XPrvError::InvalidExtendedKey("invalid base58check encoding"))?;
        let fields = split_extended_key(&payload, &XPRV_VERSION, "version bytes are not xprv")?;
        if fields.key.len() != 33 || fields.key[0] != 0x00 {
            return Err(XPrvError::InvalidExtendedKey(
                "private key prefix is not 0x00",
            ));
        }
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&fields.key[1..]);
        let private_key = secret_key_from_bytes(&key_bytes)?;
        Ok(Self {
            private_key,
            chain_code: fields.chain_code,
            depth: fields.depth,
            parent_fingerprint: fields.parent_fingerprint,
            child_number: fields.child_number,
        })
    }
}

/// A BIP-32 extended public key (secp256k1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XPub {
    public_key: [u8; 33],
    chain_code: [u8; 32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

impl XPub {
    /// Derive the unhardened child at `child` from this public key (CKDpub).
    pub fn derive_child(&self, child: ChildNumber) -> Result<Self, XPrvError> {
        if child.hardened() {
            return Err(XPrvError::HardenedFromPublic);
        }
        let depth = self.depth.checked_add(1).ok_or(XPrvError::DepthExceeded)?;
        let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(&self.chain_code)
            .map_err(|_| XPrvError::InvalidKey)?;
        mac.update(&self.public_key);
        mac.update(&child.raw().to_be_bytes());
        let out = mac.finalize().into_bytes();
        let mut tweak_bytes = [0u8; 32];
        tweak_bytes.copy_from_slice(&out[..32]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&out[32..]);

        let tweak = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(tweak_bytes.into()))
            .ok_or(XPrvError::InvalidKey)?;
        let parent =
            PublicKey::from_sec1_bytes(&self.public_key).map_err(|_| XPrvError::InvalidKey)?;
        let child_point =
            ProjectivePoint::from(parent) + ProjectivePoint::GENERATOR * tweak.as_ref();
        let child_public = PublicKey::try_from(child_point).map_err(|_| XPrvError::InvalidKey)?;
        let mut public_key = [0u8; 33];
        public_key.copy_from_slice(child_public.to_sec1_point(true).as_bytes());

        Ok(Self {
            public_key,
            chain_code,
            depth,
            parent_fingerprint: self.fingerprint(),
            child_number: child.raw(),
        })
    }

    /// The SEC1-compressed public key (33 bytes).
    pub fn public_key(&self) -> [u8; 33] {
        self.public_key
    }

    /// This key's own fingerprint: `HASH160(public_key)[..4]`.
    pub fn fingerprint(&self) -> [u8; 4] {
        fingerprint_of(&self.public_key)
    }

    /// The 32-byte chain code.
    pub fn chain_code(&self) -> [u8; 32] {
        self.chain_code
    }

    /// Derivation depth (0 for the master key).
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// Fingerprint of the parent key (zeros for the master key).
    pub fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    /// Raw child number of this key (0 for the master key).
    pub fn child_number(&self) -> u32 {
        self.child_number
    }

    /// The 78-byte serialized payload before Base58Check.
    fn payload(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(SERIALIZED_LEN);
        payload.extend_from_slice(&XPUB_VERSION);
        payload.push(self.depth);
        payload.extend_from_slice(&self.parent_fingerprint);
        payload.extend_from_slice(&self.child_number.to_be_bytes());
        payload.extend_from_slice(&self.chain_code);
        payload.extend_from_slice(&self.public_key);
        payload
    }
}

impl From<&XPrv> for XPub {
    fn from(xprv: &XPrv) -> Self {
        Self {
            public_key: xprv.public_key(),
            chain_code: xprv.chain_code,
            depth: xprv.depth,
            parent_fingerprint: xprv.parent_fingerprint,
            child_number: xprv.child_number,
        }
    }
}

impl fmt::Display for XPub {
    /// Base58Check `xpub...` serialization.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&base58::encode_check(&self.payload()))
    }
}

impl FromStr for XPub {
    type Err = XPrvError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let payload = base58::decode_check(s)
            .map_err(|_| XPrvError::InvalidExtendedKey("invalid base58check encoding"))?;
        let fields = split_extended_key(&payload, &XPUB_VERSION, "version bytes are not xpub")?;
        if fields.key.len() != 33 || !matches!(fields.key[0], 0x02 | 0x03) {
            return Err(XPrvError::InvalidExtendedKey(
                "public key is not a compressed secp256k1 point",
            ));
        }
        let public = PublicKey::from_sec1_bytes(fields.key).map_err(|_| {
            XPrvError::InvalidExtendedKey("public key is not a valid secp256k1 point")
        })?;
        let mut public_key = [0u8; 33];
        public_key.copy_from_slice(public.to_sec1_point(true).as_bytes());
        Ok(Self {
            public_key,
            chain_code: fields.chain_code,
            depth: fields.depth,
            parent_fingerprint: fields.parent_fingerprint,
            child_number: fields.child_number,
        })
    }
}

/// The common fields of a serialized extended key, borrowed from the payload.
struct ExtendedKeyFields<'a> {
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
    chain_code: [u8; 32],
    key: &'a [u8],
}

/// Parse the common 78-byte layout of an extended key and check its version.
fn split_extended_key<'a>(
    payload: &'a [u8],
    version: &[u8; 4],
    version_error: &'static str,
) -> Result<ExtendedKeyFields<'a>, XPrvError> {
    if payload.len() != SERIALIZED_LEN {
        return Err(XPrvError::InvalidExtendedKey(
            "payload is not 78 bytes long",
        ));
    }
    if payload[..4] != version[..] {
        return Err(XPrvError::InvalidExtendedKey(version_error));
    }
    let depth = payload[4];
    let mut parent_fingerprint = [0u8; 4];
    parent_fingerprint.copy_from_slice(&payload[5..9]);
    let mut child = [0u8; 4];
    child.copy_from_slice(&payload[9..13]);
    // BIP-32: a depth-0 key is the master key, so it must carry an all-zero
    // parent fingerprint and child number. Reject forged/malformed masters.
    if depth == 0 && (parent_fingerprint != [0u8; 4] || child != [0u8; 4]) {
        return Err(XPrvError::InvalidExtendedKey(
            "depth 0 key must have zero parent fingerprint and child number",
        ));
    }
    let mut chain_code = [0u8; 32];
    chain_code.copy_from_slice(&payload[13..45]);
    Ok(ExtendedKeyFields {
        depth,
        parent_fingerprint,
        child_number: u32::from_be_bytes(child),
        chain_code,
        key: &payload[45..],
    })
}

fn secret_key_from_bytes(bytes: &[u8; 32]) -> Result<SecretKey, XPrvError> {
    SecretKey::from_bytes(&(*bytes).into()).map_err(|_| XPrvError::InvalidKey)
}

fn compressed_public_key(secret: &SecretKey) -> [u8; 33] {
    let point = secret.public_key().to_sec1_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(point.as_bytes());
    out
}

/// HASH160 = RIPEMD-160(SHA-256(data)); fingerprints are the first 4 bytes.
fn fingerprint_of(public_key: &[u8; 33]) -> [u8; 4] {
    let mut sha = Sha256::new();
    sha.update(public_key);
    let sha_digest = sha.finalize();
    let mut ripemd = Ripemd160::new();
    ripemd.update(sha_digest.as_slice());
    let hash = ripemd.finalize();
    let mut out = [0u8; 4];
    out.copy_from_slice(&hash[..4]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED_V1: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const XPRV_M: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    const XPUB_M: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    const XPRV_FINAL: &str = "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76";
    const XPUB_FINAL: &str = "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy";

    fn walk(seed: &[u8], path: &[ChildNumber]) -> XPrv {
        let mut key = XPrv::from_seed(seed).expect("test invariant");
        for child in path {
            key = key.derive_child(*child).expect("test invariant");
        }
        key
    }

    #[test]
    fn bip32_vector1_master_key() {
        let master = XPrv::from_seed(&SEED_V1).expect("test invariant");
        assert_eq!(
            hex::encode(master.chain_code()),
            "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"
        );
        let key_hex: [u8; 32] = master.private_key().to_bytes().into();
        assert_eq!(
            hex::encode(key_hex),
            "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
        );
        assert_eq!(master.depth(), 0);
        assert_eq!(master.parent_fingerprint(), [0u8; 4]);
        assert_eq!(master.child_number(), 0);
        assert_eq!(
            hex::encode(master.public_key()),
            "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2"
        );
        assert_eq!(master.to_string(), XPRV_M);
        assert_eq!(master.to_public().to_string(), XPUB_M);
    }

    #[test]
    fn bip32_vector1_full_path() {
        let key = walk(
            &SEED_V1,
            &[
                ChildNumber::new(0, true).expect("test invariant"),
                ChildNumber::new(1, false).expect("test invariant"),
                ChildNumber::new(2, true).expect("test invariant"),
                ChildNumber::new(2, false).expect("test invariant"),
                ChildNumber::new(1_000_000_000, false).expect("test invariant"),
            ],
        );
        assert_eq!(
            hex::encode(key.chain_code()),
            "c783e67b921d2beb8f6b389cc646d7263b4145701dadd2161548a8b078e65e9e"
        );
        let key_hex: [u8; 32] = key.private_key().to_bytes().into();
        assert_eq!(
            hex::encode(key_hex),
            "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8"
        );
        assert_eq!(key.depth(), 5);
        assert_eq!(key.parent_fingerprint(), [0xd8, 0x80, 0xd7, 0xd8]);
        assert_eq!(key.child_number(), 1_000_000_000);
        assert_eq!(key.to_string(), XPRV_FINAL);
        assert_eq!(key.to_public().to_string(), XPUB_FINAL);
    }

    #[test]
    fn hardened_and_normal_children_differ() {
        let master = XPrv::from_seed(&SEED_V1).expect("test invariant");
        let hardened = master
            .derive_child(ChildNumber::new(0, true).expect("test invariant"))
            .expect("test invariant");
        let normal = master
            .derive_child(ChildNumber::new(0, false).expect("test invariant"))
            .expect("test invariant");
        assert_ne!(hardened, normal);
        assert_ne!(hardened.chain_code(), normal.chain_code());
        assert_ne!(
            hardened.private_key().to_bytes(),
            normal.private_key().to_bytes()
        );
    }

    #[test]
    fn xpub_derivation_matches_xprv_derivation() {
        let parent = walk(
            &SEED_V1,
            &[
                ChildNumber::new(0, true).expect("test invariant"),
                ChildNumber::new(1, false).expect("test invariant"),
                ChildNumber::new(2, true).expect("test invariant"),
                ChildNumber::new(2, false).expect("test invariant"),
            ],
        );
        let index = ChildNumber::new(1_000_000_000, false).expect("test invariant");
        let from_xprv = parent
            .derive_child(index)
            .expect("test invariant")
            .to_public();
        let from_xpub = parent
            .to_public()
            .derive_child(index)
            .expect("test invariant");
        assert_eq!(from_xprv, from_xpub);
        assert_eq!(from_xpub.to_string(), XPUB_FINAL);
        assert_eq!(
            from_xpub.derive_child(ChildNumber::new(0, true).expect("test invariant")),
            Err(XPrvError::HardenedFromPublic)
        );
    }

    #[test]
    fn child_number_encoding() {
        assert_eq!(
            ChildNumber::new(44, true).expect("test invariant").raw(),
            44 | (1 << 31)
        );
        assert_eq!(
            ChildNumber::new(44, false).expect("test invariant").raw(),
            44
        );
        let hardened = ChildNumber::from_raw(0x8000_0001);
        assert!(hardened.hardened());
        assert_eq!(hardened.index(), 1);
        assert_eq!(hardened.raw(), 0x8000_0001);
        assert_eq!(
            ChildNumber::new(1 << 31, false),
            Err(XPrvError::ChildNumber(1 << 31))
        );
        assert_eq!(
            ChildNumber::new(u32::MAX, true),
            Err(XPrvError::ChildNumber(u32::MAX))
        );
    }

    #[test]
    fn seed_length_is_validated() {
        for len in [0usize, 4, 15, 65, 64 + 1] {
            assert_eq!(
                XPrv::from_seed(&vec![7u8; len]).map(|_| ()),
                Err(XPrvError::SeedLength(len))
            );
        }
        for len in [16usize, 32, 64] {
            assert!(XPrv::from_seed(&vec![7u8; len]).is_ok());
        }
    }

    #[test]
    fn serialization_roundtrips_through_from_str() {
        let master = XPrv::from_seed(&SEED_V1).expect("test invariant");
        let xprv_text = master.to_string();
        let parsed: XPrv = xprv_text.parse().expect("test invariant");
        assert_eq!(parsed, master);
        assert_eq!(parsed.to_string(), xprv_text);

        let xpub = master.to_public();
        let xpub_text = xpub.to_string();
        let parsed_pub: XPub = xpub_text.parse().expect("test invariant");
        assert_eq!(parsed_pub, xpub);
        assert_eq!(parsed_pub.to_string(), xpub_text);
    }

    #[test]
    fn parsing_rejects_wrong_kind_and_garbage() {
        assert!(XPRV_M.parse::<XPub>().is_err());
        assert!(XPUB_M.parse::<XPrv>().is_err());
        assert!(
            XPRV_M
                .replace("xprv9s21", "xprv9s22")
                .parse::<XPrv>()
                .is_err()
        );
        assert!("not an extended key".parse::<XPrv>().is_err());
        assert!("".parse::<XPub>().is_err());
        // Valid base58check but truncated payload.
        let short = base58::encode_check(&[0x04, 0x88, 0xad, 0xe4, 0, 0]);
        assert!(short.parse::<XPrv>().is_err());
    }

    #[test]
    fn depth_zero_rejects_nonzero_parent_fingerprint_or_child_number() {
        let master = XPrv::from_seed(&SEED_V1).expect("test invariant");
        let key_bytes: [u8; 32] = master.private_key().to_bytes().into();
        for (fp, child) in [
            ([1u8, 0, 0, 0], 0u32),
            ([0u8; 4], 1),
            ([0xde, 0xad, 0xbe, 0xef], 7),
        ] {
            let mut payload = Vec::with_capacity(SERIALIZED_LEN);
            payload.extend_from_slice(&XPRV_VERSION);
            payload.push(0);
            payload.extend_from_slice(&fp);
            payload.extend_from_slice(&child.to_be_bytes());
            payload.extend_from_slice(&master.chain_code());
            payload.push(0x00);
            payload.extend_from_slice(&key_bytes);
            let encoded = base58::encode_check(&payload);
            assert!(
                matches!(
                    encoded.parse::<XPrv>(),
                    Err(XPrvError::InvalidExtendedKey(_))
                ),
                "xprv depth 0 with fp={fp:?} child={child} must be rejected"
            );

            let mut xpub_payload = payload[..45].to_vec();
            xpub_payload[..4].copy_from_slice(&XPUB_VERSION);
            xpub_payload.extend_from_slice(&master.public_key());
            let xpub_encoded = base58::encode_check(&xpub_payload);
            assert!(
                matches!(
                    xpub_encoded.parse::<XPub>(),
                    Err(XPrvError::InvalidExtendedKey(_))
                ),
                "xpub depth 0 with fp={fp:?} child={child} must be rejected"
            );
        }

        // A depth-0 key with zero fingerprint/child number still parses.
        let master_encoded = master.to_string();
        assert_eq!(
            master_encoded.parse::<XPrv>().expect("test invariant"),
            master
        );
    }

    #[test]
    fn depth_255_cannot_derive_further() {
        let master = XPrv::from_seed(&SEED_V1).expect("test invariant");
        let key_bytes: [u8; 32] = master.private_key().to_bytes().into();
        let mut payload = Vec::with_capacity(SERIALIZED_LEN);
        payload.extend_from_slice(&XPRV_VERSION);
        payload.push(255);
        payload.extend_from_slice(&[0u8; 4]);
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(&master.chain_code());
        payload.push(0x00);
        payload.extend_from_slice(&key_bytes);
        let deep: XPrv = base58::encode_check(&payload)
            .parse()
            .expect("test invariant");
        assert_eq!(deep.depth(), 255);
        assert_eq!(
            deep.derive_child(ChildNumber::new(0, false).expect("test invariant")),
            Err(XPrvError::DepthExceeded)
        );
    }

    #[test]
    fn debug_redacts_chain_code() {
        let master = XPrv::from_seed(&SEED_V1).expect("test invariant");
        let rendered = format!("{master:?}");
        assert!(
            rendered.contains("redacted"),
            "Debug must mark chain_code redacted: {rendered}"
        );
        let chain_hex = hex::encode(master.chain_code());
        assert!(
            !rendered.contains(&chain_hex),
            "chain_code leaked in Debug output: {rendered}"
        );
        // Also ensure no raw byte-debug array of the chain code slips through.
        let chain_debug = format!("{:?}", master.chain_code());
        assert!(
            !rendered.contains(&chain_debug),
            "chain_code byte array leaked in Debug output: {rendered}"
        );
    }
}
