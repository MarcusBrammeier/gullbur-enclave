//! Hash helpers and Bitcoin hash newtypes.
//!
//! [`Txid`] mirrors rust-bitcoin's `sha256d::Hash`/`Txid`: the 32 stored bytes
//! are in internal (wire) byte order, i.e. the natural output order of
//! double-SHA256. `Display` and `FromStr` reverse the bytes (explorer/display
//! order), and consensus encoding writes the stored bytes unchanged.

use std::fmt;
use std::str::FromStr;

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut engine = Sha256::new();
    engine.update(data);
    engine.finalize().into()
}

/// Double SHA-256 (Bitcoin's `HASH256`): SHA-256 applied twice.
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

/// RIPEMD-160 of `data`.
pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    use sha2::Digest;
    let mut engine = Ripemd160::new();
    engine.update(data);
    engine.finalize().into()
}

/// HASH160: RIPEMD-160(SHA-256(data)).
pub fn hash160(data: &[u8]) -> [u8; 20] {
    ripemd160(&sha256(data))
}

/// Error returned when parsing a [`Txid`] from a hex string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TxidParseError {
    /// The string was not exactly 64 hex characters.
    #[error("invalid txid length: expected 64 hex characters, got {0}")]
    InvalidLength(usize),
    /// The string contained a non-hex character.
    #[error("invalid hex in txid")]
    InvalidHex,
}

/// A transaction id (double-SHA256 of the legacy transaction encoding).
///
/// The stored `[u8; 32]` is in wire byte order, identical to
/// rust-bitcoin's `Txid::from_byte_array`. `to_string()` produces the reversed
/// display order used by explorers; `parse()` reverses display-order hex back
/// into internal order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Txid([u8; 32]);

impl Txid {
    /// Construct from bytes in internal (wire) byte order.
    ///
    /// This matches rust-bitcoin's `Txid::from_byte_array`: the argument is not
    /// reversed. Use [`Txid::from_str`] to parse display-order explorer hex.
    pub const fn from_byte_array(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Return the internal (wire) byte order bytes.
    pub const fn to_byte_array(self) -> [u8; 32] {
        self.0
    }

    /// Borrow the internal (wire) byte order bytes.
    pub const fn as_byte_array(&self) -> &[u8; 32] {
        &self.0
    }

    /// The all-zero txid (used by coinbase inputs via [`crate::OutPoint::null`]).
    pub const fn all_zeros() -> Self {
        Self([0u8; 32])
    }

    /// True when all 32 bytes are zero.
    pub fn is_all_zeros(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }
}

impl AsRef<[u8]> for Txid {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Txid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Display order is the reverse of wire order.
        let mut display = self.0;
        display.reverse();
        f.write_str(&hex::encode(display))
    }
}

impl fmt::Debug for Txid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Txid {
    type Err = TxidParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 64 {
            return Err(TxidParseError::InvalidLength(s.len()));
        }
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(s, &mut bytes).map_err(|_| TxidParseError::InvalidHex)?;
        // Input is display order; storage is wire order.
        bytes.reverse();
        Ok(Self(bytes))
    }
}

/// Error parsing a 20-byte hash newtype from hex.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Hash20ParseError {
    /// The string was not exactly 40 hex characters.
    #[error("invalid hash length: expected 40 hex characters, got {0}")]
    InvalidLength(usize),
    /// The string contained a non-hex character.
    #[error("invalid hex in hash")]
    InvalidHex,
}

macro_rules! hash160_newtype {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name([u8; 20]);

        impl $name {
            /// Construct from the 20-byte HASH160 digest.
            pub const fn from_byte_array(bytes: [u8; 20]) -> Self {
                Self(bytes)
            }

            /// Return the 20-byte digest.
            pub const fn to_byte_array(self) -> [u8; 20] {
                self.0
            }

            /// Borrow the 20-byte digest.
            pub const fn as_byte_array(&self) -> &[u8; 20] {
                &self.0
            }

            /// The all-zero digest.
            pub const fn all_zeros() -> Self {
                Self([0u8; 20])
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl From<[u8; 20]> for $name {
            fn from(bytes: [u8; 20]) -> Self {
                Self(bytes)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode(self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl FromStr for $name {
            type Err = Hash20ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                if s.len() != 40 {
                    return Err(Hash20ParseError::InvalidLength(s.len()));
                }
                let mut bytes = [0u8; 20];
                hex::decode_to_slice(s, &mut bytes).map_err(|_| Hash20ParseError::InvalidHex)?;
                Ok(Self(bytes))
            }
        }
    };
}

hash160_newtype!(
    PubkeyHash,
    "HASH160 of a public key, used in P2PKH scripts and legacy addresses."
);
hash160_newtype!(
    WPubkeyHash,
    "HASH160 of a compressed public key, used in P2WPKH witness programs."
);
hash160_newtype!(
    ScriptHash,
    "HASH160 of a redeem script, used in P2SH scripts and addresses."
);

macro_rules! hash256_newtype {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Construct from the 32-byte hash digest.
            pub const fn from_byte_array(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            /// Return the 32-byte digest.
            pub const fn to_byte_array(self) -> [u8; 32] {
                self.0
            }

            /// Borrow the 32-byte digest.
            pub const fn as_byte_array(&self) -> &[u8; 32] {
                &self.0
            }

            /// The all-zero digest.
            pub const fn all_zeros() -> Self {
                Self([0u8; 32])
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl From<[u8; 32]> for $name {
            fn from(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode(self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }
    };
}

hash256_newtype!(
    WScriptHash,
    "SHA-256 of a witness script, used as the P2WSH witness program."
);

/// Trait mirroring rust-bitcoin's `hashes::Hash` API for the types in this crate.
///
/// `from_byte_array` always takes bytes in the hash's internal byte order
/// (display order for 160-bit hashes, wire/internal order for [`Txid`]).
pub mod hashes {
    /// Common interface implemented by Bitcoin hash newtypes.
    pub trait Hash: Sized {
        /// The byte array representation.
        type Bytes: AsRef<[u8]>;
        /// Length in bytes.
        const LEN: usize;
        /// Whether `Display`/`FromStr` reverse the bytes.
        const DISPLAY_BACKWARD: bool;

        /// Construct from bytes in internal byte order.
        fn from_byte_array(bytes: Self::Bytes) -> Self;
        /// Return bytes in internal byte order.
        fn to_byte_array(self) -> Self::Bytes;
        /// Borrow bytes in internal byte order.
        fn as_byte_array(&self) -> &Self::Bytes;
        /// All-zero hash.
        fn all_zeros() -> Self;
    }

    impl Hash for super::Txid {
        type Bytes = [u8; 32];
        const LEN: usize = 32;
        const DISPLAY_BACKWARD: bool = true;

        fn from_byte_array(bytes: [u8; 32]) -> Self {
            super::Txid::from_byte_array(bytes)
        }

        fn to_byte_array(self) -> [u8; 32] {
            super::Txid::to_byte_array(self)
        }

        fn as_byte_array(&self) -> &[u8; 32] {
            super::Txid::as_byte_array(self)
        }

        fn all_zeros() -> Self {
            super::Txid::all_zeros()
        }
    }

    macro_rules! impl_hash20 {
        ($name:ident) => {
            impl Hash for super::$name {
                type Bytes = [u8; 20];
                const LEN: usize = 20;
                const DISPLAY_BACKWARD: bool = false;

                fn from_byte_array(bytes: [u8; 20]) -> Self {
                    super::$name::from_byte_array(bytes)
                }

                fn to_byte_array(self) -> [u8; 20] {
                    super::$name::to_byte_array(self)
                }

                fn as_byte_array(&self) -> &[u8; 20] {
                    super::$name::as_byte_array(self)
                }

                fn all_zeros() -> Self {
                    super::$name::all_zeros()
                }
            }
        };
    }

    impl_hash20!(PubkeyHash);
    impl_hash20!(WPubkeyHash);
    impl_hash20!(ScriptHash);

    impl Hash for super::WScriptHash {
        type Bytes = [u8; 32];
        const LEN: usize = 32;
        const DISPLAY_BACKWARD: bool = false;

        fn from_byte_array(bytes: [u8; 32]) -> Self {
            super::WScriptHash::from_byte_array(bytes)
        }

        fn to_byte_array(self) -> [u8; 32] {
            super::WScriptHash::to_byte_array(self)
        }

        fn as_byte_array(&self) -> &[u8; 32] {
            super::WScriptHash::as_byte_array(self)
        }

        fn all_zeros() -> Self {
            super::WScriptHash::all_zeros()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            hex::encode(sha256(b"hello")),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn sha256d_empty_matches_rust_bitcoin_display() {
        // sha256d("") internal order:
        assert_eq!(
            hex::encode(sha256d(b"")),
            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456"
        );
        // rust-bitcoin Txid::hash(&[]) displays reversed:
        assert_eq!(
            Txid::from_byte_array(sha256d(b"")).to_string(),
            "56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d"
        );
    }

    #[test]
    fn hash160_known_vectors() {
        // HASH160 of the compressed generator point public key.
        let g = hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .expect("test vector");
        assert_eq!(
            hex::encode(hash160(&g)),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
        // Genesis coinbase output pubkey -> genesis P2PKH hash.
        let genesis_pk = hex::decode(
            "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f",
        )
        .expect("test vector");
        assert_eq!(
            hex::encode(hash160(&genesis_pk)),
            "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"
        );
        assert_eq!(
            hex::encode(ripemd160(b"hello")),
            "108f07b8382412612c048d07d13f814118445acd"
        );
    }

    #[test]
    fn txid_display_is_reversed_internal_order() {
        let txid: Txid = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
            .parse()
            .expect("valid txid");
        let internal = txid.to_byte_array();
        assert_eq!(
            internal[0], 0x3b,
            "first internal byte is last display byte"
        );
        assert_eq!(
            internal[31], 0x4a,
            "last internal byte is first display byte"
        );
        assert_eq!(
            txid.to_string(),
            "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
        );
        assert_eq!(Txid::from_byte_array(internal), txid);
    }

    #[test]
    fn txid_parse_rejects_bad_input() {
        assert_eq!(
            "abcd".parse::<Txid>(),
            Err(TxidParseError::InvalidLength(4))
        );
        let bad = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
        assert_eq!(bad.parse::<Txid>(), Err(TxidParseError::InvalidHex));
    }

    #[test]
    fn txid_hex_helpers_roundtrip() {
        let bytes = [0xab; 32];
        let txid = Txid::from_byte_array(bytes);
        let display = txid.to_string();
        assert_eq!(display, "ab".repeat(32));
        assert_eq!(display.parse::<Txid>().expect("roundtrip"), txid);
        assert!(Txid::all_zeros().is_all_zeros());
        assert!(!txid.is_all_zeros());
    }

    #[test]
    fn hash20_types_roundtrip() {
        let hash = PubkeyHash::from_byte_array([0x42; 20]);
        assert_eq!(hash.as_byte_array(), &[0x42; 20]);
        assert_eq!(hash.to_string(), "4242424242424242424242424242424242424242");
        assert_eq!(
            hash.to_string().parse::<PubkeyHash>().expect("roundtrip"),
            hash
        );
        assert_eq!(WPubkeyHash::all_zeros().to_byte_array(), [0u8; 20]);
        assert_eq!(ScriptHash::from([7u8; 20]).as_byte_array(), &[7u8; 20]);
    }

    #[test]
    fn hashes_trait_matches_inherent_methods() {
        let txid: Txid = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
            .parse()
            .expect("valid txid");
        assert_eq!(<Txid as super::hashes::Hash>::LEN, 32);
        assert_eq!(
            <Txid as super::hashes::Hash>::to_byte_array(txid),
            txid.to_byte_array()
        );
    }
}
