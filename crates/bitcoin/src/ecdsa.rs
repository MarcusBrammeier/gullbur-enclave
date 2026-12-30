//! Bitcoin ECDSA signatures and helpers backed by pure-Rust `k256`.
//!
//! [`Signature`] mirrors rust-bitcoin's `ecdsa::Signature`: a DER-encoded
//! signature plus the trailing sighash type byte used in scriptSigs, witnesses
//! and PSBT `partial_sigs` maps.
//!
//! Signing uses RFC-6979 deterministic nonces and always produces low-S
//! signatures (BIP-62).

use std::fmt;
use std::str::FromStr;

use k256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use k256::ecdsa::{Signature as K256Signature, SigningKey, VerifyingKey};

use crate::key::PublicKey;
use crate::sighash::EcdsaSighashType;

/// Error encoding, decoding or verifying an ECDSA signature.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EcdsaError {
    /// The signature byte slice was empty.
    #[error("empty signature")]
    EmptySignature,
    /// The trailing sighash byte was not one of the six standard values.
    #[error("non-standard sighash type: {0:#x}")]
    NonStandardSighashType(u32),
    /// The DER (or compact) signature could not be parsed or failed to verify.
    #[error("invalid ECDSA signature")]
    InvalidSignature,
    /// The public key bytes were not a valid SEC1 secp256k1 key.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// Deterministic signing failed to produce a signature.
    #[error("ECDSA signing failed")]
    SigningFailed,
    /// Hex decoding/encoding error.
    #[error("invalid signature hex: {0}")]
    Hex(String),
}

/// An ECDSA signature with its sighash type.
///
/// `signature` holds the DER-encoded ECDSA signature *without* the trailing
/// sighash byte; [`Signature::to_vec`] / [`Signature::serialize`] append the
/// sighash byte, matching what is pushed to the script stack.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signature {
    /// DER-encoded ECDSA signature (no sighash byte).
    pub signature: Vec<u8>,
    /// The corresponding sighash type.
    pub sighash_type: EcdsaSighashType,
}

impl Signature {
    /// Construct from a DER signature and explicit sighash type.
    pub fn from_der(der: &[u8], sighash_type: EcdsaSighashType) -> Result<Self, EcdsaError> {
        let parsed = K256Signature::from_der(der).map_err(|_| EcdsaError::InvalidSignature)?;
        Ok(Self {
            signature: parsed.to_der().as_bytes().to_vec(),
            sighash_type,
        })
    }

    /// Parse `DER || sighash_type_byte` (the stack/PSBT wire form).
    pub fn from_slice(sl: &[u8]) -> Result<Self, EcdsaError> {
        let (sighash_byte, der) = sl.split_last().ok_or(EcdsaError::EmptySignature)?;
        let sighash_type = EcdsaSighashType::from_standard(u32::from(*sighash_byte))
            .map_err(|_| EcdsaError::NonStandardSighashType(u32::from(*sighash_byte)))?;
        Self::from_der(der, sighash_type)
    }

    /// Construct from a 64-byte compact (`r || s`) signature, normalizing S to
    /// low-S, with the given sighash type.
    pub fn from_compact(data: &[u8], sighash_type: EcdsaSighashType) -> Result<Self, EcdsaError> {
        let parsed = K256Signature::from_slice(data).map_err(|_| EcdsaError::InvalidSignature)?;
        Ok(Self {
            signature: parsed.normalize_s().to_der().as_bytes().to_vec(),
            sighash_type,
        })
    }

    /// Serialize as `DER || sighash_type_byte`.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = self.signature.clone();
        out.push(self.sighash_type.to_u32() as u8);
        out
    }

    /// Alias for [`Signature::to_vec`], matching rust-bitcoin's
    /// `ecdsa::Signature::serialize`.
    pub fn serialize(&self) -> Vec<u8> {
        self.to_vec()
    }

    /// Borrow the DER bytes (without the sighash byte).
    pub fn as_der(&self) -> &[u8] {
        &self.signature
    }

    /// Verify this signature over `digest` with `public_key`.
    pub fn verify(&self, public_key: &PublicKey, digest: &[u8; 32]) -> bool {
        verify_digest(public_key, digest, &self.signature)
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.to_vec()))
    }
}

impl FromStr for Signature {
    type Err = EcdsaError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s).map_err(|e| EcdsaError::Hex(e.to_string()))?;
        Self::from_slice(&bytes)
    }
}

/// Sign a 32-byte digest with `key`, returning a low-S DER signature.
///
/// Uses deterministic RFC-6979 nonces; k256 normalizes S to low-S.
pub fn sign_digest(key: &SigningKey, digest: &[u8; 32]) -> Result<Vec<u8>, EcdsaError> {
    let sig: K256Signature = key
        .sign_prehash(digest)
        .map_err(|_| EcdsaError::SigningFailed)?;
    let low_s = sig.normalize_s();
    Ok(low_s.to_der().as_bytes().to_vec())
}

/// Sign `digest` and append `sighash_type` as the final byte (`DER || type`).
pub fn sign_digest_with_sighash_type(
    key: &SigningKey,
    digest: &[u8; 32],
    sighash_type: EcdsaSighashType,
) -> Result<Vec<u8>, EcdsaError> {
    let mut out = sign_digest(key, digest)?;
    out.push(sighash_type.to_u32() as u8);
    Ok(out)
}

/// Sign `digest` and return a ready-to-insert [`Signature`].
pub fn sign_digest_signature(
    key: &SigningKey,
    digest: &[u8; 32],
    sighash_type: EcdsaSighashType,
) -> Result<Signature, EcdsaError> {
    let der = sign_digest(key, digest)?;
    Ok(Signature {
        signature: der,
        sighash_type,
    })
}

/// Normalize a compact 64-byte signature to low-S DER bytes.
///
/// Useful when a signer (e.g. the platform signer handle) returns compact
/// `r || s` bytes that must be verified and inserted into a PSBT.
pub fn compact_to_der_low_s(compact: &[u8]) -> Result<Vec<u8>, EcdsaError> {
    let sig = K256Signature::from_slice(compact).map_err(|_| EcdsaError::InvalidSignature)?;
    Ok(sig.normalize_s().to_der().as_bytes().to_vec())
}

/// Verify a DER-encoded ECDSA signature over `digest` with `public_key`.
///
/// Accepts both SEC1 compressed (33-byte) and uncompressed (65-byte) public
/// keys, preserving the key's serialization form.
pub fn verify_digest(public_key: &PublicKey, digest: &[u8; 32], der_signature: &[u8]) -> bool {
    verify_digest_sec1(public_key.to_bytes().as_slice(), digest, der_signature)
}

/// Verify a DER-encoded ECDSA signature over `digest` with a SEC1 public key
/// (33-byte compressed or 65-byte uncompressed).
pub fn verify_digest_sec1(sec1_public_key: &[u8], digest: &[u8; 32], der_signature: &[u8]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(sec1_public_key) else {
        return false;
    };
    let Ok(sig) = K256Signature::from_der(der_signature) else {
        return false;
    };
    verifying_key.verify_prehash(digest, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;
    use crate::key::PublicKey;
    use k256::SecretKey;

    fn key_one() -> (SigningKey, PublicKey) {
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let signing_key = SigningKey::from_slice(&secret).expect("test key");
        let secret_key = SecretKey::from_slice(&secret).expect("test key");
        let public_key = PublicKey::from_secret_key(&secret_key);
        (signing_key, public_key)
    }

    #[test]
    fn sign_verify_roundtrip_is_low_s_der() {
        let (key, public_key) = key_one();
        let digest = sha256(b"gullbur-bitcoin ecdsa sign/verify");
        let der = sign_digest(&key, &digest).expect("sign");

        // DER parses via k256 and is normalized to low-S.
        let parsed = K256Signature::from_der(&der).expect("DER parses");
        assert_eq!(parsed.normalize_s(), parsed, "signature must be low-S");
        assert_eq!(
            parsed.to_der().as_bytes(),
            der.as_slice(),
            "DER is canonical"
        );
        assert!(der.len() >= 68 && der.len() <= 73);
        assert_eq!(der[0], 0x30);

        assert!(verify_digest(&public_key, &digest, &der));
        assert!(verify_digest_sec1(&public_key.to_bytes(), &digest, &der));
        assert!(!verify_digest(
            &public_key,
            &sha256(b"different message"),
            &der
        ));
        let mut tampered = der.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(!verify_digest(&public_key, &digest, &tampered));
        assert!(!verify_digest_sec1(&[0u8; 33], &digest, &der));
        assert!(!verify_digest(&public_key, &digest, &[]));

        // Deterministic (RFC-6979): signing twice yields identical bytes.
        assert_eq!(sign_digest(&key, &digest).expect("sign again"), der);
    }

    #[test]
    fn signature_wrapper_der_and_sighash_byte() {
        let (key, public_key) = key_one();
        let digest = sha256(b"wrapper");
        let der = sign_digest(&key, &digest).expect("sign");
        let wire = sign_digest_with_sighash_type(&key, &digest, EcdsaSighashType::All)
            .expect("sign with sighash");
        assert_eq!(wire.last().copied(), Some(0x01));
        assert_eq!(&wire[..wire.len() - 1], der.as_slice());

        let sig = Signature::from_slice(&wire).expect("parse wire signature");
        assert_eq!(sig.sighash_type, EcdsaSighashType::All);
        assert_eq!(sig.as_der(), der.as_slice());
        assert_eq!(sig.to_vec(), wire);
        assert_eq!(sig.serialize(), wire);
        assert!(sig.verify(&public_key, &digest));
        assert_eq!(
            wire.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            sig.to_string()
        );
        assert_eq!(sig.to_string().parse::<Signature>().expect("from str"), sig);

        let signed =
            sign_digest_signature(&key, &digest, EcdsaSighashType::Single).expect("signature");
        assert_eq!(signed.sighash_type, EcdsaSighashType::Single);
        assert_eq!(signed.as_der(), der.as_slice());
        assert_eq!(signed.to_vec().last().copied(), Some(0x03));

        // Non-DEFAULT sighash byte is preserved in from_slice.
        let mut with_none = der.clone();
        with_none.push(0x82);
        let sig = Signature::from_slice(&with_none).expect("parse");
        assert_eq!(sig.sighash_type, EcdsaSighashType::NonePlusAnyoneCanPay);
        assert_eq!(sig.to_vec(), with_none);
    }

    #[test]
    fn compact_signatures_normalize_to_low_s() {
        let (key, public_key) = key_one();
        let digest = sha256(b"compact");
        let der = sign_digest(&key, &digest).expect("sign");
        let parsed = K256Signature::from_der(&der).expect("DER parses");
        let compact = parsed.to_bytes();
        let normalized = compact_to_der_low_s(compact.as_slice()).expect("compact");
        assert_eq!(normalized, der);

        let sig = Signature::from_compact(compact.as_slice(), EcdsaSighashType::All)
            .expect("from compact");
        assert_eq!(sig.as_der(), der.as_slice());
        assert_eq!(sig.sighash_type, EcdsaSighashType::All);
        assert!(sig.verify(&public_key, &digest));
    }

    #[test]
    fn verify_digest_accepts_compressed_and_uncompressed_public_keys() {
        let (key, compressed_pk) = key_one();
        let digest = sha256(b"sec1 key encodings");
        let der = sign_digest(&key, &digest).expect("sign");

        // Compressed (33-byte) key.
        assert!(verify_digest(&compressed_pk, &digest, &der));
        assert_eq!(compressed_pk.to_bytes().len(), 33);

        // Uncompressed (65-byte) key with the same underlying point.
        let verifying_key = k256::ecdsa::VerifyingKey::from(&key);
        let uncompressed = verifying_key.to_sec1_point(false);
        let uncompressed_pk =
            PublicKey::from_slice(uncompressed.as_bytes()).expect("valid uncompressed public key");
        assert_eq!(uncompressed_pk.to_bytes().len(), 65);
        assert!(
            verify_digest(&uncompressed_pk, &digest, &der),
            "verify_digest must accept 65-byte uncompressed keys"
        );

        // Wrong signature / wrong digest must still fail for both encodings.
        let wrong_digest = sha256(b"some other message");
        assert!(!verify_digest(&uncompressed_pk, &wrong_digest, &der));
        let mut tampered = der.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(!verify_digest(&uncompressed_pk, &digest, &tampered));

        let sig = Signature::from_der(&der, EcdsaSighashType::All).expect("signature");
        assert!(sig.verify(&uncompressed_pk, &digest));
        assert!(!sig.verify(&uncompressed_pk, &wrong_digest));
    }

    #[test]
    fn malformed_signatures_are_rejected() {
        assert_eq!(
            Signature::from_slice(&[]).err(),
            Some(EcdsaError::EmptySignature)
        );
        let mut bad_sighash = vec![0x30, 0x00, 0x04];
        assert_eq!(
            Signature::from_slice(&bad_sighash).err(),
            Some(EcdsaError::NonStandardSighashType(0x04))
        );
        bad_sighash.pop();
        bad_sighash.push(0x01);
        assert_eq!(
            Signature::from_slice(&bad_sighash).err(),
            Some(EcdsaError::InvalidSignature)
        );
        assert_eq!(
            Signature::from_compact(&[0u8; 64], EcdsaSighashType::All).err(),
            Some(EcdsaError::InvalidSignature)
        );
    }
}
