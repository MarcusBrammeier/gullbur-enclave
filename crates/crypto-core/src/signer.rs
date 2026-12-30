//! Signing primitives: ECDSA (k256), Schnorr (k256), and k256.
//! All implementations use pure-Rust k256 (no C secp256k1-sys dependency).

use crate::error::CryptoError;
use crate::hash;

/// Sign `message` with ECDSA over secp256k1 using a raw 32-byte secret key.
///
/// The message is hashed **once** with SHA-256 and the 32-byte digest is fed
/// to the ECDSA signer (`sign_prehash`, RFC 6979). A 32-byte `message` is
/// still hashed: callers that already hold a digest must use
/// [`sign_ecdsa_k256`] instead. Returns the 64-byte compact `r || s`
/// signature (not ASN.1 DER).
pub fn sign_ecdsa_secp256k1(message: &[u8], secret: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    let signing_key = k256::ecdsa::SigningKey::from_slice(secret)
        .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
    let msg_hash = hash::sha256(message);
    let sig: k256::ecdsa::Signature = signing_key
        .sign_prehash(&msg_hash)
        .map_err(|e| CryptoError::SigningFailed(e.to_string()))?;
    Ok(sig.to_bytes().to_vec())
}

/// Sign a pre-computed 32-byte message hash with ECDSA over secp256k1 (k256).
///
/// Takes a `k256::SecretKey` and returns the 64-byte compact `r || s`
/// signature (not ASN.1 DER). The caller is responsible for hashing the
/// message beforehand; this function does not hash again.
pub fn sign_ecdsa_k256(
    message_hash: &[u8; 32],
    secret: &k256::SecretKey,
) -> Result<Vec<u8>, CryptoError> {
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    let signing_key = k256::ecdsa::SigningKey::from(secret);
    let sig: k256::ecdsa::Signature = signing_key
        .sign_prehash(message_hash)
        .map_err(|e| CryptoError::SigningFailed(e.to_string()))?;
    Ok(sig.to_bytes().to_vec())
}

/// Sign `message` with BIP-340 Schnorr over secp256k1 using a raw 32-byte secret key.
///
/// The message is hashed once with SHA-256 before signing (`sign_prehash`, so
/// the 32-byte digest is the BIP-340 message). Returns the 64-byte Schnorr
/// signature (32-byte `r` || 32-byte `s`).
pub fn sign_schnorr(message: &[u8], secret: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let signing_key = k256::schnorr::SigningKey::from_slice(secret)
        .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
    let msg_hash = hash::sha256(message);
    let sig: k256::schnorr::Signature = signing_key
        .sign_prehash(&msg_hash)
        .map_err(|e| CryptoError::SigningFailed(e.to_string()))?;
    Ok(sig.to_bytes().to_vec())
}

/// Verify an ECDSA signature over secp256k1 against a SEC1-encoded public key.
///
/// The message is hashed once with SHA-256 before verification (matching
/// [`sign_ecdsa_secp256k1`]). Accepts compact 64-byte or DER signatures.
/// Returns `Ok(true)` if the signature is valid, `Ok(false)` if it is not,
/// and `Err` on malformed input.
pub fn verify_ecdsa_secp256k1(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<bool, CryptoError> {
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    let verifying_key = k256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
    // Accept both 64-byte compact `r || s` and ASN.1 DER encoded signatures.
    let sig = k256::ecdsa::Signature::from_slice(signature)
        .or_else(|_| k256::ecdsa::Signature::from_der(signature))
        .map_err(|e| CryptoError::SigningFailed(e.to_string()))?;
    let msg_hash = hash::sha256(message);
    Ok(verifying_key.verify_prehash(&msg_hash, &sig).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schnorr_sign_64_bytes() {
        let mut secret = [0u8; 32];
        secret[0] = 1;
        let sig = sign_schnorr(b"test", &secret).expect("test invariant");
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn ecdsa_roundtrip() {
        let mut secret = [0u8; 32];
        secret[0] = 42;
        let msg = b"hello world";
        let sig = sign_ecdsa_secp256k1(msg, &secret).expect("test invariant");
        // Derive public key from secret
        let signing_key = k256::ecdsa::SigningKey::from_slice(&secret).expect("test invariant");
        let verifying_key = k256::ecdsa::VerifyingKey::from(&signing_key);
        let pk_bytes = verifying_key.to_sec1_bytes();
        let verified = verify_ecdsa_secp256k1(msg, &sig, &pk_bytes).expect("test invariant");
        assert!(verified);
    }

    #[test]
    fn ecdsa_invalid_signature() {
        let mut secret = [0u8; 32];
        secret[0] = 1;
        let msg = b"test message";
        let sig = sign_ecdsa_secp256k1(msg, &secret).expect("test invariant");
        // Use a different key
        let mut wrong_secret = [0u8; 32];
        wrong_secret[0] = 99;
        let signing_key =
            k256::ecdsa::SigningKey::from_slice(&wrong_secret).expect("test invariant");
        let verifying_key = k256::ecdsa::VerifyingKey::from(&signing_key);
        let pk_bytes = verifying_key.to_sec1_bytes();
        let result = verify_ecdsa_secp256k1(msg, &sig, &pk_bytes).expect("test invariant");
        assert!(!result);
    }

    /// The signature must be over `SHA-256(message)` exactly once — not over
    /// `SHA-256(SHA-256(message))` — and be the 64-byte compact encoding.
    #[test]
    fn ecdsa_signs_the_single_sha256_prehash_compact() {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        let mut secret = [0u8; 32];
        secret[0] = 7;
        let msg = b"single hash check";
        let sig_bytes = sign_ecdsa_secp256k1(msg, &secret).expect("sign");
        assert_eq!(sig_bytes.len(), 64, "compact r||s, not DER");

        let signing_key = k256::ecdsa::SigningKey::from_slice(&secret).expect("key");
        let verifying_key = signing_key.verifying_key();
        let sig = k256::ecdsa::Signature::from_slice(&sig_bytes).expect("parse compact");
        let single_hash = hash::sha256(msg);
        assert!(
            verifying_key.verify_prehash(&single_hash, &sig).is_ok(),
            "signature must verify against the single SHA-256 prehash"
        );
        // The old double-hash signature would verify against SHA256(prehash)
        // only under `verify` (which hashes again), never `verify_prehash`.
        let double_hash = hash::sha256(&single_hash);
        assert!(verifying_key.verify_prehash(&double_hash, &sig).is_err());
    }

    #[test]
    fn ecdsa_verify_accepts_der_signatures_and_rejects_wrong_der() {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        let mut secret = [0u8; 32];
        secret[0] = 17;
        let msg = b"der signature check";
        let sig_bytes = sign_ecdsa_secp256k1(msg, &secret).expect("sign");
        let signing_key = k256::ecdsa::SigningKey::from_slice(&secret).expect("key");
        let pk_bytes = signing_key.verifying_key().to_sec1_bytes();

        // Compact still verifies.
        assert!(verify_ecdsa_secp256k1(msg, &sig_bytes, &pk_bytes).expect("compact verify"));

        // DER encoding of the same signature verifies too (and only once-hashed).
        let sig = k256::ecdsa::Signature::from_slice(&sig_bytes).expect("compact parse");
        let der = sig.to_der();
        assert!(
            verify_ecdsa_secp256k1(msg, der.as_bytes(), &pk_bytes).expect("DER verify"),
            "verify_ecdsa_secp256k1 must accept DER signatures"
        );
        assert!(
            !verify_ecdsa_secp256k1(b"different message", der.as_bytes(), &pk_bytes)
                .expect("DER verify wrong message")
        );

        // Cross-check that DER really verifies against the single SHA-256 prehash.
        assert!(
            signing_key
                .verifying_key()
                .verify_prehash(&hash::sha256(msg), &sig)
                .is_ok()
        );

        // Malformed signature bytes are an error, not Ok(false).
        assert!(verify_ecdsa_secp256k1(msg, &[0x30, 0x00], &pk_bytes).is_err());
        assert!(verify_ecdsa_secp256k1(msg, &[], &pk_bytes).is_err());
    }

    #[test]
    fn sign_prehash_k256_does_not_hash_again() {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        let mut secret = [0u8; 32];
        secret[0] = 9;
        let sk = k256::SecretKey::from_slice(&secret).expect("secret");
        let prehash = [0x5Au8; 32];
        let sig_bytes = sign_ecdsa_k256(&prehash, &sk).expect("sign");
        assert_eq!(sig_bytes.len(), 64);
        let signing_key = k256::ecdsa::SigningKey::from(&sk);
        let vk = signing_key.verifying_key();
        let sig = k256::ecdsa::Signature::from_slice(&sig_bytes).expect("parse");
        assert!(vk.verify_prehash(&prehash, &sig).is_ok());
        assert!(vk.verify_prehash(&hash::sha256(&prehash), &sig).is_err());
    }

    // ── Proptest: sign→verify roundtrip ────────────────────────────────

    proptest::proptest! {
        #[test]
        fn proptest_schnorr_sign_64_bytes(seed: [u8; 32], msg_len in 0usize..256) {
            let mut secret = seed;
            secret[0] |= 1; // ensure non-zero
            let msg: Vec<u8> = (0..msg_len).map(|i| i as u8).collect();
            let sig = sign_schnorr(&msg, &secret).expect("test invariant");
            assert_eq!(sig.len(), 64, "Schnorr signature must be 64 bytes");
        }
    }

    proptest::proptest! {
        #[test]
        fn proptest_ecdsa_sign_verify_roundtrip(secret_seed: [u8; 32], msg: [u8; 64]) {
            let mut secret = secret_seed;
            secret[0] |= 1;
            let sig = sign_ecdsa_secp256k1(&msg, &secret).expect("test invariant");
            let signing_key = k256::ecdsa::SigningKey::from_slice(&secret).expect("test invariant");
            let verifying_key = k256::ecdsa::VerifyingKey::from(&signing_key);
            let pk_bytes = verifying_key.to_sec1_bytes();
            assert!(verify_ecdsa_secp256k1(&msg, &sig, &pk_bytes).expect("test invariant"));
        }
    }

    proptest::proptest! {
        #[test]
        fn proptest_ecdsa_wrong_key_rejected(secret_a: [u8; 32], secret_b: [u8; 32], msg: [u8; 32]) {
            if secret_a != secret_b {
                let mut a = secret_a; a[0] |= 1;
                let mut b = secret_b; b[0] |= 1;
                let sig = sign_ecdsa_secp256k1(&msg, &a).expect("test invariant");
                let signing_key = k256::ecdsa::SigningKey::from_slice(&b).expect("test invariant");
                let verifying_key = k256::ecdsa::VerifyingKey::from(&signing_key);
                let pk_bytes = verifying_key.to_sec1_bytes();
                assert!(!verify_ecdsa_secp256k1(&msg, &sig, &pk_bytes).expect("test invariant"));
            }
        }
    }
}
