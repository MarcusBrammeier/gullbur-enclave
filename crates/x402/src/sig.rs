//! secp256k1 signing / recovery and Ethereum address helpers (k256).
//!
//! Signatures on the x402 wire are 65 bytes `r ‖ s ‖ v` with `v` in `{27, 28}`
//! and a canonical low-`s`; [`recover_address_slice`] rejects anything else.

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};

use crate::error::X402Error;

/// Parse a 20-byte address from `0x`-prefixed (or bare) hex. Case-insensitive.
pub fn parse_address(input: &str) -> Result<[u8; 20], X402Error> {
    let hex_part = strip_hex_prefix(input);
    if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(X402Error::InvalidAddress(input.to_string()));
    }
    let mut out = [0u8; 20];
    hex::decode_to_slice(hex_part, &mut out)
        .map_err(|_| X402Error::InvalidAddress(input.to_string()))?;
    Ok(out)
}

/// Format an address as lowercase `0x`-prefixed hex (canonical for comparison).
pub fn format_address(address: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(address))
}

/// Parse and normalize an address to lowercase `0x` hex.
pub fn normalize_address(input: &str) -> Result<String, X402Error> {
    Ok(format_address(&parse_address(input)?))
}

/// Format an address with an EIP-55 mixed-case checksum.
pub fn to_checksum_address(address: &[u8; 20]) -> String {
    let lower = hex::encode(address);
    let hash = crypto_core::keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = (hash[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0x0f;
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Whether all 20 bytes are zero.
pub fn is_zero_address(address: &[u8; 20]) -> bool {
    address.iter().all(|byte| *byte == 0)
}

/// Derive the Ethereum address of a verifying (public) key.
pub fn verifying_key_address(verifying_key: &VerifyingKey) -> [u8; 20] {
    let point = verifying_key.to_sec1_point(false);
    let bytes = point.as_bytes();
    // Uncompressed SEC1 is 0x04 || X || Y; hash X || Y.
    let hash = crypto_core::keccak256(&bytes[1..]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    address
}

/// Derive the Ethereum address of a signing key.
pub fn signing_key_address(signing_key: &SigningKey) -> [u8; 20] {
    verifying_key_address(signing_key.verifying_key())
}

/// Sign a 32-byte digest, returning the 65-byte `r ‖ s ‖ v` signature with
/// `v` in `{27, 28}` and canonical low-`s`.
pub fn sign_digest_bytes(
    signing_key: &SigningKey,
    digest: &[u8; 32],
) -> Result<[u8; 65], X402Error> {
    let (signature, recovery_id) = signing_key.sign_prehash_recoverable(digest);
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(signature.to_bytes().as_slice());
    out[64] = 27 + recovery_id.to_byte();
    Ok(out)
}

/// Sign a 32-byte digest and return the 65-byte signature as `0x` hex.
pub fn sign_digest(signing_key: &SigningKey, digest: &[u8; 32]) -> Result<String, X402Error> {
    Ok(signature_to_hex(&sign_digest_bytes(signing_key, digest)?))
}

/// Encode a 65-byte signature as `0x`-prefixed lowercase hex.
pub fn signature_to_hex(signature: &[u8; 65]) -> String {
    format!("0x{}", hex::encode(signature))
}

/// Parse a 65-byte signature from `0x`-prefixed (or bare) hex.
pub fn signature_from_hex(input: &str) -> Result<[u8; 65], X402Error> {
    let hex_part = strip_hex_prefix(input);
    if hex_part.len() != 130 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(X402Error::InvalidSignature(format!(
            "expected 65-byte hex signature (130 hex chars), got {} hex chars",
            hex_part.len()
        )));
    }
    let mut out = [0u8; 65];
    hex::decode_to_slice(hex_part, &mut out)
        .map_err(|_| X402Error::InvalidSignature("malformed signature hex".into()))?;
    Ok(out)
}

/// Recover the signer address from a 65-byte signature over `digest`.
pub fn recover_address(digest: &[u8; 32], signature: &[u8; 65]) -> Result<[u8; 20], X402Error> {
    recover_address_slice(digest, signature)
}

/// Recover the signer address from a signature slice over `digest`.
///
/// Enforces: exactly 65 bytes, `v ∈ {27, 28}`, canonical low-`s`, and a
/// recoverable secp256k1 point.
pub fn recover_address_slice(digest: &[u8; 32], signature: &[u8]) -> Result<[u8; 20], X402Error> {
    if signature.len() != 65 {
        return Err(X402Error::InvalidSignature(format!(
            "expected 65-byte signature, got {} bytes",
            signature.len()
        )));
    }
    let recovery_byte = match signature[64] {
        27 => 0u8,
        28 => 1u8,
        other => {
            return Err(X402Error::InvalidSignature(format!(
                "invalid signature v value {other} (expected 27 or 28)"
            )));
        }
    };
    let recovery_id = RecoveryId::from_byte(recovery_byte)
        .ok_or_else(|| X402Error::InvalidSignature("invalid recovery id".into()))?;
    let sig = Signature::from_slice(&signature[..64])
        .map_err(|e| X402Error::InvalidSignature(format!("malformed r||s: {e}")))?;
    let normalized = sig.normalize_s();
    if normalized.to_bytes().as_slice() != sig.to_bytes().as_slice() {
        return Err(X402Error::InvalidSignature(
            "signature s value is not canonical (high-s)".into(),
        ));
    }
    let verifying_key = VerifyingKey::recover_from_prehash(digest, &sig, recovery_id)
        .map_err(|e| X402Error::InvalidSignature(format!("recovery failed: {e}")))?;
    Ok(verifying_key_address(&verifying_key))
}

/// Recover the signer address and format it as lowercase `0x` hex.
pub fn recover_address_hex(digest: &[u8; 32], signature: &[u8; 65]) -> Result<String, X402Error> {
    Ok(format_address(&recover_address(digest, signature)?))
}

/// Strip an optional `0x` / `0X` prefix.
fn strip_hex_prefix(input: &str) -> &str {
    input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{OTHER_PRIVATE_KEY, TEST_PRIVATE_KEY, other_signing_key, signing_key};

    fn digest(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    #[test]
    fn address_helpers_parse_format_roundtrip() {
        let mixed = "0x857b06519E91e3A54538791bDbb0E22373e36b66";
        let addr = parse_address(mixed).expect("valid address");
        assert_eq!(
            format_address(&addr),
            "0x857b06519e91e3a54538791bdbb0e22373e36b66"
        );
        assert_eq!(
            normalize_address(mixed).expect("normalize"),
            format_address(&addr)
        );
        assert_eq!(
            normalize_address("857B06519e91e3a54538791bDBB0E22373E36b66").expect("bare hex"),
            format_address(&addr)
        );
        assert_eq!(
            parse_address(&format!("0x{}", hex::encode(addr))).expect("reparse"),
            addr
        );
    }

    #[test]
    fn address_parse_rejects_malformed() {
        for bad in [
            "",
            "0x",
            "0x1234",
            "0x857b06519E91e3A54538791bDbb0E22373e36b6", // 39 hex chars
            "0x857b06519E91e3A54538791bDbb0E22373e36b666", // 41 hex chars
            "0x857b06519E91e3A54538791bDbb0E22373e36b6z", // non-hex
            "0x857b06519E91e3A54538791bDbb0E22373e36b66 ", // trailing space
        ] {
            assert!(
                matches!(parse_address(bad), Err(X402Error::InvalidAddress(_))),
                "expected InvalidAddress for {bad:?}"
            );
        }
    }

    #[test]
    fn eip55_checksum_known_vectors() {
        // Vectors from EIP-55.
        let vectors = [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ];
        for expected in vectors {
            let addr = parse_address(expected).expect("valid vector");
            assert_eq!(to_checksum_address(&addr), expected);
        }
    }

    #[test]
    fn known_private_key_one_address() {
        let key = SigningKey::from_slice(&[1u8; 32]).expect("key = 0x..01? no, [1;32]");
        // [1u8; 32] is a valid scalar but not the integer 1; just check the
        // helper agrees with a manual keccak of the serialized public key.
        let vk = key.verifying_key();
        let compressed = vk.to_sec1_point(false);
        let hash = crypto_core::keccak256(&compressed.as_bytes()[1..]);
        assert_eq!(&signing_key_address(&key)[..], &hash[12..]);

        let mut scalar = [0u8; 32];
        scalar[31] = 1;
        let one = SigningKey::from_slice(&scalar).expect("scalar 1");
        assert_eq!(
            to_checksum_address(&signing_key_address(&one)),
            "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        );
    }

    #[test]
    fn sign_then_recover_roundtrip() {
        let key = signing_key();
        let digest = digest(0x42);
        let sig = sign_digest_bytes(&key, &digest).expect("sign");
        assert_eq!(sig.len(), 65);
        assert!(sig[64] == 27 || sig[64] == 28, "v must be 27 or 28");
        let recovered = recover_address(&digest, &sig).expect("recover");
        assert_eq!(recovered, signing_key_address(&key));

        let hex_sig = sign_digest(&key, &digest).expect("sign hex");
        assert_eq!(hex_sig, signature_to_hex(&sig));
        assert_eq!(hex_sig.len(), 132, "0x + 130 hex chars");
        assert_eq!(signature_from_hex(&hex_sig).expect("parse sig hex"), sig);
    }

    #[test]
    fn sign_is_deterministic_rfc6979() {
        let key = signing_key();
        let digest = digest(0x7f);
        let first = sign_digest_bytes(&key, &digest).expect("sign");
        let second = sign_digest_bytes(&key, &digest).expect("sign");
        assert_eq!(first, second, "RFC 6979 signatures are deterministic");
    }

    #[test]
    fn signatures_are_low_s() {
        let key = signing_key();
        for seed in [0u8, 1, 2, 0x55, 0xaa, 0xff] {
            let sig = sign_digest_bytes(&key, &digest(seed)).expect("sign");
            let parsed = Signature::from_slice(&sig[..64]).expect("parse r||s");
            let normalized = parsed.normalize_s();
            assert_eq!(
                normalized.to_bytes().as_slice(),
                &sig[..64],
                "signature must already be low-s"
            );
        }
    }

    #[test]
    fn different_key_recovers_different_address() {
        let digest = digest(9);
        let sig = sign_digest_bytes(&signing_key(), &digest).expect("sign");
        let recovered = recover_address(&digest, &sig).expect("recover");
        assert_ne!(recovered, signing_key_address(&other_signing_key()));

        // Parsing the fixture keys must work too (guards the shared fixtures).
        let parsed_a =
            SigningKey::from_slice(&hex::decode(TEST_PRIVATE_KEY).expect("test key hex"))
                .expect("test key");
        let parsed_b =
            SigningKey::from_slice(&hex::decode(OTHER_PRIVATE_KEY).expect("other key hex"))
                .expect("other key");
        assert_ne!(
            signing_key_address(&parsed_a),
            signing_key_address(&parsed_b)
        );
    }

    #[test]
    fn tampered_digest_recovers_a_different_address_or_fails() {
        let key = signing_key();
        let sig = sign_digest_bytes(&key, &digest(1)).expect("sign");
        let mut other = digest(1);
        other[0] ^= 0x01;
        let recovered = recover_address(&other, &sig);
        match recovered {
            Ok(addr) => assert_ne!(addr, signing_key_address(&key)),
            Err(_) => {}
        }
    }

    #[test]
    fn recover_rejects_wrong_length() {
        let digest = digest(3);
        assert!(matches!(
            recover_address_slice(&digest, &[0u8; 64]),
            Err(X402Error::InvalidSignature(msg)) if msg.contains("expected 65-byte signature")
        ));
        assert!(matches!(
            recover_address_slice(&digest, &[0u8; 66]),
            Err(X402Error::InvalidSignature(_))
        ));
        assert!(matches!(
            recover_address_slice(&digest, &[]),
            Err(X402Error::InvalidSignature(_))
        ));
    }

    #[test]
    fn signature_from_hex_rejects_wrong_length_and_bad_chars() {
        assert!(matches!(
            signature_from_hex("0x1234"),
            Err(X402Error::InvalidSignature(_))
        ));
        let too_long = format!("0x{}", "ab".repeat(66));
        assert!(matches!(
            signature_from_hex(&too_long),
            Err(X402Error::InvalidSignature(_))
        ));
        let bad_char = format!("0x{}", "zz".repeat(65));
        assert!(matches!(
            signature_from_hex(&bad_char),
            Err(X402Error::InvalidSignature(_))
        ));
    }

    #[test]
    fn recover_rejects_bad_v_values() {
        let key = signing_key();
        let digest = digest(4);
        let valid = sign_digest_bytes(&key, &digest).expect("sign");
        for bad_v in [0u8, 1, 26, 29, 255] {
            let mut sig = valid;
            sig[64] = bad_v;
            match recover_address(&digest, &sig) {
                Err(X402Error::InvalidSignature(msg)) => {
                    assert!(msg.contains("invalid signature v value"), "{msg}");
                }
                other => panic!("expected bad-v error, got {other:?}"),
            }
        }
    }

    #[test]
    fn recover_rejects_high_s_signature() {
        // Known high-s signature vector (from k256's normalize_s test).
        let high_s: [u8; 64] = [
            0x20, 0xc0, 0x1a, 0x91, 0x0e, 0xbb, 0x26, 0x10, 0xaf, 0x2d, 0x76, 0x3f, 0xa0, 0x9b,
            0x3b, 0x30, 0x92, 0x3c, 0x8e, 0x40, 0x8b, 0x11, 0xdf, 0x2c, 0x61, 0xad, 0x76, 0xd9,
            0x70, 0xa2, 0xf1, 0xbc, 0xee, 0x2f, 0x11, 0xef, 0x8c, 0xb0, 0x0a, 0x49, 0x61, 0x7d,
            0x13, 0x57, 0xf4, 0xd5, 0x56, 0x41, 0x09, 0x0a, 0x48, 0xf2, 0x01, 0xe9, 0xb9, 0x59,
            0xc4, 0x8f, 0x6f, 0x6b, 0xec, 0x6f, 0x93, 0x8f,
        ];
        let mut sig = [0u8; 65];
        sig[..64].copy_from_slice(&high_s);
        sig[64] = 27;
        match recover_address(&digest(5), &sig) {
            Err(X402Error::InvalidSignature(msg)) => {
                assert!(msg.contains("high-s"), "{msg}");
            }
            other => panic!("expected high-s rejection, got {other:?}"),
        }
    }

    #[test]
    fn recover_rejects_all_zero_signature() {
        let sig = [0u8; 65];
        assert!(matches!(
            recover_address(&digest(6), &sig),
            Err(X402Error::InvalidSignature(_))
        ));
    }

    #[test]
    fn zero_address_detection() {
        assert!(is_zero_address(&[0u8; 20]));
        let mut addr = [0u8; 20];
        addr[19] = 1;
        assert!(!is_zero_address(&addr));
    }
}
