//! Random EIP-3009 nonce generation: 32 bytes from the OS-backed RNG.
//!
//! Nonces are fresh random 32-byte values per authorization, never sequential
//! and never reused. Replay protection itself (an on-chain
//! `authorizationState(from, nonce)` check or an in-memory set) lives in a
//! later packet; this module only produces the nonce.

use rand::Rng;

/// Generate a fresh random 32-byte nonce.
pub fn random_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    rand::rng().fill(&mut nonce);
    nonce
}

/// Generate a fresh random 32-byte nonce as `0x`-prefixed lowercase hex.
pub fn random_nonce_hex() -> String {
    format!("0x{}", hex::encode(random_nonce()))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::eip712::parse_nonce_hex;

    #[test]
    fn nonce_hex_has_expected_shape() {
        let nonce = random_nonce_hex();
        assert_eq!(nonce.len(), 66, "0x + 64 hex chars");
        assert!(nonce.starts_with("0x"));
        assert!(nonce[2..].bytes().all(|b| b.is_ascii_hexdigit()));
        let parsed = parse_nonce_hex(&nonce).expect("nonce parses as 32 bytes");
        assert_eq!(parsed.len(), 32);
    }

    #[test]
    fn nonces_are_unique() {
        let mut seen = HashSet::new();
        for _ in 0..256 {
            let nonce = random_nonce_hex();
            assert!(seen.insert(nonce), "duplicate nonce generated");
        }
    }

    #[test]
    fn raw_nonce_is_32_bytes_and_not_all_zero() {
        for _ in 0..16 {
            let nonce = random_nonce();
            assert_eq!(nonce.len(), 32);
            assert!(nonce.iter().any(|b| *b != 0), "nonce must not be all zero");
        }
    }

    #[test]
    fn different_nonces_change_the_digest() {
        use crate::eip712::{DomainInfo, authorization_digest};
        use crate::test_util::{base_sepolia_requirements, sample_authorization};

        let req = base_sepolia_requirements();
        let domain = DomainInfo::from_requirements(&req).expect("domain");
        let mut auth = sample_authorization(1_740_672_100);
        auth.nonce = random_nonce_hex();
        let first = authorization_digest(&domain, &auth).expect("digest");
        auth.nonce = random_nonce_hex();
        let second = authorization_digest(&domain, &auth).expect("digest");
        assert_ne!(first, second);
    }
}
