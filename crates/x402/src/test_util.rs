//! Shared test fixtures (compiled only under `cfg(test)`).

use k256::ecdsa::SigningKey;

use crate::eip712::{DomainInfo, authorization_digest};
use crate::sig::{format_address, sign_digest_bytes, signing_key_address};
use crate::types::{Authorization, ExactPayload, Extra, NETWORK_BASE_SEPOLIA, PaymentRequirements};

/// Private key 1 (`0x…01`) — a known test key with a well-known address.
pub const TEST_PRIVATE_KEY: &str =
    "0000000000000000000000000000000000000000000000000000000000000001";
/// Private key 2 (`0x…02`) — used for signer-mismatch tests.
pub const OTHER_PRIVATE_KEY: &str =
    "0000000000000000000000000000000000000000000000000000000000000002";

/// Payee used by the shared fixtures.
pub const SAMPLE_PAY_TO: &str = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C";
/// Fixed 32-byte nonce for deterministic fixtures (matches the spec example).
pub const SAMPLE_NONCE: &str = "0xf3746613c2d920b5fdabc0856f2aeb2d4f88ee6037b8cc5d04a71a4462f13480";

/// The primary fixture signing key.
pub fn signing_key() -> SigningKey {
    SigningKey::from_slice(&hex::decode(TEST_PRIVATE_KEY).expect("test key hex"))
        .expect("test key is valid")
}

/// A second fixture signing key, used to produce mismatched signers.
pub fn other_signing_key() -> SigningKey {
    SigningKey::from_slice(&hex::decode(OTHER_PRIVATE_KEY).expect("other key hex"))
        .expect("other key is valid")
}

/// Lowercase `0x` address of [`signing_key`].
pub fn signing_key_address_string() -> String {
    format_address(&signing_key_address(&signing_key()))
}

/// Lowercase `0x` address of [`other_signing_key`].
pub fn other_signing_key_address_string() -> String {
    format_address(&signing_key_address(&other_signing_key()))
}

/// Alias for [`signing_key_address_string`].
pub fn from_address() -> String {
    signing_key_address_string()
}

/// Canonical v2 `exact` requirements for USDC on Base Sepolia.
pub fn base_sepolia_requirements() -> PaymentRequirements {
    PaymentRequirements {
        scheme: "exact".to_string(),
        network: NETWORK_BASE_SEPOLIA.to_string(),
        asset: crate::eip712::USDC_BASE_SEPOLIA.to_string(),
        amount: "10000".to_string(),
        pay_to: SAMPLE_PAY_TO.to_string(),
        max_timeout_seconds: 60,
        resource: None,
        description: None,
        mime_type: None,
        extra: Some(Extra::new("USDC", "2")),
    }
}

/// A fixture authorization valid for an hour around `now_unix`.
pub fn sample_authorization(now_unix: u64) -> Authorization {
    Authorization {
        from: from_address(),
        to: SAMPLE_PAY_TO.to_string(),
        value: "10000".to_string(),
        valid_after: now_unix.saturating_sub(60).to_string(),
        valid_before: (now_unix + 3600).to_string(),
        nonce: SAMPLE_NONCE.to_string(),
    }
}

/// A deterministically signed `ExactPayload` for Base Sepolia requirements.
///
/// `validAfter`/`validBefore` are fixed so serialization tests can assert the
/// exact wire strings.
pub fn sample_exact_payload() -> ExactPayload {
    let auth = Authorization {
        from: from_address(),
        to: SAMPLE_PAY_TO.to_string(),
        value: "10000".to_string(),
        valid_after: "1740672000".to_string(),
        valid_before: "1740672154".to_string(),
        nonce: SAMPLE_NONCE.to_string(),
    };
    let domain = DomainInfo::from_requirements(&base_sepolia_requirements())
        .expect("fixture requirements produce a domain");
    let digest = authorization_digest(&domain, &auth).expect("fixture digest");
    let sig = sign_digest_bytes(&signing_key(), &digest).expect("fixture signature");
    ExactPayload {
        signature: crate::sig::signature_to_hex(&sig),
        authorization: auth,
    }
}
