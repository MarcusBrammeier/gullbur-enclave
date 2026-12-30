//! Pure verification of an EIP-3009 authorization against payment requirements.
//!
//! No network or chain I/O here: the checks are recipient, amount, validity
//! window, nonce shape, asset/network consistency with the EIP-712 domain, and
//! signature recovery to `authorization.from`.

use crate::eip712::{
    DomainInfo, authorization_digest, parse_nonce_hex, parse_u256_decimal, u256_from_u64,
};
use crate::error::X402Error;
use crate::sig::{format_address, is_zero_address, parse_address, recover_address_slice};
use crate::types::{Authorization, PaymentRequirements, chain_id_from_network};

/// Clock-skew allowance for `authorization.validAfter`, in seconds. A payer
/// whose clock is up to this far ahead of the payee still verifies; a
/// `validAfter` further in the future is rejected as not yet valid.
pub const CLOCK_SKEW_TOLERANCE_SECS: u64 = 60;

/// Verify a signed EIP-3009 authorization against expected requirements.
///
/// Checks, in order:
/// 1. `requirements.scheme == "exact"`;
/// 2. `requirements.asset` equals the domain's `verifyingContract`;
/// 3. `requirements.network` resolves to the domain's `chain_id`;
/// 4. `extra.name` / `extra.version` (when present) match the domain;
/// 5. `authorization.to == requirements.payTo` (case-insensitive hex);
/// 6. `authorization.value >= requirements.amount` (v1 "meet or exceed"
///    semantics; v2 exact equality is a policy layered above this check);
/// 7. `validAfter <= now_unix + CLOCK_SKEW_TOLERANCE_SECS` and
///    `now_unix <= validBefore`;
/// 8. `nonce` is exactly 32 bytes of hex;
/// 9. `from` is a non-zero address;
/// 10. the EIP-712 digest recovers to `authorization.from`.
pub fn verify_authorization(
    requirements: &PaymentRequirements,
    authorization: &Authorization,
    signature: &[u8; 65],
    domain: &DomainInfo,
    now_unix: u64,
) -> Result<(), X402Error> {
    if requirements.scheme != "exact" {
        return Err(X402Error::UnsupportedScheme(requirements.scheme.clone()));
    }

    let asset = parse_address(&requirements.asset)?;
    if asset != domain.verifying_contract {
        return Err(X402Error::AssetMismatch {
            expected: format_address(&asset),
            actual: format_address(&domain.verifying_contract),
        });
    }

    let chain_id = chain_id_from_network(&requirements.network)
        .ok_or_else(|| X402Error::UnsupportedNetwork(requirements.network.clone()))?;
    if chain_id != domain.chain_id {
        return Err(X402Error::NetworkMismatch {
            network: requirements.network.clone(),
            expected_chain: chain_id,
            actual_chain: domain.chain_id,
        });
    }

    if let Some(extra) = &requirements.extra {
        if let Some(name) = &extra.name
            && name != &domain.name
        {
            return Err(X402Error::InvalidDomain(format!(
                "requirements extra.name '{name}' does not match domain name '{}'",
                domain.name
            )));
        }
        if let Some(version) = &extra.version
            && version != &domain.version
        {
            return Err(X402Error::InvalidDomain(format!(
                "requirements extra.version '{version}' does not match domain version '{}'",
                domain.version
            )));
        }
    }

    let pay_to = parse_address(&requirements.pay_to)?;
    let recipient = parse_address(&authorization.to)?;
    if recipient != pay_to {
        return Err(X402Error::RecipientMismatch {
            expected: format_address(&pay_to),
            actual: format_address(&recipient),
        });
    }

    let value = parse_u256_decimal(&authorization.value)?;
    let amount = parse_u256_decimal(&requirements.amount)?;
    if value < amount {
        return Err(X402Error::ValueTooLow {
            required: requirements.amount.clone(),
            actual: authorization.value.clone(),
        });
    }

    let now = u256_from_u64(now_unix);
    let valid_after = parse_u256_decimal(&authorization.valid_after)?;
    let valid_before = parse_u256_decimal(&authorization.valid_before)?;
    // Tolerate clock skew between payer and payee for `validAfter` (a payer
    // whose clock runs slightly ahead sets `validAfter = its_now`). The
    // authorization is still rejected when `validAfter` is more than the
    // tolerance in the future. `validBefore` is not padded — expiry is
    // enforced strictly.
    let now_with_skew = u256_from_u64(now_unix.saturating_add(CLOCK_SKEW_TOLERANCE_SECS));
    if now_with_skew < valid_after {
        return Err(X402Error::NotYetValid {
            now: now_unix,
            valid_after: authorization.valid_after.clone(),
        });
    }
    if now > valid_before {
        return Err(X402Error::Expired {
            now: now_unix,
            valid_before: authorization.valid_before.clone(),
        });
    }

    parse_nonce_hex(&authorization.nonce)?;

    let from = parse_address(&authorization.from)?;
    if is_zero_address(&from) {
        return Err(X402Error::ZeroAddress);
    }

    let digest = authorization_digest(domain, authorization)?;
    let recovered = recover_address_slice(&digest, signature)?;
    if recovered != from {
        return Err(X402Error::SignerMismatch {
            expected: format_address(&from),
            recovered: format_address(&recovered),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eip712::{DomainInfo, USDC_BASE, USDC_BASE_SEPOLIA};
    use crate::sig::{sign_digest_bytes, signing_key_address};
    use crate::test_util::{
        base_sepolia_requirements, other_signing_key, other_signing_key_address_string,
        sample_authorization, signing_key, signing_key_address_string,
    };

    const NOW: u64 = 1_740_672_100;

    fn sign_with(
        key: &k256::ecdsa::SigningKey,
        domain: &DomainInfo,
        auth: &Authorization,
    ) -> [u8; 65] {
        let digest = authorization_digest(domain, auth).expect("digest");
        sign_digest_bytes(key, &digest).expect("sign")
    }

    fn valid_case() -> (PaymentRequirements, Authorization, DomainInfo, [u8; 65]) {
        let req = base_sepolia_requirements();
        let domain = DomainInfo::from_requirements(&req).expect("domain");
        let auth = sample_authorization(NOW);
        let sig = sign_with(&signing_key(), &domain, &auth);
        (req, auth, domain, sig)
    }

    #[test]
    fn verify_ok_base_sepolia() {
        let (req, auth, domain, sig) = valid_case();
        assert_eq!(
            verify_authorization(&req, &auth, &sig, &domain, NOW),
            Ok(())
        );
    }

    #[test]
    fn verify_ok_base_mainnet() {
        let mut req = base_sepolia_requirements();
        req.network = "eip155:8453".into();
        req.asset = USDC_BASE.into();
        req.extra = Some(crate::types::Extra::new("USD Coin", "2"));
        let domain = DomainInfo::usdc_base();
        let auth = sample_authorization(NOW);
        let sig = sign_with(&signing_key(), &domain, &auth);
        assert_eq!(
            verify_authorization(&req, &auth, &sig, &domain, NOW),
            Ok(())
        );
    }

    #[test]
    fn verify_ok_with_legacy_v1_network_name() {
        let (mut req, auth, domain, sig) = valid_case();
        req.network = "base-sepolia".into();
        assert_eq!(
            verify_authorization(&req, &auth, &sig, &domain, NOW),
            Ok(())
        );
    }

    #[test]
    fn verify_wrong_recipient() {
        let (req, mut auth, domain, _) = valid_case();
        auth.to = "0x000000000000000000000000000000000000dEaD".into();
        let sig = sign_with(&signing_key(), &domain, &auth);
        match verify_authorization(&req, &auth, &sig, &domain, NOW) {
            Err(X402Error::RecipientMismatch { expected, actual }) => {
                assert_eq!(expected, req.pay_to.to_lowercase());
                assert_eq!(actual, "0x000000000000000000000000000000000000dead");
            }
            other => panic!("expected RecipientMismatch, got {other:?}"),
        }
    }

    #[test]
    fn verify_recipient_comparison_is_case_insensitive() {
        let (req, mut auth, domain, _) = valid_case();
        auth.to = req.pay_to.to_lowercase();
        let sig = sign_with(&signing_key(), &domain, &auth);
        assert_eq!(
            verify_authorization(&req, &auth, &sig, &domain, NOW),
            Ok(())
        );

        // The digest itself ignores address casing, so the original signature
        // also verifies against the lowercased authorization.
        let (req, auth, domain, sig) = valid_case();
        let mut lower = auth.clone();
        lower.to = req.pay_to.to_lowercase();
        lower.from = lower.from.to_uppercase().replace("0X", "0x");
        assert_eq!(
            verify_authorization(&req, &lower, &sig, &domain, NOW),
            Ok(())
        );
    }

    #[test]
    fn verify_value_below_amount() {
        let (req, mut auth, domain, _) = valid_case();
        auth.value = "9999".into();
        let sig = sign_with(&signing_key(), &domain, &auth);
        match verify_authorization(&req, &auth, &sig, &domain, NOW) {
            Err(X402Error::ValueTooLow { required, actual }) => {
                assert_eq!(required, "10000");
                assert_eq!(actual, "9999");
            }
            other => panic!("expected ValueTooLow, got {other:?}"),
        }
    }

    #[test]
    fn verify_value_equal_or_above_amount() {
        let (req, auth, domain, sig) = valid_case();
        assert_eq!(
            verify_authorization(&req, &auth, &sig, &domain, NOW),
            Ok(())
        );

        let mut higher = auth.clone();
        higher.value = "10001".into();
        let sig = sign_with(&signing_key(), &domain, &higher);
        assert_eq!(
            verify_authorization(&req, &higher, &sig, &domain, NOW),
            Ok(()),
            "packet scope: value >= amount (meet or exceed)"
        );
    }

    #[test]
    fn verify_expired() {
        let (req, auth, domain, sig) = valid_case();
        let after = NOW + 3601; // validBefore is NOW + 3600
        match verify_authorization(&req, &auth, &sig, &domain, after) {
            Err(X402Error::Expired { now, valid_before }) => {
                assert_eq!(now, after);
                assert_eq!(valid_before, auth.valid_before);
            }
            other => panic!("expected Expired, got {other:?}"),
        }
    }

    #[test]
    fn verify_not_yet_valid() {
        let (req, auth, domain, sig) = valid_case();
        // validAfter is NOW - 60; the verifier tolerates 60s of clock skew, so
        // the authorization only becomes "not yet valid" beyond that margin.
        let before = NOW - 120 - CLOCK_SKEW_TOLERANCE_SECS;
        match verify_authorization(&req, &auth, &sig, &domain, before) {
            Err(X402Error::NotYetValid { now, valid_after }) => {
                assert_eq!(now, before);
                assert_eq!(valid_after, auth.valid_after);
            }
            other => panic!("expected NotYetValid, got {other:?}"),
        }
    }

    #[test]
    fn verify_valid_after_clock_skew_margin_boundary() {
        let (req, auth, domain, sig) = valid_case();
        let valid_after: u64 = auth.valid_after.parse().expect("validAfter");

        // Exactly at the tolerance boundary is accepted.
        let at_margin = valid_after.saturating_sub(CLOCK_SKEW_TOLERANCE_SECS);
        assert_eq!(
            verify_authorization(&req, &auth, &sig, &domain, at_margin),
            Ok(())
        );
        // One second past the margin is rejected.
        let past_margin = valid_after
            .saturating_sub(CLOCK_SKEW_TOLERANCE_SECS)
            .saturating_sub(1);
        assert!(matches!(
            verify_authorization(&req, &auth, &sig, &domain, past_margin),
            Err(X402Error::NotYetValid { .. })
        ));
    }

    #[test]
    fn verify_window_endpoints_are_inclusive() {
        let (req, auth, domain, sig) = valid_case();
        let valid_after: u64 = auth.valid_after.parse().expect("validAfter");
        let valid_before: u64 = auth.valid_before.parse().expect("validBefore");
        assert_eq!(
            verify_authorization(&req, &auth, &sig, &domain, valid_after),
            Ok(()),
            "validAfter == now is allowed"
        );
        assert_eq!(
            verify_authorization(&req, &auth, &sig, &domain, valid_before),
            Ok(()),
            "validBefore == now is allowed"
        );
    }

    #[test]
    fn verify_bad_signature_v_value() {
        let (req, auth, domain, mut sig) = valid_case();
        sig[64] = 0;
        match verify_authorization(&req, &auth, &sig, &domain, NOW) {
            Err(X402Error::InvalidSignature(msg)) => assert!(msg.contains("v value"), "{msg}"),
            other => panic!("expected InvalidSignature, got {other:?}"),
        }
    }

    #[test]
    fn verify_tampered_signature() {
        let (req, auth, domain, sig) = valid_case();
        let mut tampered = sig;
        tampered[0] ^= 0x01;
        let result = verify_authorization(&req, &auth, &tampered, &domain, NOW);
        assert!(
            matches!(
                result,
                Err(X402Error::SignerMismatch { .. }) | Err(X402Error::InvalidSignature(_))
            ),
            "tampered signature must fail, got {result:?}"
        );
    }

    #[test]
    fn verify_signer_mismatch() {
        let (req, auth, domain, _) = valid_case();
        let sig = sign_with(&other_signing_key(), &domain, &auth);
        match verify_authorization(&req, &auth, &sig, &domain, NOW) {
            Err(X402Error::SignerMismatch {
                expected,
                recovered,
            }) => {
                assert_eq!(expected, signing_key_address_string());
                assert_eq!(recovered, other_signing_key_address_string());
                assert_ne!(expected, recovered);
            }
            other => panic!("expected SignerMismatch, got {other:?}"),
        }
    }

    #[test]
    fn verify_from_zero_address_rejected() {
        let (req, mut auth, domain, _) = valid_case();
        auth.from = "0x0000000000000000000000000000000000000000".into();
        let sig = sign_with(&signing_key(), &domain, &auth);
        assert!(matches!(
            verify_authorization(&req, &auth, &sig, &domain, NOW),
            Err(X402Error::ZeroAddress)
        ));
    }

    #[test]
    fn verify_asset_mismatch_with_domain() {
        let (req, auth, _domain, sig) = valid_case();
        let wrong_domain = DomainInfo::usdc_base(); // different verifyingContract + chain
        match verify_authorization(&req, &auth, &sig, &wrong_domain, NOW) {
            Err(X402Error::AssetMismatch { expected, actual }) => {
                assert_eq!(expected, USDC_BASE_SEPOLIA.to_lowercase());
                assert_eq!(actual, USDC_BASE.to_lowercase());
            }
            other => panic!("expected AssetMismatch, got {other:?}"),
        }
    }

    #[test]
    fn verify_network_mismatch_with_domain() {
        let mut req = base_sepolia_requirements();
        // Same asset/domain (Base USDC) but requirements claim Base Sepolia.
        req.asset = USDC_BASE.into();
        req.extra = Some(crate::types::Extra::new("USD Coin", "2"));
        req.network = "eip155:84532".into();
        let domain = DomainInfo::usdc_base();
        let auth = sample_authorization(NOW);
        let sig = sign_with(&signing_key(), &domain, &auth);
        match verify_authorization(&req, &auth, &sig, &domain, NOW) {
            Err(X402Error::NetworkMismatch {
                network,
                expected_chain,
                actual_chain,
            }) => {
                assert_eq!(network, "eip155:84532");
                assert_eq!(expected_chain, 84532);
                assert_eq!(actual_chain, 8453);
            }
            other => panic!("expected NetworkMismatch, got {other:?}"),
        }
    }

    #[test]
    fn verify_domain_extra_mismatch() {
        let (mut req, auth, domain, sig) = valid_case();
        req.extra = Some(crate::types::Extra::new("USD Coin", "2")); // domain is USDC
        assert!(matches!(
            verify_authorization(&req, &auth, &sig, &domain, NOW),
            Err(X402Error::InvalidDomain(msg)) if msg.contains("extra.name")
        ));

        let (mut req, auth, domain, sig) = valid_case();
        req.extra = Some(crate::types::Extra::new("USDC", "1"));
        assert!(matches!(
            verify_authorization(&req, &auth, &sig, &domain, NOW),
            Err(X402Error::InvalidDomain(msg)) if msg.contains("extra.version")
        ));
    }

    #[test]
    fn verify_invalid_nonce_length() {
        let (req, auth, domain, sig) = valid_case();
        let mut bad = auth;
        bad.nonce = format!("0x{}", "11".repeat(31));
        assert!(matches!(
            verify_authorization(&req, &bad, &sig, &domain, NOW),
            Err(X402Error::InvalidNonce(_))
        ));
    }

    #[test]
    fn verify_rejects_non_exact_scheme() {
        let (mut req, auth, domain, sig) = valid_case();
        req.scheme = "upto".into();
        assert!(matches!(
            verify_authorization(&req, &auth, &sig, &domain, NOW),
            Err(X402Error::UnsupportedScheme(scheme)) if scheme == "upto"
        ));
    }

    #[test]
    fn verify_rejects_unknown_network() {
        let (mut req, auth, domain, sig) = valid_case();
        req.network = "solana:mainnet".into();
        assert!(matches!(
            verify_authorization(&req, &auth, &sig, &domain, NOW),
            Err(X402Error::UnsupportedNetwork(_))
        ));
    }

    #[test]
    fn verify_rejects_malformed_amounts() {
        let (req, auth, domain, sig) = valid_case();
        let mut bad_auth = auth.clone();
        bad_auth.value = "not-a-number".into();
        assert!(matches!(
            verify_authorization(&req, &bad_auth, &sig, &domain, NOW),
            Err(X402Error::InvalidAmount(_))
        ));

        let mut bad_req = req.clone();
        bad_req.amount = "".into();
        assert!(matches!(
            verify_authorization(&bad_req, &auth, &sig, &domain, NOW),
            Err(X402Error::InvalidAmount(_))
        ));
    }

    #[test]
    fn verify_rejects_malformed_addresses() {
        let (req, auth, domain, sig) = valid_case();
        let mut bad_auth = auth.clone();
        bad_auth.from = "0x1234".into();
        assert!(matches!(
            verify_authorization(&req, &bad_auth, &sig, &domain, NOW),
            Err(X402Error::InvalidAddress(_))
        ));

        let (mut req, auth, domain, sig) = valid_case();
        req.pay_to = "nope".into();
        assert!(matches!(
            verify_authorization(&req, &auth, &sig, &domain, NOW),
            Err(X402Error::InvalidAddress(_))
        ));
    }

    #[test]
    fn verify_signature_from_spec_example_is_not_valid() {
        // The spec's illustrative signature is not a real signature over the
        // example authorization (note §7.1); verification must reject it.
        let req = base_sepolia_requirements();
        let domain = DomainInfo::from_requirements(&req).expect("domain");
        let auth = Authorization {
            from: "0x857b06519E91e3A54538791bDbb0E22373e36b66".into(),
            to: "0x209693Bc6afc0C5328bA36FaF03C514EF312287C".into(),
            value: "10000".into(),
            valid_after: "1740672089".into(),
            valid_before: "1740672154".into(),
            nonce: "0xf3746613c2d920b5fdabc0856f2aeb2d4f88ee6037b8cc5d04a71a4462f13480".into(),
        };
        // Any 65-byte value; use a well-formed but unrelated signature.
        let sig = sign_with(&signing_key(), &domain, &auth);
        assert!(matches!(
            verify_authorization(&req, &auth, &sig, &domain, 1_740_672_100),
            Err(X402Error::SignerMismatch { .. })
        ));
    }

    #[test]
    fn verify_tampered_value_without_resigning_fails() {
        let (req, mut auth, domain, sig) = valid_case();
        auth.value = "99999".into();
        let result = verify_authorization(&req, &auth, &sig, &domain, NOW);
        assert!(
            matches!(
                result,
                Err(X402Error::SignerMismatch { .. }) | Err(X402Error::InvalidSignature(_))
            ),
            "tampered authorization must not verify with old signature, got {result:?}"
        );
        // Sanity: the fixture's own address derivation still matches.
        assert_eq!(
            signing_key_address(&signing_key()),
            crate::sig::parse_address(&signing_key_address_string()).expect("addr")
        );
    }
}
