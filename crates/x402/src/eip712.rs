//! EIP-3009 / EIP-712 typed-data hashing for USDC on Base and Base Sepolia.
//!
//! Domain: `{ name, version, chainId, verifyingContract }` with
//! `EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)`.
//! Type: `TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)`.
//! Digest: `keccak256(0x1901 ‖ domainSeparator ‖ structHash)`.

use crate::error::X402Error;
use crate::sig::parse_address;
use crate::types::{Authorization, PaymentRequirements, chain_id_from_network};

/// `keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")`.
pub const EIP712_DOMAIN_TYPEHASH: [u8; 32] = [
    0x8b, 0x73, 0xc3, 0xc6, 0x9b, 0xb8, 0xfe, 0x3d, 0x51, 0x2e, 0xcc, 0x4c, 0xf7, 0x59, 0xcc, 0x79,
    0x23, 0x9f, 0x7b, 0x17, 0x9b, 0x0f, 0xfa, 0xca, 0xa9, 0xa7, 0x5d, 0x52, 0x2b, 0x39, 0x40, 0x0f,
];

/// `keccak256("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)")`.
pub const TRANSFER_WITH_AUTHORIZATION_TYPEHASH: [u8; 32] = [
    0x7c, 0x7c, 0x6c, 0xdb, 0x67, 0xa1, 0x87, 0x43, 0xf4, 0x9e, 0xc6, 0xfa, 0x9b, 0x35, 0xf5, 0x0d,
    0x52, 0xed, 0x05, 0xcb, 0xed, 0x4c, 0xc5, 0x92, 0xe1, 0x3b, 0x44, 0x50, 0x1c, 0x1a, 0x22, 0x67,
];

/// Chain id of Base mainnet.
pub const CHAIN_ID_BASE: u64 = 8453;
/// Chain id of Base Sepolia testnet.
pub const CHAIN_ID_BASE_SEPOLIA: u64 = 84532;

/// USDC contract on Base mainnet.
pub const USDC_BASE: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
/// USDC contract on Base Sepolia testnet.
pub const USDC_BASE_SEPOLIA: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";

/// EIP-712 `name` for USDC on Base mainnet.
pub const USDC_NAME_BASE: &str = "USD Coin";
/// EIP-712 `name` for USDC on Base Sepolia testnet.
pub const USDC_NAME_BASE_SEPOLIA: &str = "USDC";
/// EIP-712 `version` for USDC on both networks.
pub const USDC_VERSION: &str = "2";
/// USDC decimals on both networks.
pub const USDC_DECIMALS: u8 = 6;

/// EIP-712 domain parameters for an EIP-3009 token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainInfo {
    /// Token `name()`.
    pub name: String,
    /// Token `version()`.
    pub version: String,
    /// EVM chain id.
    pub chain_id: u64,
    /// Token contract address (`verifyingContract`).
    pub verifying_contract: [u8; 20],
}

impl DomainInfo {
    /// Build a domain from its raw parts.
    pub fn new(
        name: impl Into<String>,
        version: impl Into<String>,
        chain_id: u64,
        verifying_contract: [u8; 20],
    ) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            chain_id,
            verifying_contract,
        }
    }

    /// USDC on Base mainnet: `("USD Coin", "2", 8453, 0x8335…2913)`.
    pub fn usdc_base() -> Self {
        Self::new(
            USDC_NAME_BASE,
            USDC_VERSION,
            CHAIN_ID_BASE,
            parse_address(USDC_BASE).expect("static USDC Base address is valid"),
        )
    }

    /// USDC on Base Sepolia: `("USDC", "2", 84532, 0x036C…CF7e)`.
    pub fn usdc_base_sepolia() -> Self {
        Self::new(
            USDC_NAME_BASE_SEPOLIA,
            USDC_VERSION,
            CHAIN_ID_BASE_SEPOLIA,
            parse_address(USDC_BASE_SEPOLIA).expect("static USDC Base Sepolia address is valid"),
        )
    }

    /// Derive the EIP-712 domain from payment requirements.
    ///
    /// Requires a resolvable network, a valid `asset` address, and `extra.name`
    /// plus `extra.version` (EIP-3009 needs both to match the token's domain).
    pub fn from_requirements(requirements: &PaymentRequirements) -> Result<Self, X402Error> {
        let chain_id = chain_id_from_network(&requirements.network)
            .ok_or_else(|| X402Error::UnsupportedNetwork(requirements.network.clone()))?;
        let verifying_contract = parse_address(&requirements.asset)?;
        let extra = requirements.extra.as_ref().ok_or_else(|| {
            X402Error::InvalidDomain(
                "requirements.extra is missing (name and version required)".into(),
            )
        })?;
        let name = extra
            .name
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| X402Error::InvalidDomain("requirements.extra.name is missing".into()))?;
        let version = extra
            .version
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                X402Error::InvalidDomain("requirements.extra.version is missing".into())
            })?;
        Ok(Self::new(name, version, chain_id, verifying_contract))
    }
}

/// Compute the EIP-712 domain separator:
/// `keccak256(typehash ‖ keccak256(name) ‖ keccak256(version) ‖ chainId ‖ verifyingContract)`.
pub fn domain_separator(domain: &DomainInfo) -> [u8; 32] {
    let mut buf = Vec::with_capacity(5 * 32);
    buf.extend_from_slice(&EIP712_DOMAIN_TYPEHASH);
    buf.extend_from_slice(&crypto_core::keccak256(domain.name.as_bytes()));
    buf.extend_from_slice(&crypto_core::keccak256(domain.version.as_bytes()));
    buf.extend_from_slice(&u256_from_u64(domain.chain_id));
    buf.extend_from_slice(&address_to_word(&domain.verifying_contract));
    crypto_core::keccak256(&buf)
}

/// Compute the `TransferWithAuthorization` struct hash.
pub fn struct_hash(authorization: &Authorization) -> Result<[u8; 32], X402Error> {
    let from = parse_address(&authorization.from)?;
    let to = parse_address(&authorization.to)?;
    let value = parse_u256_decimal(&authorization.value)?;
    let valid_after = parse_u256_decimal(&authorization.valid_after)?;
    let valid_before = parse_u256_decimal(&authorization.valid_before)?;
    let nonce = parse_nonce_hex(&authorization.nonce)?;

    let mut buf = Vec::with_capacity(7 * 32);
    buf.extend_from_slice(&TRANSFER_WITH_AUTHORIZATION_TYPEHASH);
    buf.extend_from_slice(&address_to_word(&from));
    buf.extend_from_slice(&address_to_word(&to));
    buf.extend_from_slice(&value);
    buf.extend_from_slice(&valid_after);
    buf.extend_from_slice(&valid_before);
    buf.extend_from_slice(&nonce);
    Ok(crypto_core::keccak256(&buf))
}

/// EIP-712 digest of a `TransferWithAuthorization`:
/// `keccak256(0x1901 ‖ domainSeparator ‖ structHash)`.
pub fn authorization_digest(
    domain: &DomainInfo,
    authorization: &Authorization,
) -> Result<[u8; 32], X402Error> {
    let separator = domain_separator(domain);
    let hash = struct_hash(authorization)?;
    let mut buf = [0u8; 66];
    buf[0] = 0x19;
    buf[1] = 0x01;
    buf[2..34].copy_from_slice(&separator);
    buf[34..66].copy_from_slice(&hash);
    Ok(crypto_core::keccak256(&buf))
}

/// Alias for [`authorization_digest`], named after the EIP-3009 method.
pub fn transfer_with_authorization_digest(
    domain: &DomainInfo,
    authorization: &Authorization,
) -> Result<[u8; 32], X402Error> {
    authorization_digest(domain, authorization)
}

/// Parse a uint256 from strict decimal digits (1–78 digits, no sign/space).
pub fn parse_u256_decimal(input: &str) -> Result<[u8; 32], X402Error> {
    if input.is_empty() || input.len() > 78 || !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(X402Error::InvalidAmount(input.to_string()));
    }
    let mut out = [0u8; 32];
    for byte in input.bytes() {
        let digit = u16::from(byte - b'0');
        let mut carry = digit;
        for slot in out.iter_mut().rev() {
            let value = u16::from(*slot) * 10 + carry;
            *slot = (value & 0xff) as u8;
            carry = value >> 8;
        }
        if carry != 0 {
            return Err(X402Error::InvalidAmount(format!(
                "{input} does not fit in uint256"
            )));
        }
    }
    Ok(out)
}

/// Parse a uint256 from hex (optional `0x`, up to 64 digits), left-padded.
pub fn parse_u256_hex(input: &str) -> Result<[u8; 32], X402Error> {
    let hex_part = strip_hex_prefix(input);
    if hex_part.is_empty()
        || hex_part.len() > 64
        || !hex_part.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(X402Error::InvalidAmount(input.to_string()));
    }
    let padded = format!("{hex_part:0>64}");
    let mut out = [0u8; 32];
    hex::decode_to_slice(&padded, &mut out)
        .map_err(|_| X402Error::InvalidAmount(input.to_string()))?;
    Ok(out)
}

/// Format a uint256 as `0x`-prefixed hex, always 64 hex digits (padded).
pub fn u256_to_hex(value: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(value))
}

/// Convert a `u64` into a 32-byte big-endian word.
pub fn u256_from_u64(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
}

/// Parse a 32-byte nonce from hex (optional `0x`, exactly 64 hex digits).
pub fn parse_nonce_hex(input: &str) -> Result<[u8; 32], X402Error> {
    let hex_part = strip_hex_prefix(input);
    if hex_part.len() != 64 || !hex_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(X402Error::InvalidNonce(input.to_string()));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut out)
        .map_err(|_| X402Error::InvalidNonce(input.to_string()))?;
    Ok(out)
}

fn address_to_word(address: &[u8; 20]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..].copy_from_slice(address);
    out
}

fn strip_hex_prefix(input: &str) -> &str {
    input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig::{format_address, signing_key_address};
    use crate::test_util::{base_sepolia_requirements, signing_key};

    fn hex32(value: [u8; 32]) -> String {
        format!("0x{}", hex::encode(value))
    }

    /// The authorization from the x402 v2 spec example (note §2.1/§7.1).
    fn spec_example_authorization() -> Authorization {
        Authorization {
            from: "0x857b06519E91e3A54538791bDbb0E22373e36b66".into(),
            to: "0x209693Bc6afc0C5328bA36FaF03C514EF312287C".into(),
            value: "10000".into(),
            valid_after: "1740672089".into(),
            valid_before: "1740672154".into(),
            nonce: "0xf3746613c2d920b5fdabc0856f2aeb2d4f88ee6037b8cc5d04a71a4462f13480".into(),
        }
    }

    #[test]
    fn typehash_kat_matches_keccak_strings() {
        assert_eq!(
            hex32(crypto_core::keccak256(
                b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
            )),
            hex32(EIP712_DOMAIN_TYPEHASH)
        );
        assert_eq!(
            hex32(EIP712_DOMAIN_TYPEHASH),
            "0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f"
        );
        assert_eq!(
            hex32(crypto_core::keccak256(
                b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
            )),
            hex32(TRANSFER_WITH_AUTHORIZATION_TYPEHASH)
        );
        assert_eq!(
            hex32(TRANSFER_WITH_AUTHORIZATION_TYPEHASH),
            "0x7c7c6cdb67a18743f49ec6fa9b35f50d52ed05cbed4cc592e13b44501c1a2267"
        );
    }

    #[test]
    fn domain_separator_usdc_base_kat() {
        let domain = DomainInfo::usdc_base();
        assert_eq!(
            hex32(domain_separator(&domain)),
            "0x02fa7265e7c5d81118673727957699e4d68f74cd74b7db77da710fe8a2c7834f"
        );
    }

    #[test]
    fn domain_separator_usdc_base_sepolia_kat() {
        let domain = DomainInfo::usdc_base_sepolia();
        assert_eq!(
            hex32(domain_separator(&domain)),
            "0x71f17a3b2ff373b803d70a5a07c046c1a2bc8e89c09ef722fcb047abe94c9818"
        );
    }

    #[test]
    fn digest_kat_base_sepolia() {
        let digest = authorization_digest(
            &DomainInfo::usdc_base_sepolia(),
            &spec_example_authorization(),
        )
        .expect("digest");
        assert_eq!(
            hex32(digest),
            "0xf256992871671abcb27ff92885a7afa46218724e5fc0bac35d050115aa1d22e6"
        );
        let via_alias = transfer_with_authorization_digest(
            &DomainInfo::usdc_base_sepolia(),
            &spec_example_authorization(),
        )
        .expect("digest");
        assert_eq!(via_alias, digest);
    }

    #[test]
    fn digest_kat_base_mainnet() {
        let digest = authorization_digest(&DomainInfo::usdc_base(), &spec_example_authorization())
            .expect("digest");
        assert_eq!(
            hex32(digest),
            "0x444525a9689ec738b55da4d54465ff77ab6928e5ea97a13f4037262ba070684a"
        );
    }

    #[test]
    fn digest_changes_when_any_signed_field_or_domain_changes() {
        let domain = DomainInfo::usdc_base_sepolia();
        let base = authorization_digest(&domain, &spec_example_authorization()).expect("digest");

        let mutations: Vec<Authorization> = vec![
            {
                let mut a = spec_example_authorization();
                a.from = "0x857b06519e91e3a54538791bddb0e22373e36b67".into();
                a
            },
            {
                let mut a = spec_example_authorization();
                a.to = "0x209693bc6afc0c5328ba36faf03c514ef312287d".into();
                a
            },
            {
                let mut a = spec_example_authorization();
                a.value = "10001".into();
                a
            },
            {
                let mut a = spec_example_authorization();
                a.valid_after = "1740672090".into();
                a
            },
            {
                let mut a = spec_example_authorization();
                a.valid_before = "1740672155".into();
                a
            },
            {
                let mut a = spec_example_authorization();
                a.nonce =
                    "0xf3746613c2d920b5fdabc0856f2aeb2d4f88ee6037b8cc5d04a71a4462f13481".into();
                a
            },
        ];
        for mutated in mutations {
            let digest = authorization_digest(&domain, &mutated).expect("digest");
            assert_ne!(digest, base, "mutation must change the digest: {mutated:?}");
        }

        let other_domain = DomainInfo::usdc_base();
        let digest =
            authorization_digest(&other_domain, &spec_example_authorization()).expect("digest");
        assert_ne!(digest, base, "domain change must change the digest");
    }

    #[test]
    fn digest_is_case_insensitive_for_addresses() {
        let domain = DomainInfo::usdc_base_sepolia();
        let lower = Authorization {
            from: "0x857b06519e91e3a54538791bdbb0e22373e36b66".into(),
            to: "0x209693bc6afc0c5328ba36faf03c514ef312287c".into(),
            ..spec_example_authorization()
        };
        assert_eq!(
            authorization_digest(&domain, &lower).expect("lower"),
            authorization_digest(&domain, &spec_example_authorization()).expect("mixed")
        );
    }

    #[test]
    fn from_requirements_builds_known_domains() {
        let req = base_sepolia_requirements();
        let domain = DomainInfo::from_requirements(&req).expect("domain");
        assert_eq!(domain, DomainInfo::usdc_base_sepolia());
        assert_eq!(domain.name, "USDC");
        assert_eq!(domain.version, "2");
        assert_eq!(domain.chain_id, 84532);
        assert_eq!(
            format_address(&domain.verifying_contract),
            USDC_BASE_SEPOLIA.to_lowercase()
        );

        let mut legacy = req.clone();
        legacy.network = "base".into();
        legacy.asset = USDC_BASE.into();
        legacy.extra = Some(crate::types::Extra::new("USD Coin", "2"));
        assert_eq!(
            DomainInfo::from_requirements(&legacy).expect("legacy domain"),
            DomainInfo::usdc_base()
        );
    }

    #[test]
    fn from_requirements_rejects_missing_extra_fields() {
        let mut req = base_sepolia_requirements();
        req.extra = None;
        assert!(matches!(
            DomainInfo::from_requirements(&req),
            Err(X402Error::InvalidDomain(_))
        ));

        req.extra = Some(crate::types::Extra::new("USDC", "2"));
        req.extra.as_mut().expect("extra").name = None;
        assert!(matches!(
            DomainInfo::from_requirements(&req),
            Err(X402Error::InvalidDomain(msg)) if msg.contains("name")
        ));

        req.extra = Some(crate::types::Extra::new("USDC", "2"));
        req.extra.as_mut().expect("extra").version = None;
        assert!(matches!(
            DomainInfo::from_requirements(&req),
            Err(X402Error::InvalidDomain(msg)) if msg.contains("version")
        ));

        let mut bad_network = base_sepolia_requirements();
        bad_network.network = "solana:mainnet".into();
        assert!(matches!(
            DomainInfo::from_requirements(&bad_network),
            Err(X402Error::UnsupportedNetwork(_))
        ));

        let mut bad_asset = base_sepolia_requirements();
        bad_asset.asset = "0x1234".into();
        assert!(matches!(
            DomainInfo::from_requirements(&bad_asset),
            Err(X402Error::InvalidAddress(_))
        ));
    }

    #[test]
    fn parse_u256_decimal_accepts_bounds_and_rejects_garbage() {
        assert_eq!(parse_u256_decimal("0").expect("0"), [0u8; 32]);
        assert_eq!(parse_u256_decimal("1").expect("1"), u256_from_u64(1));
        assert_eq!(
            parse_u256_decimal("18446744073709551615").expect("u64 max"),
            {
                let mut w = [0u8; 32];
                w[24..].copy_from_slice(&u64::MAX.to_be_bytes());
                w
            }
        );
        assert_eq!(
            parse_u256_decimal("10000").expect("10000"),
            u256_from_u64(10_000)
        );
        // 2^256 - 1
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(parse_u256_decimal(max).expect("u256 max"), [0xff; 32]);
        // 2^256 (overflow)
        let overflow =
            "115792089237316195423570985008687907853269984665640564039457584007913129639936";
        assert!(matches!(
            parse_u256_decimal(overflow),
            Err(X402Error::InvalidAmount(_))
        ));
        for bad in ["", "-1", "+1", " 1", "1 ", "0x10", "1.5", "abc", "1e5"] {
            assert!(
                matches!(parse_u256_decimal(bad), Err(X402Error::InvalidAmount(_))),
                "expected InvalidAmount for {bad:?}"
            );
        }
    }

    #[test]
    fn u256_hex_parses_and_pads_to_64_digits() {
        let value = parse_u256_hex("0x10").expect("hex");
        assert_eq!(
            u256_to_hex(&value),
            "0x0000000000000000000000000000000000000000000000000000000000000010"
        );
        assert_eq!(u256_to_hex(&[0u8; 32]), format!("0x{}", "0".repeat(64)));
        assert_eq!(
            parse_u256_hex(&u256_to_hex(&[0xab; 32])).expect("roundtrip"),
            [0xab; 32]
        );
        assert_eq!(parse_u256_hex("10").expect("bare hex"), value);
        assert!(matches!(
            parse_u256_hex("0x"),
            Err(X402Error::InvalidAmount(_))
        ));
        let too_wide = format!("0x{}", "f".repeat(65));
        assert!(matches!(
            parse_u256_hex(&too_wide),
            Err(X402Error::InvalidAmount(_))
        ));
        assert!(matches!(
            parse_u256_hex("0xzz"),
            Err(X402Error::InvalidAmount(_))
        ));
    }

    #[test]
    fn parse_nonce_requires_exactly_32_bytes() {
        let nonce = "0xf3746613c2d920b5fdabc0856f2aeb2d4f88ee6037b8cc5d04a71a4462f13480";
        assert_eq!(parse_nonce_hex(nonce).expect("nonce").len(), 32);
        assert_eq!(parse_nonce_hex(&nonce[2..]).expect("bare nonce").len(), 32);
        // 31 bytes, 33 bytes, non-hex, empty
        let short = format!("0x{}", "11".repeat(31));
        let long = format!("0x{}", "11".repeat(33));
        for bad in [short.as_str(), long.as_str(), "0xzz", "", "0x"] {
            assert!(
                matches!(parse_nonce_hex(bad), Err(X402Error::InvalidNonce(_))),
                "expected InvalidNonce for {bad:?}"
            );
        }
    }

    #[test]
    fn struct_hash_rejects_malformed_authorization_fields() {
        let mut auth = spec_example_authorization();
        auth.from = "0xbad".into();
        assert!(matches!(
            struct_hash(&auth),
            Err(X402Error::InvalidAddress(_))
        ));

        let mut auth = spec_example_authorization();
        auth.value = "1.0".into();
        assert!(matches!(
            struct_hash(&auth),
            Err(X402Error::InvalidAmount(_))
        ));

        let mut auth = spec_example_authorization();
        auth.nonce = "0x1234".into();
        assert!(matches!(
            struct_hash(&auth),
            Err(X402Error::InvalidNonce(_))
        ));
    }

    #[test]
    fn signing_key_fixture_signs_the_digest_vector() {
        // Integration of test fixture + eip712 digest: the digest is 32 bytes
        // and signing/recovery round-trips the fixture's own address.
        let domain = DomainInfo::usdc_base_sepolia();
        let mut auth = spec_example_authorization();
        auth.from = format_address(&signing_key_address(&signing_key()));
        let digest = authorization_digest(&domain, &auth).expect("digest");
        let sig = crate::sig::sign_digest_bytes(&signing_key(), &digest).expect("sign");
        let recovered = crate::sig::recover_address(&digest, &sig).expect("recover");
        assert_eq!(recovered, signing_key_address(&signing_key()));

        let sig_from_hex = crate::sig::signature_from_hex(
            &crate::sig::sign_digest(&signing_key(), &digest).expect("sign hex"),
        )
        .expect("hex parse");
        assert_eq!(sig_from_hex, sig);
    }
}
