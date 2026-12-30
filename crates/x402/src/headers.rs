//! Header codecs for x402 v2 (`PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`,
//! `PAYMENT-RESPONSE`) and the v1 compatibility headers (`X-PAYMENT`,
//! `X-PAYMENT-RESPONSE`).
//!
//! All header values are standard padded base64 of UTF-8 JSON. The v1 402
//! challenge is a plain JSON body rather than a header; use
//! [`parse_payment_required_json`] for it. Every encoder keeps the encoded
//! value at or below [`MAX_HEADER_VALUE_BYTES`] (8,190 bytes, the aiohttp
//! header limit referenced by the spec).

use crypto_core::isolation::{decode_base64, encode_base64};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::X402Error;
use crate::types::{
    PaymentPayload, PaymentRequired, SettlementResponse, X402_VERSION, X402_VERSION_V1,
};

/// v2 402 challenge header (server → client).
pub const PAYMENT_REQUIRED_HEADER: &str = "PAYMENT-REQUIRED";
/// v2 payment submission header (client → server).
pub const PAYMENT_SIGNATURE_HEADER: &str = "PAYMENT-SIGNATURE";
/// v2 settlement result header (server → client).
pub const PAYMENT_RESPONSE_HEADER: &str = "PAYMENT-RESPONSE";
/// v1 payment submission header (client → server).
pub const X_PAYMENT_HEADER: &str = "X-PAYMENT";
/// v1 settlement result header (server → client).
pub const X_PAYMENT_RESPONSE_HEADER: &str = "X-PAYMENT-RESPONSE";

/// Maximum encoded header value size in bytes (8,190, per the HTTP transport).
pub const MAX_HEADER_VALUE_BYTES: usize = 8190;

/// Encode a v2 `PaymentRequired` into a `PAYMENT-REQUIRED` header value.
pub fn encode_payment_required(value: &PaymentRequired) -> Result<String, X402Error> {
    require_version(value.x402_version, X402_VERSION)?;
    encode_json(value)
}

/// Decode a `PAYMENT-REQUIRED` header value (must be v2).
pub fn decode_payment_required(header: &str) -> Result<PaymentRequired, X402Error> {
    let value: PaymentRequired = decode_json(header)?;
    require_version(value.x402_version, X402_VERSION)?;
    Ok(value)
}

/// Parse a plain JSON 402 body (v1 challenge or a v2 body copy).
///
/// Accepts `x402Version` 1 or 2; the serde reader rejects any other version.
pub fn parse_payment_required_json(json: &str) -> Result<PaymentRequired, X402Error> {
    serde_json::from_str(json).map_err(|e| X402Error::Json(e.to_string()))
}

/// Encode a v2 `PaymentPayload` into a `PAYMENT-SIGNATURE` header value.
pub fn encode_payment_signature(value: &PaymentPayload) -> Result<String, X402Error> {
    require_version(value.x402_version, X402_VERSION)?;
    encode_json(value)
}

/// Decode a `PAYMENT-SIGNATURE` header value (must be v2).
pub fn decode_payment_signature(header: &str) -> Result<PaymentPayload, X402Error> {
    let value: PaymentPayload = decode_json(header)?;
    require_version(value.x402_version, X402_VERSION)?;
    Ok(value)
}

/// Encode a `SettlementResponse` into a `PAYMENT-RESPONSE` header value.
pub fn encode_payment_response(value: &SettlementResponse) -> Result<String, X402Error> {
    encode_json(value)
}

/// Decode a `PAYMENT-RESPONSE` header value.
pub fn decode_payment_response(header: &str) -> Result<SettlementResponse, X402Error> {
    decode_json(header)
}

/// Encode a v1 `PaymentPayload` into an `X-PAYMENT` header value.
pub fn encode_legacy_payment(value: &PaymentPayload) -> Result<String, X402Error> {
    require_version(value.x402_version, X402_VERSION_V1)?;
    encode_json(value)
}

/// Decode a v1 `X-PAYMENT` header value (must be v1).
pub fn decode_legacy_payment(header: &str) -> Result<PaymentPayload, X402Error> {
    let value: PaymentPayload = decode_json(header)?;
    require_version(value.x402_version, X402_VERSION_V1)?;
    Ok(value)
}

/// Parse a plain JSON payment payload (either version).
pub fn parse_payment_payload_json(json: &str) -> Result<PaymentPayload, X402Error> {
    serde_json::from_str(json).map_err(|e| X402Error::Json(e.to_string()))
}

/// Encode a v1 settlement result into an `X-PAYMENT-RESPONSE` header value.
///
/// v1 and v2 settlement JSON share the same shape.
pub fn encode_legacy_payment_response(value: &SettlementResponse) -> Result<String, X402Error> {
    encode_payment_response(value)
}

/// Decode a v1 `X-PAYMENT-RESPONSE` header value.
pub fn decode_legacy_payment_response(header: &str) -> Result<SettlementResponse, X402Error> {
    decode_payment_response(header)
}

fn require_version(actual: u32, expected: u32) -> Result<(), X402Error> {
    if actual == expected {
        Ok(())
    } else {
        Err(X402Error::UnsupportedVersion(actual))
    }
}

fn encode_json<T: Serialize>(value: &T) -> Result<String, X402Error> {
    let json = serde_json::to_vec(value).map_err(|e| X402Error::Json(e.to_string()))?;
    let encoded = encode_base64(&json);
    if encoded.len() > MAX_HEADER_VALUE_BYTES {
        return Err(X402Error::HeaderTooLarge {
            len: encoded.len(),
            max: MAX_HEADER_VALUE_BYTES,
        });
    }
    Ok(encoded)
}

fn decode_json<T: DeserializeOwned>(header: &str) -> Result<T, X402Error> {
    let trimmed = header.trim();
    if trimmed.len() > MAX_HEADER_VALUE_BYTES {
        return Err(X402Error::HeaderTooLarge {
            len: trimmed.len(),
            max: MAX_HEADER_VALUE_BYTES,
        });
    }
    let bytes = decode_base64(trimmed).map_err(|e| X402Error::Base64(e.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|e| X402Error::Json(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{
        SAMPLE_PAY_TO, base_sepolia_requirements, sample_authorization, sample_exact_payload,
    };
    use crate::types::{ExactPayload, Extra, ResourceInfo};

    fn sample_required() -> PaymentRequired {
        PaymentRequired::new(vec![base_sepolia_requirements()])
            .with_error("PAYMENT-SIGNATURE header is required")
            .with_resource(ResourceInfo {
                url: "https://api.example.com/premium-data".into(),
                description: Some("Access to premium market data".into()),
                mime_type: Some("application/json".into()),
            })
    }

    fn sample_payload() -> PaymentPayload {
        PaymentPayload::v2(base_sepolia_requirements(), sample_exact_payload())
    }

    fn sample_response() -> SettlementResponse {
        SettlementResponse {
            success: true,
            transaction: "0x1111111111111111111111111111111111111111111111111111111111111111"
                .into(),
            network: "eip155:84532".into(),
            error_reason: None,
            error_message: None,
            payer: Some("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf".into()),
            amount: Some("10000".into()),
        }
    }

    #[test]
    fn header_name_constants() {
        assert_eq!(PAYMENT_REQUIRED_HEADER, "PAYMENT-REQUIRED");
        assert_eq!(PAYMENT_SIGNATURE_HEADER, "PAYMENT-SIGNATURE");
        assert_eq!(PAYMENT_RESPONSE_HEADER, "PAYMENT-RESPONSE");
        assert_eq!(X_PAYMENT_HEADER, "X-PAYMENT");
        assert_eq!(X_PAYMENT_RESPONSE_HEADER, "X-PAYMENT-RESPONSE");
        assert_eq!(MAX_HEADER_VALUE_BYTES, 8190);
    }

    #[test]
    fn payment_required_header_roundtrip() {
        let required = sample_required();
        let encoded = encode_payment_required(&required).expect("encode");
        assert!(!encoded.is_empty());
        assert!(encoded.len() <= MAX_HEADER_VALUE_BYTES);
        assert!(
            encoded
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='),
            "standard padded base64 alphabet"
        );
        let decoded = decode_payment_required(&encoded).expect("decode");
        assert_eq!(decoded, required);
        assert_eq!(decoded.x402_version, 2);

        // The decoded payload is plain base64 JSON with camelCase fields.
        let raw = decode_base64(&encoded).expect("raw base64");
        let value: serde_json::Value = serde_json::from_slice(&raw).expect("json");
        assert_eq!(value["x402Version"], 2);
        assert_eq!(value["accepts"][0]["payTo"], SAMPLE_PAY_TO);
    }

    #[test]
    fn payment_signature_header_roundtrip() {
        let payload = sample_payload();
        let encoded = encode_payment_signature(&payload).expect("encode");
        let decoded = decode_payment_signature(&encoded).expect("decode");
        assert_eq!(decoded, payload);
        assert_eq!(
            decoded.accepted.as_ref().map(|a| a.scheme.as_str()),
            Some("exact")
        );

        // Surrounding whitespace is tolerated on read.
        let padded = format!("  {encoded}\n");
        assert_eq!(decode_payment_signature(&padded).expect("trimmed"), payload);
    }

    #[test]
    fn payment_response_header_roundtrip() {
        let response = sample_response();
        let encoded = encode_payment_response(&response).expect("encode");
        let decoded = decode_payment_response(&encoded).expect("decode");
        assert_eq!(decoded, response);
        assert!(decoded.success);
        assert_eq!(decoded.amount.as_deref(), Some("10000"));
    }

    #[test]
    fn legacy_x_payment_roundtrip() {
        let legacy = PaymentPayload::v1("exact", "base-sepolia", sample_exact_payload());
        let encoded = encode_legacy_payment(&legacy).expect("encode");
        let decoded = decode_legacy_payment(&encoded).expect("decode");
        assert_eq!(decoded, legacy);
        assert_eq!(decoded.x402_version, 1);
        assert_eq!(decoded.scheme.as_deref(), Some("exact"));
        assert_eq!(decoded.network.as_deref(), Some("base-sepolia"));
        assert!(decoded.accepted.is_none());
    }

    #[test]
    fn legacy_x_payment_response_roundtrip() {
        let response = SettlementResponse {
            success: false,
            transaction: String::new(),
            network: "base-sepolia".into(),
            error_reason: Some("invalid_payload".into()),
            error_message: None,
            payer: None,
            amount: None,
        };
        let encoded = encode_legacy_payment_response(&response).expect("encode");
        let decoded = decode_legacy_payment_response(&encoded).expect("decode");
        assert_eq!(decoded, response);
    }

    #[test]
    fn decode_rejects_malformed_base64() {
        assert!(matches!(
            decode_payment_required("not base64!!!"),
            Err(X402Error::Base64(_))
        ));
        assert!(matches!(
            decode_payment_signature("@@@"),
            Err(X402Error::Base64(_))
        ));
        assert!(matches!(
            decode_legacy_payment("????"),
            Err(X402Error::Base64(_))
        ));
        assert!(matches!(
            decode_payment_response("a"),
            Err(X402Error::Base64(_))
        ));
    }

    #[test]
    fn decode_rejects_malformed_json() {
        let encoded = encode_base64(b"{not json");
        assert!(matches!(
            decode_payment_required(&encoded),
            Err(X402Error::Json(_))
        ));
        let wrong_shape = encode_base64(br#"{"x402Version": 2, "accepts": "nope"}"#);
        assert!(matches!(
            decode_payment_required(&wrong_shape),
            Err(X402Error::Json(_))
        ));
    }

    #[test]
    fn decode_v2_header_rejects_v1_payload_and_vice_versa() {
        let v1 = PaymentPayload::v1("exact", "base-sepolia", sample_exact_payload());
        let encoded_v1 = encode_legacy_payment(&v1).expect("encode v1");
        assert!(matches!(
            decode_payment_signature(&encoded_v1),
            Err(X402Error::UnsupportedVersion(1))
        ));

        let v2 = sample_payload();
        let encoded_v2 = encode_payment_signature(&v2).expect("encode v2");
        assert!(matches!(
            decode_legacy_payment(&encoded_v2),
            Err(X402Error::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn encoders_reject_wrong_version() {
        let mut required = sample_required();
        required.x402_version = 1;
        assert!(matches!(
            encode_payment_required(&required),
            Err(X402Error::UnsupportedVersion(1))
        ));

        let mut payload = sample_payload();
        payload.x402_version = 1;
        assert!(matches!(
            encode_payment_signature(&payload),
            Err(X402Error::UnsupportedVersion(1))
        ));

        let mut legacy = PaymentPayload::v1("exact", "base-sepolia", sample_exact_payload());
        legacy.x402_version = 2;
        assert!(matches!(
            encode_legacy_payment(&legacy),
            Err(X402Error::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn decode_v1_body_json_accepts_v1_and_v2() {
        let v1_body = r#"{
            "x402Version": 1,
            "error": "X-PAYMENT header is required",
            "accepts": [{
                "scheme": "exact",
                "network": "base-sepolia",
                "maxAmountRequired": "10000",
                "payTo": "0x209693Bc6afc0C5328bA36FaF03C514EF312287C",
                "maxTimeoutSeconds": 60,
                "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                "extra": { "name": "USDC", "version": "2" }
            }]
        }"#;
        let parsed = parse_payment_required_json(v1_body).expect("v1 body");
        assert_eq!(parsed.x402_version, 1);
        assert_eq!(parsed.accepts[0].amount, "10000");

        let v2_json = serde_json::to_string(&sample_required()).expect("v2 json");
        let parsed = parse_payment_required_json(&v2_json).expect("v2 body");
        assert_eq!(parsed.x402_version, 2);

        let payload_json = serde_json::to_string(&sample_payload()).expect("payload json");
        let parsed = parse_payment_payload_json(&payload_json).expect("payload");
        assert_eq!(parsed.x402_version, 2);
    }

    #[test]
    fn parse_rejects_bad_version_and_json() {
        assert!(matches!(
            parse_payment_required_json(r#"{"x402Version": 9, "accepts": []}"#),
            Err(X402Error::Json(_))
        ));
        assert!(matches!(
            parse_payment_required_json("{"),
            Err(X402Error::Json(_))
        ));
        assert!(matches!(
            parse_payment_payload_json("[]"),
            Err(X402Error::Json(_))
        ));
    }

    #[test]
    fn oversized_header_is_rejected() {
        let mut required = sample_required();
        required.accepts[0].description = Some("x".repeat(7000));
        match encode_payment_required(&required) {
            Err(X402Error::HeaderTooLarge { len, max }) => {
                assert!(len > 8190);
                assert_eq!(max, 8190);
            }
            other => panic!("expected HeaderTooLarge, got {other:?}"),
        }

        let huge = "A".repeat(8191);
        assert!(matches!(
            decode_payment_required(&huge),
            Err(X402Error::HeaderTooLarge { .. })
        ));
    }

    #[test]
    fn v1_extra_required_for_eip712_survives_roundtrip() {
        // v1 challenge entry uses legacy fields; after decoding, the extra
        // still exposes name/version for the EIP-712 domain.
        let mut req = base_sepolia_requirements();
        req.network = "base-sepolia".into();
        req.extra = Some(Extra::new("USDC", "2"));
        let required = PaymentRequired {
            x402_version: 1,
            error: Some("payment required".into()),
            accepts: vec![req],
            resource: None,
        };
        let json = serde_json::to_string(&required).expect("json");
        let parsed = parse_payment_required_json(&json).expect("parse");
        let extra = parsed.accepts[0].extra.as_ref().expect("extra");
        assert_eq!(extra.name.as_deref(), Some("USDC"));
        assert_eq!(extra.version.as_deref(), Some("2"));

        // ExactPayload survives too (signature hex + authorization fields).
        let payload = ExactPayload {
            signature: "0x".to_string() + &"ab".repeat(65),
            authorization: sample_authorization(1_740_672_100),
        };
        let v1 = PaymentPayload::v1("exact", "base-sepolia", payload.clone());
        let header = encode_legacy_payment(&v1).expect("encode");
        let decoded = decode_legacy_payment(&header).expect("decode");
        assert_eq!(decoded.payload, payload);
    }
}
