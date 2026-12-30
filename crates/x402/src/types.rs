//! Wire types for the x402 protocol (v2 canonical, v1 readable).
//!
//! v2 is the canonical output format: `x402Version: 2`, CAIP-2 network ids
//! (`eip155:8453`, `eip155:84532`), `amount` instead of `maxAmountRequired`,
//! and the chosen requirements in `PaymentPayload.accepted`. The readers also
//! accept v1 shapes (legacy network names, `maxAmountRequired`, flat
//! `PaymentPayload` with top-level `scheme`/`network`, string `resource`) so
//! legacy challenges and `X-PAYMENT` headers decode into the same types.
//!
//! All uint256-valued fields (`amount`, `value`, `validAfter`, `validBefore`,
//! `transaction` amounts) stay decimal strings on the wire, exactly as the
//! spec requires; validation and conversion live in [`crate::eip712`].

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// Protocol version emitted by this crate.
pub const X402_VERSION: u32 = 2;
/// Legacy protocol version accepted by the readers.
pub const X402_VERSION_V1: u32 = 1;

/// CAIP-2 network id for Base mainnet.
pub const NETWORK_BASE: &str = "eip155:8453";
/// CAIP-2 network id for Base Sepolia testnet.
pub const NETWORK_BASE_SEPOLIA: &str = "eip155:84532";
/// Legacy v1 network name for Base mainnet.
pub const NETWORK_BASE_V1: &str = "base";
/// Legacy v1 network name for Base Sepolia testnet.
pub const NETWORK_BASE_SEPOLIA_V1: &str = "base-sepolia";

/// Resolve a v2 CAIP-2 id or a v1 legacy name to a chain id.
///
/// Known Base networks are mapped explicitly; other `eip155:<id>` strings are
/// parsed generically. Returns `None` for unknown names or malformed ids.
pub fn chain_id_from_network(network: &str) -> Option<u64> {
    match network {
        NETWORK_BASE | NETWORK_BASE_V1 => Some(8453),
        NETWORK_BASE_SEPOLIA | NETWORK_BASE_SEPOLIA_V1 => Some(84532),
        other => other
            .strip_prefix("eip155:")
            .and_then(|id| id.parse::<u64>().ok()),
    }
}

/// Canonical CAIP-2 id for a known chain id.
pub fn caip2_for_chain_id(chain_id: u64) -> Option<&'static str> {
    match chain_id {
        8453 => Some(NETWORK_BASE),
        84532 => Some(NETWORK_BASE_SEPOLIA),
        _ => None,
    }
}

/// v2 `resource` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceInfo {
    /// Resource URL.
    pub url: String,
    /// Human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// MIME type of the resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// Scheme-specific extras attached to a [`PaymentRequirements`] entry.
///
/// For EIP-3009 the `name` and `version` keys are required and mirror the
/// token's EIP-712 domain. Any other keys (for example the protocol-reserved
/// `assetTransferMethod` / `paymentFlow`) are preserved verbatim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Extra {
    /// Token `name()` used in the EIP-712 domain, e.g. `USD Coin` or `USDC`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Token `version()` used in the EIP-712 domain, e.g. `"2"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Any additional scheme/protocol keys, preserved on round-trip.
    #[serde(flatten)]
    pub fields: serde_json::Map<String, Value>,
}

impl Extra {
    /// Build an extra object from the EIP-712 `name` and `version`.
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            version: Some(version.into()),
            fields: serde_json::Map::new(),
        }
    }
}

/// One payable option inside `PaymentRequired.accepts` (v2) or the v1 body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequirements {
    /// Payment scheme, e.g. `exact`.
    pub scheme: String,
    /// Network: CAIP-2 in v2, legacy name in v1.
    pub network: String,
    /// Token contract address.
    pub asset: String,
    /// Atomic token units as a decimal string (v2 `amount`, v1 `maxAmountRequired`).
    #[serde(alias = "maxAmountRequired", alias = "max_amount_required")]
    pub amount: String,
    /// Recipient address.
    #[serde(alias = "pay_to")]
    pub pay_to: String,
    /// Maximum time the authorization stays valid, in seconds.
    #[serde(alias = "max_timeout_seconds")]
    pub max_timeout_seconds: u64,
    /// Resource URL (v1 shape; v2 carries this in [`PaymentRequired::resource`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Human-readable description (v1 shape).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// MIME type of the resource (v1 shape).
    #[serde(default, alias = "mime_type", skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Scheme-specific extras (`name`/`version` for EIP-3009).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Extra>,
}

impl PaymentRequirements {
    /// Construct v2 `exact` requirements with no optional v1 fields.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: impl Into<String>,
        asset: impl Into<String>,
        amount: impl Into<String>,
        pay_to: impl Into<String>,
        max_timeout_seconds: u64,
        extra: Option<Extra>,
    ) -> Self {
        Self {
            scheme: "exact".to_string(),
            network: network.into(),
            asset: asset.into(),
            amount: amount.into(),
            pay_to: pay_to.into(),
            max_timeout_seconds,
            resource: None,
            description: None,
            mime_type: None,
            extra,
        }
    }
}

/// The 402 challenge: `PAYMENT-REQUIRED` header (v2) or v1 JSON body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequired {
    /// Protocol version (1 or 2 on read; 2 on canonical write).
    #[serde(deserialize_with = "deserialize_x402_version")]
    pub x402_version: u32,
    /// Optional human-readable reason payment is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The acceptable payment options.
    pub accepts: Vec<PaymentRequirements>,
    /// Resource being paid for. v2 uses an object; a plain URL string (v1) is
    /// accepted on read and wrapped into [`ResourceInfo`].
    #[serde(
        default,
        deserialize_with = "deserialize_optional_resource",
        skip_serializing_if = "Option::is_none"
    )]
    pub resource: Option<ResourceInfo>,
}

impl PaymentRequired {
    /// Build a v2 challenge with no error/resource yet set.
    pub fn new(accepts: Vec<PaymentRequirements>) -> Self {
        Self {
            x402_version: X402_VERSION,
            error: None,
            accepts,
            resource: None,
        }
    }

    /// Attach a human-readable error reason.
    #[must_use]
    pub fn with_error(mut self, error: impl Into<String>) -> Self {
        self.error = Some(error.into());
        self
    }

    /// Attach resource metadata.
    #[must_use]
    pub fn with_resource(mut self, resource: ResourceInfo) -> Self {
        self.resource = Some(resource);
        self
    }
}

/// The EIP-3009 exact-scheme payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExactPayload {
    /// 65-byte `r ‖ s ‖ v` signature as `0x`-prefixed hex (`v` is 27 or 28).
    pub signature: String,
    /// The EIP-3009 authorization that was signed.
    pub authorization: Authorization,
}

/// EIP-3009 `TransferWithAuthorization` fields.
///
/// `value`, `validAfter`, and `validBefore` are uint256 decimal strings and
/// `nonce` is a 32-byte hex string, per the x402 wire format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Authorization {
    /// Payer address (the signer).
    pub from: String,
    /// Recipient address (must equal `payTo`).
    pub to: String,
    /// Amount in atomic token units, decimal string.
    pub value: String,
    /// Unix seconds before which the authorization is invalid, decimal string.
    #[serde(alias = "valid_after")]
    pub valid_after: String,
    /// Unix seconds after which the authorization is invalid, decimal string.
    #[serde(alias = "valid_before")]
    pub valid_before: String,
    /// 32-byte random nonce, hex.
    pub nonce: String,
}

/// The client's payment submission: `PAYMENT-SIGNATURE` header value (v2) or
/// `X-PAYMENT` header value (v1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentPayload {
    /// Protocol version (1 or 2 on read).
    #[serde(deserialize_with = "deserialize_x402_version")]
    pub x402_version: u32,
    /// v1 only: scheme at the top level. v2 carries it in `accepted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// v1 only: network at the top level. v2 carries it in `accepted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Optional resource metadata.
    #[serde(
        default,
        deserialize_with = "deserialize_optional_resource",
        skip_serializing_if = "Option::is_none"
    )]
    pub resource: Option<ResourceInfo>,
    /// v2 only: the chosen requirements object, verbatim from the challenge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<PaymentRequirements>,
    /// Scheme payload (signature + authorization).
    pub payload: ExactPayload,
}

impl PaymentPayload {
    /// Build a canonical v2 payload carrying the chosen requirements.
    pub fn v2(accepted: PaymentRequirements, payload: ExactPayload) -> Self {
        Self {
            x402_version: X402_VERSION,
            scheme: None,
            network: None,
            resource: None,
            accepted: Some(accepted),
            payload,
        }
    }

    /// Build a legacy v1 flat payload.
    pub fn v1(
        scheme: impl Into<String>,
        network: impl Into<String>,
        payload: ExactPayload,
    ) -> Self {
        Self {
            x402_version: X402_VERSION_V1,
            scheme: Some(scheme.into()),
            network: Some(network.into()),
            resource: None,
            accepted: None,
            payload,
        }
    }

    /// The effective scheme: `accepted.scheme` for v2, top-level for v1.
    pub fn effective_scheme(&self) -> Option<&str> {
        self.accepted
            .as_ref()
            .map(|a| a.scheme.as_str())
            .or(self.scheme.as_deref())
    }

    /// The effective network: `accepted.network` for v2, top-level for v1.
    pub fn effective_network(&self) -> Option<&str> {
        self.accepted
            .as_ref()
            .map(|a| a.network.as_str())
            .or(self.network.as_deref())
    }
}

/// Settlement result carried in `PAYMENT-RESPONSE` / `X-PAYMENT-RESPONSE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettlementResponse {
    /// Whether settlement succeeded.
    pub success: bool,
    /// Transaction hash (`""` when nothing was broadcast).
    pub transaction: String,
    /// Network the settlement happened on.
    pub network: String,
    /// Machine-readable failure reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_reason: Option<String>,
    /// Human-readable failure message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Payer address, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
    /// Settled amount, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
}

/// Validate `x402Version` on read: only 1 and 2 are understood.
fn deserialize_x402_version<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    let version = u32::deserialize(deserializer)?;
    match version {
        X402_VERSION_V1 | X402_VERSION => Ok(version),
        other => Err(serde::de::Error::custom(format!(
            "unsupported x402Version {other} (expected 1 or 2)"
        ))),
    }
}

/// Accept `resource` as either a v2 object or a v1 bare URL string.
#[derive(Deserialize)]
#[serde(untagged)]
enum ResourceRepr {
    Info(ResourceInfo),
    Url(String),
}

fn deserialize_optional_resource<'de, D>(deserializer: D) -> Result<Option<ResourceInfo>, D::Error>
where
    D: Deserializer<'de>,
{
    let repr = Option::<ResourceRepr>::deserialize(deserializer)?;
    Ok(repr.map(|r| match r {
        ResourceRepr::Info(info) => info,
        ResourceRepr::Url(url) => ResourceInfo {
            url,
            description: None,
            mime_type: None,
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{base_sepolia_requirements, sample_exact_payload};

    #[test]
    fn payment_required_v2_serde_roundtrip() {
        let required = sample_v2_required();
        let json = serde_json::to_string(&required).expect("serialize");
        let value: Value = serde_json::from_str(&json).expect("parse");
        assert_eq!(value["x402Version"], 2);
        assert_eq!(
            value["resource"]["mimeType"], "application/json",
            "v2 resource uses camelCase"
        );
        assert_eq!(value["accepts"][0]["amount"], "10000");
        assert_eq!(
            value["accepts"][0]["maxTimeoutSeconds"], 60,
            "timeout stays a JSON number"
        );
        assert_eq!(value["accepts"][0]["payTo"], sample_pay_to());
        assert_eq!(value["accepts"][0]["extra"]["name"], "USDC");
        assert_eq!(value["accepts"][0]["extra"]["version"], "2");
        let back: PaymentRequired = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(required, back);
    }

    #[test]
    fn payment_required_v1_body_parses_with_aliases() {
        let body = r#"{
            "x402Version": 1,
            "error": "X-PAYMENT header is required",
            "accepts": [{
                "scheme": "exact",
                "network": "base-sepolia",
                "maxAmountRequired": "10000",
                "resource": "https://api.example.com/premium-data",
                "description": "Access to premium market data",
                "mimeType": "application/json",
                "outputSchema": null,
                "payTo": "0x209693Bc6afc0C5328bA36FaF03C514EF312287C",
                "maxTimeoutSeconds": 60,
                "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                "extra": { "name": "USDC", "version": "2" }
            }]
        }"#;
        let parsed: PaymentRequired = serde_json::from_str(body).expect("v1 body parses");
        assert_eq!(parsed.x402_version, 1);
        assert_eq!(parsed.accepts.len(), 1);
        let req = &parsed.accepts[0];
        assert_eq!(req.amount, "10000", "maxAmountRequired aliases amount");
        assert_eq!(req.network, "base-sepolia");
        assert_eq!(req.pay_to, sample_pay_to());
        assert_eq!(req.max_timeout_seconds, 60);
        assert_eq!(
            req.resource.as_deref(),
            Some("https://api.example.com/premium-data")
        );
        assert_eq!(req.mime_type.as_deref(), Some("application/json"));
        assert_eq!(
            chain_id_from_network(&req.network),
            Some(84532),
            "legacy network name resolves"
        );
    }

    #[test]
    fn payment_required_resource_accepts_string_or_object() {
        let string_form = r#"{
            "x402Version": 2,
            "accepts": [],
            "resource": "https://api.example.com/data"
        }"#;
        let parsed: PaymentRequired = serde_json::from_str(string_form).expect("string resource");
        let resource = parsed.resource.expect("resource present");
        assert_eq!(resource.url, "https://api.example.com/data");
        assert!(resource.description.is_none());

        let object_form = r#"{
            "x402Version": 2,
            "accepts": [],
            "resource": {
                "url": "https://api.example.com/data",
                "description": "premium",
                "mimeType": "application/json"
            }
        }"#;
        let parsed: PaymentRequired = serde_json::from_str(object_form).expect("object resource");
        let resource = parsed.resource.expect("resource present");
        assert_eq!(resource.description.as_deref(), Some("premium"));
        assert_eq!(resource.mime_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn payment_payload_v2_roundtrip() {
        let payload = PaymentPayload::v2(base_sepolia_requirements(), sample_exact_payload());
        let json = serde_json::to_string(&payload).expect("serialize");
        let value: Value = serde_json::from_str(&json).expect("parse");
        assert_eq!(value["x402Version"], 2);
        assert!(
            value.get("scheme").is_none(),
            "v2 payload has no top-level scheme"
        );
        assert!(
            value.get("network").is_none(),
            "v2 payload has no top-level network"
        );
        assert_eq!(value["accepted"]["network"], NETWORK_BASE_SEPOLIA);
        assert_eq!(value["accepted"]["amount"], "10000");
        let auth = &value["payload"]["authorization"];
        assert_eq!(auth["value"], "10000", "uint values stay strings");
        assert_eq!(auth["validAfter"], "1740672000");
        assert_eq!(auth["validBefore"], "1740672154");
        assert_eq!(auth["nonce"], sample_nonce());
        let back: PaymentPayload = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(payload, back);
    }

    #[test]
    fn payment_payload_v1_flat_parses() {
        let wire = r#"{
            "x402Version": 1,
            "scheme": "exact",
            "network": "base-sepolia",
            "payload": {
                "signature": "0x00",
                "authorization": {
                    "from": "0x857b06519E91e3A54538791bDbb0E22373e36b66",
                    "to": "0x209693Bc6afc0C5328bA36FaF03C514EF312287C",
                    "value": "10000",
                    "validAfter": "1740672089",
                    "validBefore": "1740672154",
                    "nonce": "0xf3746613c2d920b5fdabc0856f2aeb2d4f88ee6037b8cc5d04a71a4462f13480"
                }
            }
        }"#;
        let parsed: PaymentPayload = serde_json::from_str(wire).expect("v1 payload parses");
        assert_eq!(parsed.x402_version, 1);
        assert!(parsed.accepted.is_none());
        assert_eq!(parsed.effective_scheme(), Some("exact"));
        assert_eq!(parsed.effective_network(), Some("base-sepolia"));
        assert_eq!(
            parsed.payload.authorization.from,
            "0x857b06519E91e3A54538791bDbb0E22373e36b66"
        );
    }

    #[test]
    fn rejects_unknown_x402_version_on_read() {
        let body = r#"{"x402Version": 3, "accepts": []}"#;
        let err = serde_json::from_str::<PaymentRequired>(body).expect_err("must reject v3");
        assert!(
            err.to_string().contains("unsupported x402Version 3"),
            "{err}"
        );

        let payload = r#"{
            "x402Version": 0,
            "payload": {"signature": "0x00", "authorization": {
                "from": "0x0", "to": "0x0", "value": "0",
                "validAfter": "0", "validBefore": "0", "nonce": "0x0"
            }}
        }"#;
        let err = serde_json::from_str::<PaymentPayload>(payload).expect_err("must reject v0");
        assert!(
            err.to_string().contains("unsupported x402Version 0"),
            "{err}"
        );
    }

    #[test]
    fn extra_preserves_unknown_keys() {
        let json = r#"{"name": "USDC", "version": "2", "assetTransferMethod": "eip3009", "paymentFlow": "authorization"}"#;
        let extra: Extra = serde_json::from_str(json).expect("extra parses");
        assert_eq!(extra.name.as_deref(), Some("USDC"));
        assert_eq!(extra.version.as_deref(), Some("2"));
        assert_eq!(
            extra
                .fields
                .get("assetTransferMethod")
                .and_then(Value::as_str),
            Some("eip3009")
        );
        let back = serde_json::to_value(&extra).expect("serialize");
        assert_eq!(back["paymentFlow"], "authorization");
        assert_eq!(back["name"], "USDC");
    }

    #[test]
    fn settlement_response_roundtrip_and_optional_fields() {
        let ok = SettlementResponse {
            success: true,
            transaction: "0xabc".into(),
            network: NETWORK_BASE_SEPOLIA.into(),
            error_reason: None,
            error_message: None,
            payer: Some("0x857b06519E91e3A54538791bDbb0E22373e36b66".into()),
            amount: Some("10000".into()),
        };
        let json = serde_json::to_string(&ok).expect("serialize");
        let value: Value = serde_json::from_str(&json).expect("parse");
        assert_eq!(value["success"], true);
        assert_eq!(value["network"], "eip155:84532");
        assert_eq!(value["payer"], "0x857b06519E91e3A54538791bDbb0E22373e36b66");
        assert!(value.get("errorReason").is_none());
        let back: SettlementResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(ok, back);

        let fail: SettlementResponse = serde_json::from_str(
            r#"{"success":false,"transaction":"","network":"base-sepolia","errorReason":"invalid_network"}"#,
        )
        .expect("failure response parses");
        assert!(!fail.success);
        assert_eq!(fail.error_reason.as_deref(), Some("invalid_network"));
        assert!(fail.error_message.is_none());
    }

    #[test]
    fn network_helpers_map_caip2_and_legacy_names() {
        assert_eq!(chain_id_from_network("eip155:8453"), Some(8453));
        assert_eq!(chain_id_from_network("base"), Some(8453));
        assert_eq!(chain_id_from_network("eip155:84532"), Some(84532));
        assert_eq!(chain_id_from_network("base-sepolia"), Some(84532));
        assert_eq!(chain_id_from_network("eip155:1"), Some(1));
        assert_eq!(chain_id_from_network("solana:mainnet"), None);
        assert_eq!(chain_id_from_network("eip155:notanumber"), None);
        assert_eq!(caip2_for_chain_id(8453), Some(NETWORK_BASE));
        assert_eq!(caip2_for_chain_id(84532), Some(NETWORK_BASE_SEPOLIA));
        assert_eq!(caip2_for_chain_id(1), None);
    }

    #[test]
    fn builders_produce_canonical_v2_shapes() {
        let req = base_sepolia_requirements();
        assert_eq!(req.scheme, "exact");
        let required = PaymentRequired::new(vec![req.clone()]).with_error("pay up");
        assert_eq!(required.x402_version, 2);
        assert_eq!(required.error.as_deref(), Some("pay up"));
        let payload = PaymentPayload::v2(req.clone(), sample_exact_payload());
        assert_eq!(payload.effective_scheme(), Some("exact"));
        assert_eq!(payload.effective_network(), Some(NETWORK_BASE_SEPOLIA));
        let legacy = PaymentPayload::v1("exact", "base-sepolia", sample_exact_payload());
        assert_eq!(legacy.x402_version, 1);
        assert_eq!(legacy.effective_network(), Some("base-sepolia"));
    }

    fn sample_v2_required() -> PaymentRequired {
        PaymentRequired::new(vec![base_sepolia_requirements()])
            .with_error("PAYMENT-SIGNATURE header is required")
            .with_resource(ResourceInfo {
                url: "https://api.example.com/premium-data".into(),
                description: Some("Access to premium market data".into()),
                mime_type: Some("application/json".into()),
            })
    }

    fn sample_pay_to() -> &'static str {
        "0x209693Bc6afc0C5328bA36FaF03C514EF312287C"
    }

    fn sample_nonce() -> &'static str {
        "0xf3746613c2d920b5fdabc0856f2aeb2d4f88ee6037b8cc5d04a71a4462f13480"
    }
}
