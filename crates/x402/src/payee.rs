//! Payee side: build `402 Payment Required` challenges and verify submitted
//! payments, plus the nonce replay store.
//!
//! [`ChallengeBuilder`] produces a canonical v2 [`PaymentRequired`], encoded
//! into the `PAYMENT-REQUIRED` response header, with the same JSON written as
//! the body (v2 leaves the body implementation-defined; a JSON body keeps
//! legacy body readers and debugging tools working). [`verify_payment`] binds
//! the payload to the server's requirements, reuses
//! [`crate::verify::verify_authorization`], and enforces v2 `exact` equality of
//! `value` and `amount`. [`verify_payment_and_consume`] layers the replay store
//! on top.

use std::collections::HashSet;

use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};

use crate::eip712::DomainInfo;
use crate::eip712::{USDC_BASE_SEPOLIA, USDC_NAME_BASE_SEPOLIA, USDC_VERSION, parse_u256_decimal};
use crate::error::X402Error;
use crate::headers::{PAYMENT_REQUIRED_HEADER, encode_payment_required, encode_payment_response};
use crate::payer::usdc_preset;
use crate::sig::{parse_address, signature_from_hex};
use crate::types::{
    Authorization, Extra, PaymentPayload, PaymentRequired, PaymentRequirements, ResourceInfo,
    SettlementResponse, X402_VERSION, X402_VERSION_V1, chain_id_from_network,
};
use crate::verify::verify_authorization;

/// `Access-Control-Expose-Headers` value for paid responses.
pub const CORS_EXPOSE_HEADERS: &str = "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE";
/// `Access-Control-Allow-Headers` value for paid requests.
pub const CORS_ALLOW_HEADERS: &str = "PAYMENT-SIGNATURE, X-PAYMENT, Content-Type";

/// Default `maxTimeoutSeconds` for challenges built by [`ChallengeBuilder`].
pub const DEFAULT_MAX_TIMEOUT_SECONDS: u64 = 60;

/// Builder for a v2 `402 Payment Required` challenge.
///
/// Defaults target the x402 USDC preset on Base Sepolia (`eip155:84532`):
/// asset `0x036C…CF7e`, EIP-712 extra `{ name: "USDC", version: "2" }`.
/// Setting [`ChallengeBuilder::network`] to another known Base network picks
/// that network's USDC asset and EIP-712 name unless overridden explicitly.
#[derive(Debug, Clone)]
pub struct ChallengeBuilder {
    resource: String,
    description: Option<String>,
    mime_type: Option<String>,
    pay_to: String,
    asset: Option<String>,
    network: String,
    amount: String,
    max_timeout_seconds: u64,
    extra: Option<Extra>,
    error: Option<String>,
}

impl ChallengeBuilder {
    /// Start a challenge for `resource` asking `amount` (atomic units) to be
    /// paid to `pay_to`.
    pub fn new(
        resource: impl Into<String>,
        pay_to: impl Into<String>,
        amount: impl Into<String>,
    ) -> Self {
        Self {
            resource: resource.into(),
            description: None,
            mime_type: None,
            pay_to: pay_to.into(),
            asset: None,
            network: crate::types::NETWORK_BASE_SEPOLIA.to_string(),
            amount: amount.into(),
            max_timeout_seconds: DEFAULT_MAX_TIMEOUT_SECONDS,
            extra: None,
            error: None,
        }
    }

    /// Attach a human-readable description (also used in `resource`).
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Attach a MIME type (also used in `resource`).
    #[must_use]
    pub fn mime_type(mut self, mime_type: impl Into<String>) -> Self {
        self.mime_type = Some(mime_type.into());
        self
    }

    /// Override the token contract address (default: the USDC preset for the
    /// network).
    #[must_use]
    pub fn asset(mut self, asset: impl Into<String>) -> Self {
        self.asset = Some(asset.into());
        self
    }

    /// Set the CAIP-2 network id (default `eip155:84532`). Known Base
    /// networks also select the matching USDC asset and EIP-712 extra.
    #[must_use]
    pub fn network(mut self, network: impl Into<String>) -> Self {
        self.network = network.into();
        self
    }

    /// Set `maxTimeoutSeconds` (default 60).
    #[must_use]
    pub fn max_timeout_seconds(mut self, seconds: u64) -> Self {
        self.max_timeout_seconds = seconds;
        self
    }

    /// Override the EIP-712 `extra` object (`name`/`version` plus any extra
    /// keys).
    #[must_use]
    pub fn extra(mut self, extra: Extra) -> Self {
        self.extra = Some(extra);
        self
    }

    /// Attach an `error` reason (e.g. why a previous payment was rejected).
    #[must_use]
    pub fn with_error(mut self, error: impl Into<String>) -> Self {
        self.error = Some(error.into());
        self
    }

    /// The single `accepts[]` entry this builder describes.
    pub fn build_requirements(&self) -> PaymentRequirements {
        let chain_id = chain_id_from_network(&self.network);
        let preset = chain_id.and_then(usdc_preset);
        let asset = self.asset.clone().unwrap_or_else(|| {
            preset
                .map(|preset| preset.asset.to_string())
                .unwrap_or_else(|| USDC_BASE_SEPOLIA.to_string())
        });
        let extra = self.extra.clone().or_else(|| {
            preset
                .map(|preset| Extra::new(preset.name, preset.version))
                .or_else(|| {
                    (chain_id.is_none()).then(|| Extra::new(USDC_NAME_BASE_SEPOLIA, USDC_VERSION))
                })
        });
        PaymentRequirements {
            scheme: "exact".to_string(),
            network: self.network.clone(),
            asset,
            amount: self.amount.clone(),
            pay_to: self.pay_to.clone(),
            max_timeout_seconds: self.max_timeout_seconds,
            resource: None,
            description: self.description.clone(),
            mime_type: self.mime_type.clone(),
            extra,
        }
    }

    /// Build the full v2 challenge.
    pub fn build(&self) -> PaymentRequired {
        let mut required =
            PaymentRequired::new(vec![self.build_requirements()]).with_resource(ResourceInfo {
                url: self.resource.clone(),
                description: self.description.clone(),
                mime_type: self.mime_type.clone(),
            });
        if let Some(error) = &self.error {
            required = required.with_error(error.clone());
        }
        required
    }

    /// Produce the HTTP 402 response parts: status, headers (base64
    /// `PAYMENT-REQUIRED` + CORS expose/allow + JSON content type), and the
    /// JSON challenge body.
    ///
    /// The header is the canonical v2 wire challenge; the body is the same
    /// JSON object (readable by [`crate::headers::parse_payment_required_json`]).
    pub fn into_402_response(self) -> Result<(StatusCode, HeaderMap, String), X402Error> {
        let required = self.build();
        let encoded = encode_payment_required(&required)?;
        let body = serde_json::to_string(&required).map_err(|e| X402Error::Json(e.to_string()))?;

        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(CORS_EXPOSE_HEADERS),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(CORS_ALLOW_HEADERS),
        );
        let value = HeaderValue::from_str(&encoded)
            .map_err(|e| X402Error::Encoding(format!("{PAYMENT_REQUIRED_HEADER} value: {e}")))?;
        headers.insert(HeaderName::from_static("payment-required"), value);
        Ok((StatusCode::PAYMENT_REQUIRED, headers, body))
    }
}

/// Whether a client-provided requirements object matches the server's, field
/// by field (case-insensitive addresses, network by chain id, uint256 amounts
/// by numeric value, EIP-712 extra `name`/`version`).
pub fn requirements_match(server: &PaymentRequirements, client: &PaymentRequirements) -> bool {
    requirements_diff(server, client).is_empty()
}

/// Human-readable list of fields where `client` differs from `server`
/// (empty when they match). Used for `AcceptedMismatch` messages.
pub fn requirements_diff(
    server: &PaymentRequirements,
    client: &PaymentRequirements,
) -> Vec<String> {
    let mut diff = Vec::new();
    if server.scheme != client.scheme {
        diff.push(format!(
            "scheme: server {:?} vs payload {:?}",
            server.scheme, client.scheme
        ));
    }
    let server_chain = chain_id_from_network(&server.network);
    let client_chain = chain_id_from_network(&client.network);
    if server_chain.is_none() || server_chain != client_chain {
        diff.push(format!(
            "network: server {:?} vs payload {:?}",
            server.network, client.network
        ));
    }
    if !addresses_equal(&server.asset, &client.asset) {
        diff.push(format!(
            "asset: server {:?} vs payload {:?}",
            server.asset, client.asset
        ));
    }
    if !addresses_equal(&server.pay_to, &client.pay_to) {
        diff.push(format!(
            "payTo: server {:?} vs payload {:?}",
            server.pay_to, client.pay_to
        ));
    }
    let server_amount = parse_u256_decimal(&server.amount);
    let client_amount = parse_u256_decimal(&client.amount);
    if server_amount.is_err() || server_amount != client_amount {
        diff.push(format!(
            "amount: server {:?} vs payload {:?}",
            server.amount, client.amount
        ));
    }
    if server.max_timeout_seconds != client.max_timeout_seconds {
        diff.push(format!(
            "maxTimeoutSeconds: server {} vs payload {}",
            server.max_timeout_seconds, client.max_timeout_seconds
        ));
    }
    let server_extra = server.extra.as_ref();
    let client_extra = client.extra.as_ref();
    let server_name = server_extra.and_then(|e| e.name.as_deref());
    let client_name = client_extra.and_then(|e| e.name.as_deref());
    if server_name != client_name {
        diff.push(format!(
            "extra.name: server {server_name:?} vs payload {client_name:?}"
        ));
    }
    let server_version = server_extra.and_then(|e| e.version.as_deref());
    let client_version = client_extra.and_then(|e| e.version.as_deref());
    if server_version != client_version {
        diff.push(format!(
            "extra.version: server {server_version:?} vs payload {client_version:?}"
        ));
    }
    diff
}

fn addresses_equal(left: &str, right: &str) -> bool {
    match (parse_address(left), parse_address(right)) {
        (Ok(left), Ok(right)) => left == right,
        // Never treat two malformed addresses as equal: `Ok == Ok` would make
        // `None == None` match and let a payload with garbage addresses pass
        // the requirements comparison.
        _ => false,
    }
}

/// Verify a payment payload against the server's requirements.
///
/// * v2 payloads: `payload.accepted` must be present and match `requirements`
///   on scheme, network (by chain id), asset, payTo, amount, maxTimeoutSeconds,
///   and EIP-712 `extra.name`/`version` — the payload's copy is never trusted.
/// * v1 payloads: top-level `scheme`/`network` must match `requirements`.
/// * Then [`verify_authorization`] checks recipient, amount floor, validity
///   window, nonce shape, and signature recovery, and this function adds v2
///   `exact` equality (`authorization.value == requirements.amount`).
///
/// Replay protection is intentionally separate: see
/// [`verify_payment_and_consume`] and [`NonceStore`].
pub fn verify_payment(
    requirements: &PaymentRequirements,
    payload: &PaymentPayload,
    now_unix: u64,
) -> Result<Authorization, X402Error> {
    if requirements.scheme != "exact" {
        return Err(X402Error::UnsupportedScheme(requirements.scheme.clone()));
    }
    match payload.x402_version {
        X402_VERSION => {
            let accepted = payload.accepted.as_ref().ok_or_else(|| {
                X402Error::AcceptedMismatch("v2 payload is missing accepted".into())
            })?;
            let diff = requirements_diff(requirements, accepted);
            if !diff.is_empty() {
                return Err(X402Error::AcceptedMismatch(diff.join("; ")));
            }
        }
        X402_VERSION_V1 => {
            let scheme = payload.scheme.as_deref().ok_or_else(|| {
                X402Error::AcceptedMismatch("v1 payload is missing scheme".into())
            })?;
            if scheme != requirements.scheme {
                return Err(X402Error::AcceptedMismatch(format!(
                    "scheme: server {:?} vs payload {scheme:?}",
                    requirements.scheme
                )));
            }
            let network = payload.network.as_deref().ok_or_else(|| {
                X402Error::AcceptedMismatch("v1 payload is missing network".into())
            })?;
            let server_chain = chain_id_from_network(&requirements.network)
                .ok_or_else(|| X402Error::UnsupportedNetwork(requirements.network.clone()))?;
            let payload_chain = chain_id_from_network(network)
                .ok_or_else(|| X402Error::UnsupportedNetwork(network.to_string()))?;
            if server_chain != payload_chain {
                return Err(X402Error::AcceptedMismatch(format!(
                    "network: server {:?} vs payload {network:?}",
                    requirements.network
                )));
            }
        }
        other => return Err(X402Error::UnsupportedVersion(other)),
    }

    let auth = &payload.payload.authorization;
    let signature = signature_from_hex(&payload.payload.signature)?;
    let domain = DomainInfo::from_requirements(requirements)?;
    verify_authorization(requirements, auth, &signature, &domain, now_unix)?;

    // v2 `exact` requires equality, not "meet or exceed".
    let required = parse_u256_decimal(&requirements.amount)?;
    let actual = parse_u256_decimal(&auth.value)?;
    if required != actual {
        return Err(X402Error::ValueMismatch {
            expected: requirements.amount.clone(),
            actual: auth.value.clone(),
        });
    }
    Ok(auth.clone())
}

/// Verify the payment and consume its nonce in `store` (replay protection).
///
/// The nonce is only marked after all verification checks pass; a successful
/// call reserves the nonce so a replay of the same authorization fails with
/// [`X402Error::NonceReplay`].
pub fn verify_payment_and_consume(
    requirements: &PaymentRequirements,
    payload: &PaymentPayload,
    now_unix: u64,
    store: &mut dyn NonceStore,
) -> Result<Authorization, X402Error> {
    let auth = verify_payment(requirements, payload, now_unix)?;
    if !store.check_and_mark(&auth.nonce) {
        return Err(X402Error::NonceReplay(auth.nonce));
    }
    Ok(auth)
}

/// Replay protection for EIP-3009 authorizations.
pub trait NonceStore: Send {
    /// Record `nonce_hex` and return `true` if it is new; return `false` if it
    /// was already present (replay).
    fn check_and_mark(&mut self, nonce_hex: &str) -> bool;
}

/// Process-local, in-memory nonce set (normalizes hex to lowercase).
#[derive(Debug, Default, Clone)]
pub struct InMemoryNonceStore {
    seen: HashSet<String>,
}

impl InMemoryNonceStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of nonces recorded.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether no nonce has been recorded.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Whether `nonce_hex` has already been recorded.
    pub fn contains(&self, nonce_hex: &str) -> bool {
        self.seen.contains(&normalize_nonce(nonce_hex))
    }
}

impl NonceStore for InMemoryNonceStore {
    fn check_and_mark(&mut self, nonce_hex: &str) -> bool {
        self.seen.insert(normalize_nonce(nonce_hex))
    }
}

fn normalize_nonce(nonce_hex: &str) -> String {
    // Canonical form is bare lowercase hex without an optional `0x` / `0X`
    // prefix, matching `parse_nonce_hex` (which accepts either spelling). A
    // replay of the same EIP-3009 authorization with the prefix added or
    // removed must hit the same entry.
    let trimmed = nonce_hex.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex_part.to_ascii_lowercase()
}

/// Build a failure `SettlementResponse` for the `PAYMENT-RESPONSE` header.
pub fn settlement_failure(
    requirements: &PaymentRequirements,
    code: &str,
    message: &str,
    payer: Option<&str>,
) -> SettlementResponse {
    SettlementResponse {
        success: false,
        transaction: String::new(),
        network: requirements.network.clone(),
        error_reason: Some(code.to_string()),
        error_message: Some(message.to_string()),
        payer: payer.map(str::to_string),
        amount: Some(requirements.amount.clone()),
    }
}

/// Append the canonical settlement result to a response header map.
///
/// Sets `PAYMENT-RESPONSE` always and, for v1 payloads, also the legacy
/// `X-PAYMENT-RESPONSE` header.
pub fn insert_settlement_headers(
    headers: &mut HeaderMap,
    version: u32,
    settlement: &SettlementResponse,
) -> Result<(), X402Error> {
    let encoded = encode_payment_response(settlement)?;
    let value = HeaderValue::from_str(&encoded)
        .map_err(|e| X402Error::Encoding(format!("PAYMENT-RESPONSE value: {e}")))?;
    headers.insert(HeaderName::from_static("payment-response"), value.clone());
    if version == X402_VERSION_V1 {
        headers.insert(HeaderName::from_static("x-payment-response"), value);
    }
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(CORS_EXPOSE_HEADERS),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eip712::{DomainInfo, USDC_BASE, authorization_digest};
    use crate::headers::{
        PAYMENT_RESPONSE_HEADER, decode_payment_required, decode_payment_response,
        parse_payment_required_json,
    };
    use crate::sig::{sign_digest_bytes, signing_key_address};
    use crate::test_util::{
        SAMPLE_PAY_TO, base_sepolia_requirements, from_address, sample_authorization, signing_key,
    };
    use crate::types::{ExactPayload, NETWORK_BASE_SEPOLIA};

    const NOW: u64 = 1_740_672_100;

    fn builder() -> ChallengeBuilder {
        ChallengeBuilder::new(
            "https://api.example.com/premium-data",
            SAMPLE_PAY_TO,
            "10000",
        )
        .description("Access to premium market data")
        .mime_type("application/json")
    }

    fn signed_payload(req: &PaymentRequirements, now: u64) -> PaymentPayload {
        let domain = DomainInfo::from_requirements(req).expect("domain");
        let mut auth = sample_authorization(now);
        auth.to = req.pay_to.clone();
        auth.value = req.amount.clone();
        let digest = authorization_digest(&domain, &auth).expect("digest");
        let sig = sign_digest_bytes(&signing_key(), &digest).expect("sign");
        PaymentPayload::v2(
            req.clone(),
            ExactPayload {
                signature: crate::sig::signature_to_hex(&sig),
                authorization: auth,
            },
        )
    }

    #[test]
    fn challenge_builder_defaults_to_usdc_base_sepolia() {
        let req = builder().build_requirements();
        assert_eq!(req.scheme, "exact");
        assert_eq!(req.network, NETWORK_BASE_SEPOLIA);
        assert_eq!(req.asset, USDC_BASE_SEPOLIA);
        assert_eq!(req.amount, "10000");
        assert_eq!(req.pay_to, SAMPLE_PAY_TO);
        assert_eq!(req.max_timeout_seconds, 60);
        let extra = req.extra.expect("extra");
        assert_eq!(extra.name.as_deref(), Some("USDC"));
        assert_eq!(extra.version.as_deref(), Some("2"));

        let required = builder().build();
        assert_eq!(required.x402_version, 2);
        assert!(required.error.is_none());
        let resource = required.resource.expect("resource");
        assert_eq!(resource.url, "https://api.example.com/premium-data");
        assert_eq!(resource.mime_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn challenge_builder_network_switch_picks_matching_preset() {
        let req = builder().network("eip155:8453").build_requirements();
        assert_eq!(req.asset, USDC_BASE);
        let extra = req.extra.expect("extra");
        assert_eq!(extra.name.as_deref(), Some("USD Coin"));
        assert_eq!(extra.version.as_deref(), Some("2"));

        let custom = builder()
            .asset("0x1111111111111111111111111111111111111111")
            .extra(Extra::new("TOKEN", "3"))
            .max_timeout_seconds(120)
            .with_error("previous payment invalid")
            .build();
        let req = &custom.accepts[0];
        assert_eq!(req.asset, "0x1111111111111111111111111111111111111111");
        assert_eq!(req.max_timeout_seconds, 120);
        assert_eq!(
            req.extra.as_ref().and_then(|e| e.name.as_deref()),
            Some("TOKEN")
        );
        assert_eq!(custom.error.as_deref(), Some("previous payment invalid"));
    }

    #[test]
    fn into_402_response_has_header_body_and_cors() {
        let (status, headers, body) = builder().into_402_response().expect("response");
        assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
        let header = headers
            .get(PAYMENT_REQUIRED_HEADER)
            .expect("PAYMENT-REQUIRED present")
            .to_str()
            .expect("ascii");
        let decoded = decode_payment_required(header).expect("decode header");
        let parsed_body = parse_payment_required_json(&body).expect("parse body");
        assert_eq!(decoded, parsed_body);
        assert_eq!(decoded.accepts.len(), 1);
        assert_eq!(decoded.accepts[0].amount, "10000");
        assert_eq!(
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        assert!(
            headers
                .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .contains("PAYMENT-REQUIRED")
        );
        assert!(
            headers
                .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .contains("PAYMENT-SIGNATURE")
        );
    }

    #[test]
    fn verify_payment_accepts_valid_payload() {
        let req = base_sepolia_requirements();
        let payload = signed_payload(&req, NOW);
        let auth = verify_payment(&req, &payload, NOW).expect("valid");
        assert_eq!(auth.from, from_address());
        assert_eq!(auth.to, SAMPLE_PAY_TO);
        assert_eq!(auth.value, "10000");
    }

    #[test]
    fn verify_payment_rejects_accepted_mismatch() {
        let req = base_sepolia_requirements();
        let payload = signed_payload(&req, NOW);

        let mut wrong_amount = payload.clone();
        if let Some(accepted) = wrong_amount.accepted.as_mut() {
            accepted.amount = "1".into();
        }
        assert!(matches!(
            verify_payment(&req, &wrong_amount, NOW),
            Err(X402Error::AcceptedMismatch(msg)) if msg.contains("amount")
        ));

        let mut wrong_asset = payload.clone();
        if let Some(accepted) = wrong_asset.accepted.as_mut() {
            accepted.asset = USDC_BASE.into();
        }
        assert!(matches!(
            verify_payment(&req, &wrong_asset, NOW),
            Err(X402Error::AcceptedMismatch(msg)) if msg.contains("asset")
        ));

        let mut wrong_network = payload.clone();
        if let Some(accepted) = wrong_network.accepted.as_mut() {
            accepted.network = "eip155:8453".into();
        }
        assert!(matches!(
            verify_payment(&req, &wrong_network, NOW),
            Err(X402Error::AcceptedMismatch(msg)) if msg.contains("network")
        ));

        let mut missing = payload.clone();
        missing.accepted = None;
        assert!(matches!(
            verify_payment(&req, &missing, NOW),
            Err(X402Error::AcceptedMismatch(msg)) if msg.contains("missing accepted")
        ));
    }

    #[test]
    fn verify_payment_accepts_legacy_network_name_in_accepted() {
        let req = base_sepolia_requirements();
        let mut payload = signed_payload(&req, NOW);
        if let Some(accepted) = payload.accepted.as_mut() {
            accepted.network = "base-sepolia".into();
        }
        assert!(verify_payment(&req, &payload, NOW).is_ok());
    }

    #[test]
    fn verify_payment_v1_payload_binds_scheme_and_network() {
        let req = base_sepolia_requirements();
        let domain = DomainInfo::from_requirements(&req).expect("domain");
        let auth = sample_authorization(NOW);
        let digest = authorization_digest(&domain, &auth).expect("digest");
        let sig = sign_digest_bytes(&signing_key(), &digest).expect("sign");
        let exact = ExactPayload {
            signature: crate::sig::signature_to_hex(&sig),
            authorization: auth.clone(),
        };

        let good = PaymentPayload::v1("exact", "base-sepolia", exact.clone());
        let verified = verify_payment(&req, &good, NOW).expect("v1 valid");
        assert_eq!(verified.nonce, auth.nonce);

        let wrong_scheme = PaymentPayload::v1("upto", "base-sepolia", exact.clone());
        assert!(matches!(
            verify_payment(&req, &wrong_scheme, NOW),
            Err(X402Error::AcceptedMismatch(_))
        ));

        let wrong_network = PaymentPayload::v1("exact", "base", exact);
        assert!(matches!(
            verify_payment(&req, &wrong_network, NOW),
            Err(X402Error::AcceptedMismatch(_))
        ));
    }

    #[test]
    fn verify_payment_rejects_value_above_amount() {
        let req = base_sepolia_requirements();
        let domain = DomainInfo::from_requirements(&req).expect("domain");
        let mut auth = sample_authorization(NOW);
        auth.value = "10001".into();
        let digest = authorization_digest(&domain, &auth).expect("digest");
        let sig = sign_digest_bytes(&signing_key(), &digest).expect("sign");
        let payload = PaymentPayload::v2(
            req.clone(),
            ExactPayload {
                signature: crate::sig::signature_to_hex(&sig),
                authorization: auth,
            },
        );
        assert!(matches!(
            verify_payment(&req, &payload, NOW),
            Err(X402Error::ValueMismatch { .. })
        ));
    }

    #[test]
    fn verify_payment_rejects_bad_signature_and_expired() {
        let req = base_sepolia_requirements();
        let mut payload = signed_payload(&req, NOW);
        payload.payload.signature = format!("0x{}", "00".repeat(65));
        assert!(verify_payment(&req, &payload, NOW).is_err());

        let expired_payload = signed_payload(&req, NOW);
        assert!(matches!(
            verify_payment(&req, &expired_payload, NOW + 3601),
            Err(X402Error::Expired { .. })
        ));
    }

    #[test]
    fn nonce_store_consumes_once() {
        let req = base_sepolia_requirements();
        let payload = signed_payload(&req, NOW);
        let mut store = InMemoryNonceStore::new();
        assert!(store.is_empty());

        let first = verify_payment_and_consume(&req, &payload, NOW, &mut store).expect("first");
        assert_eq!(store.len(), 1);
        assert!(store.contains(&first.nonce));
        assert!(store.contains(&first.nonce.to_uppercase().replace("0X", "0x")));
        assert!(!store.is_empty());

        let second = verify_payment_and_consume(&req, &payload, NOW, &mut store);
        assert!(matches!(second, Err(X402Error::NonceReplay(_))));

        // A fresh store accepts the same authorization again (replay protection
        // is scoped to the store instance).
        let mut fresh = InMemoryNonceStore::new();
        assert!(verify_payment_and_consume(&req, &payload, NOW, &mut fresh).is_ok());
    }

    #[test]
    fn nonce_store_does_not_mark_invalid_payments() {
        let req = base_sepolia_requirements();
        let mut payload = signed_payload(&req, NOW);
        payload.payload.signature = format!("0x{}", "00".repeat(65));
        let mut store = InMemoryNonceStore::new();
        assert!(verify_payment_and_consume(&req, &payload, NOW, &mut store).is_err());
        assert!(
            store.is_empty(),
            "failed verification must not burn the nonce"
        );
    }

    #[test]
    fn nonce_store_normalizes_hex() {
        let mut store = InMemoryNonceStore::new();
        assert!(store.check_and_mark("0xABC"));
        assert!(!store.check_and_mark("0xabc"));
        assert!(!store.check_and_mark(" 0xABC "));
        assert!(store.check_and_mark("0xDEF"));
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn nonce_store_treats_prefixed_and_bare_nonce_as_the_same_replay() {
        let mut store = InMemoryNonceStore::new();
        let nonce = "f3746613c2d920b5fdabc0856f2aeb2d4f88ee6037b8cc5d04a71a4462f13480";
        assert!(store.check_and_mark(&format!("0x{nonce}")));
        assert!(
            !store.check_and_mark(nonce),
            "bare nonce must collide with its 0x-prefixed form"
        );
        assert!(
            !store.check_and_mark(&format!("0X{}", nonce.to_uppercase())),
            "0X uppercase spelling must also collide"
        );
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn prefixed_and_bare_nonce_replay_of_same_signature_is_rejected() {
        let req = base_sepolia_requirements();
        let payload = signed_payload(&req, NOW);
        let mut store = InMemoryNonceStore::new();
        verify_payment_and_consume(&req, &payload, NOW, &mut store).expect("first payment");

        // Same signed authorization, nonce respelled without the 0x prefix.
        // The EIP-712 digest is unchanged (parse_nonce_hex strips the prefix),
        // so the signature still verifies — the replay store must still catch it.
        let mut replay = payload.clone();
        replay.payload.authorization.nonce = replay
            .payload
            .authorization
            .nonce
            .trim_start_matches("0x")
            .to_string();
        assert!(
            verify_payment(&req, &replay, NOW).is_ok(),
            "respelled nonce leaves the signature valid"
        );
        let result = verify_payment_and_consume(&req, &replay, NOW, &mut store);
        assert!(
            matches!(result, Err(X402Error::NonceReplay(_))),
            "replay with bare nonce must be rejected, got {result:?}"
        );
    }

    #[test]
    fn requirements_match_rejects_two_malformed_addresses() {
        let server = base_sepolia_requirements();
        let mut client = server.clone();
        client.asset = "not-an-address".into();
        let mut server_bad = server.clone();
        server_bad.asset = "also-not-an-address".into();
        let diff = requirements_diff(&server_bad, &client);
        assert!(
            diff.iter().any(|entry| entry.contains("asset")),
            "two invalid addresses must not compare equal: {diff:?}"
        );
        assert!(!requirements_match(&server_bad, &client));

        // Both malformed payTo values must also differ.
        let mut a = server.clone();
        a.pay_to = "nope".into();
        let mut b = server.clone();
        b.pay_to = "nope".into();
        assert!(
            !requirements_match(&a, &b),
            "identical malformed payTo must not match"
        );
        assert!(requirements_match(&server, &server));
    }

    #[test]
    fn settlement_failure_and_header_insertion() {
        let req = base_sepolia_requirements();
        let failure = settlement_failure(&req, "invalid_payload", "bad", Some("0xabc"));
        assert!(!failure.success);
        assert_eq!(failure.error_reason.as_deref(), Some("invalid_payload"));
        assert_eq!(failure.payer.as_deref(), Some("0xabc"));

        let mut headers = HeaderMap::new();
        insert_settlement_headers(&mut headers, 2, &failure).expect("insert");
        let decoded = decode_payment_response(
            headers
                .get(PAYMENT_RESPONSE_HEADER)
                .expect("present")
                .to_str()
                .expect("ascii"),
        )
        .expect("decode");
        assert_eq!(decoded, failure);

        let mut v1_headers = HeaderMap::new();
        insert_settlement_headers(&mut v1_headers, 1, &failure).expect("insert v1");
        assert!(v1_headers.get("X-PAYMENT-RESPONSE").is_some());
        assert_eq!(
            signing_key_address(&signing_key()),
            crate::sig::parse_address(&from_address()).expect("addr")
        );
    }
}
