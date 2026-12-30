#![allow(clippy::double_must_use)]

//! Payer side: parse a 402 challenge, select an acceptable requirement, ask
//! for approval, sign an EIP-3009 authorization, and retry the request once.
//!
//! **Never signs without approval.** [`pay_and_fetch_traced`] calls the
//! [`ApprovalCallback`] with the selected terms before building or signing
//! anything; denial returns [`X402Error::ApprovalDenied`] and no signature is
//! produced. The vault wires its approval queue into this callback later
//! (`vault-approval::request_and_wait` with `method = "x402.sign_payment"`),
//! mirroring `vault-core/external_sign.rs`.
//!
//! ## Signer plug-in
//!
//! [`PaymentSigner`] is a tiny sync trait. A `SignerHandle`-backed impl in the
//! vault will hold `(handle, KeyPath::bip44_evm(account))` and implement
//! [`PaymentSigner::address`] via `handle.address(path)` and
//! [`PaymentSigner::sign_digest`] via `handle.sign(path, digest)` (which
//! returns `r‖s` + recovery byte; convert to 65-byte `r‖s‖v` with `v = 27 +
//! recovery`). For tests and simple callers this crate implements
//! [`PaymentSigner`] for `k256::ecdsa::SigningKey` directly.

use async_trait::async_trait;
use k256::ecdsa::SigningKey;
use reqwest::StatusCode;

use crate::eip712::{
    DomainInfo, USDC_BASE, USDC_BASE_SEPOLIA, USDC_NAME_BASE, USDC_NAME_BASE_SEPOLIA, USDC_VERSION,
    authorization_digest, parse_u256_decimal,
};
use crate::error::X402Error;
use crate::headers::{
    PAYMENT_REQUIRED_HEADER, PAYMENT_RESPONSE_HEADER, PAYMENT_SIGNATURE_HEADER, X_PAYMENT_HEADER,
    X_PAYMENT_RESPONSE_HEADER, decode_payment_required, decode_payment_response,
    encode_legacy_payment, encode_payment_signature, parse_payment_required_json,
};
use crate::nonce::random_nonce_hex;
use crate::sig::{
    format_address, is_zero_address, parse_address, sign_digest_bytes, signature_to_hex,
    signing_key_address,
};
use crate::types::{
    Authorization, ExactPayload, NETWORK_BASE, NETWORK_BASE_SEPOLIA, PaymentPayload,
    PaymentRequired, PaymentRequirements, SettlementResponse, X402_VERSION_V1,
    chain_id_from_network,
};

/// Cap for `validBefore` (and therefore the requested authorization lifetime),
/// in seconds. A challenge asking for a longer `maxTimeoutSeconds` is clamped.
pub const MAX_AUTHORIZATION_TIMEOUT_SECONDS: u64 = 600;

/// Known USDC deployment used to validate what the payer is asked to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsdcPreset {
    /// Canonical CAIP-2 network id.
    pub network: &'static str,
    /// EVM chain id.
    pub chain_id: u64,
    /// USDC contract address.
    pub asset: &'static str,
    /// EIP-712 domain `name`.
    pub name: &'static str,
    /// EIP-712 domain `version`.
    pub version: &'static str,
}

/// USDC preset for a known Base chain id (`8453` or `84532`).
pub fn usdc_preset(chain_id: u64) -> Option<UsdcPreset> {
    match chain_id {
        crate::eip712::CHAIN_ID_BASE => Some(UsdcPreset {
            network: NETWORK_BASE,
            chain_id: crate::eip712::CHAIN_ID_BASE,
            asset: USDC_BASE,
            name: USDC_NAME_BASE,
            version: USDC_VERSION,
        }),
        crate::eip712::CHAIN_ID_BASE_SEPOLIA => Some(UsdcPreset {
            network: NETWORK_BASE_SEPOLIA,
            chain_id: crate::eip712::CHAIN_ID_BASE_SEPOLIA,
            asset: USDC_BASE_SEPOLIA,
            name: USDC_NAME_BASE_SEPOLIA,
            version: USDC_VERSION,
        }),
        _ => None,
    }
}

/// USDC preset for a network string (CAIP-2 or legacy v1 name).
pub fn usdc_preset_for_network(network: &str) -> Option<UsdcPreset> {
    chain_id_from_network(network).and_then(usdc_preset)
}

/// Signer abstraction used by the payer.
///
/// Implementations must not block long; the caller signs only after the user
/// approved the terms (see [`ApprovalCallback`]). A vault `SignerHandle`-backed
/// impl plugs in by returning the account address from [`address`](Self::address)
/// and `r‖s‖v` (65 bytes, `v ∈ {27,28}`, low-s) from
/// [`sign_digest`](Self::sign_digest). This crate implements the trait for
/// `k256::ecdsa::SigningKey` for tests and in-memory callers.
pub trait PaymentSigner: Send + Sync {
    /// Payer address (`authorization.from`).
    fn address(&self) -> [u8; 20];
    /// Sign a 32-byte digest, returning 65-byte `r ‖ s ‖ v` with `v` 27/28.
    fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 65], X402Error>;
}

impl PaymentSigner for SigningKey {
    fn address(&self) -> [u8; 20] {
        signing_key_address(self)
    }

    fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 65], X402Error> {
        sign_digest_bytes(self, digest)
    }
}

/// Approval gate called with the selected payment terms before signing.
///
/// The vault implementation maps this to `request_and_wait` with the exact
/// authorization fields so the approval digest covers what gets signed.
#[async_trait]
pub trait ApprovalCallback: Send + Sync {
    /// Return `true` to approve signing, `false` to deny.
    async fn approve(
        &self,
        terms: &PaymentRequirements,
        amount: &str,
        asset: &str,
        pay_to: &str,
    ) -> bool;
}

/// Adapter for a plain synchronous approval closure.
///
/// Useful in tests and simple UIs; production/vault approval should implement
/// [`ApprovalCallback`] directly so it can await the user's decision.
pub struct FnApproval<F>(pub F);

#[async_trait]
impl<F> ApprovalCallback for FnApproval<F>
where
    F: Fn(&PaymentRequirements, &str, &str, &str) -> bool + Send + Sync,
{
    async fn approve(
        &self,
        terms: &PaymentRequirements,
        amount: &str,
        asset: &str,
        pay_to: &str,
    ) -> bool {
        (self.0)(terms, amount, asset, pay_to)
    }
}

/// Current unix time in seconds (clamped to 0 on clock errors).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Build a reqwest client for [`pay_and_fetch`] / [`pay_and_fetch_traced`].
///
/// When `proxy` is present (Tor enabled) it is normalised to `socks5h://` for
/// remote DNS and applied to the client. Redirects are disabled: a 3xx from a
/// paid resource is returned as-is instead of replaying the payment header to
/// another host.
pub fn build_payer_client(
    proxy: Option<&str>,
    timeout: std::time::Duration,
) -> Result<reqwest::Client, X402Error> {
    crate::http::build_client_builder(timeout, proxy)?
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| X402Error::Http(e.to_string()))
}

/// Validate that `requirements` describe the known USDC EIP-3009 deployment
/// for its network and return the matching EIP-712 [`DomainInfo`].
///
/// Refuses unknown networks/chains, non-`exact` schemes, assets that do not
/// match the USDC address for the chain, missing/mismatched `extra.name` or
/// `extra.version`, and unknown `assetTransferMethod` / `paymentFlow` extras.
pub fn supported_usdc_domain(requirements: &PaymentRequirements) -> Result<DomainInfo, X402Error> {
    if requirements.scheme != "exact" {
        return Err(X402Error::UnsupportedScheme(requirements.scheme.clone()));
    }
    let chain_id = chain_id_from_network(&requirements.network)
        .ok_or_else(|| X402Error::UnsupportedNetwork(requirements.network.clone()))?;
    let preset = usdc_preset(chain_id)
        .ok_or_else(|| X402Error::UnsupportedNetwork(requirements.network.clone()))?;
    let asset = parse_address(&requirements.asset)?;
    let expected = parse_address(preset.asset)?;
    if asset != expected {
        return Err(X402Error::AssetMismatch {
            expected: format_address(&expected),
            actual: format_address(&asset),
        });
    }
    let extra = requirements.extra.as_ref().ok_or_else(|| {
        X402Error::InvalidDomain("requirements.extra is missing (name and version required)".into())
    })?;
    let name = extra
        .name
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| X402Error::InvalidDomain("requirements.extra.name is missing".into()))?;
    if name != preset.name {
        return Err(X402Error::InvalidDomain(format!(
            "requirements.extra.name '{name}' does not match known token name '{}'",
            preset.name
        )));
    }
    let version = extra
        .version
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| X402Error::InvalidDomain("requirements.extra.version is missing".into()))?;
    if version != preset.version {
        return Err(X402Error::InvalidDomain(format!(
            "requirements.extra.version '{version}' does not match known token version '{}'",
            preset.version
        )));
    }
    check_extra_marker(extra, "assetTransferMethod", "eip3009")?;
    check_extra_marker(extra, "paymentFlow", "authorization")?;
    Ok(DomainInfo::new(
        preset.name,
        preset.version,
        chain_id,
        asset,
    ))
}

fn check_extra_marker(
    extra: &crate::types::Extra,
    key: &str,
    expected: &str,
) -> Result<(), X402Error> {
    if let Some(value) = extra.fields.get(key)
        && value.as_str().is_none_or(|actual| actual != expected)
    {
        return Err(X402Error::UnsupportedScheme(format!(
            "{key}={value} is not supported"
        )));
    }
    Ok(())
}

/// Whether a single `accepts[]` entry is something this payer can pay:
/// `exact` / EIP-3009, USDC on Base or Base Sepolia, known EIP-712 domain, and
/// a parseable uint256 amount.
pub fn is_supported_requirement(requirements: &PaymentRequirements) -> bool {
    supported_usdc_domain(requirements).is_ok() && parse_u256_decimal(&requirements.amount).is_ok()
}

/// Pick the first acceptable entry from a challenge's `accepts[]`.
///
/// Skips entries with unknown schemes/networks/assets, mismatched EIP-712
/// extra fields, unsupported transfer methods/flows, or malformed amounts.
pub fn select_accept(required: &PaymentRequired) -> Option<&PaymentRequirements> {
    required
        .accepts
        .iter()
        .find(|entry| is_supported_requirement(entry))
}

fn build_exact_payload(
    requirements: &PaymentRequirements,
    signer: &dyn PaymentSigner,
    now_unix: u64,
) -> Result<ExactPayload, X402Error> {
    let domain = supported_usdc_domain(requirements)?;
    parse_u256_decimal(&requirements.amount)?;
    let from = signer.address();
    if is_zero_address(&from) {
        return Err(X402Error::ZeroAddress);
    }
    let timeout = requirements
        .max_timeout_seconds
        .min(MAX_AUTHORIZATION_TIMEOUT_SECONDS);
    let authorization = Authorization {
        from: format_address(&from),
        to: requirements.pay_to.clone(),
        value: requirements.amount.clone(),
        valid_after: now_unix.to_string(),
        valid_before: now_unix.saturating_add(timeout).to_string(),
        nonce: random_nonce_hex(),
    };
    let digest = authorization_digest(&domain, &authorization)?;
    let signature = signer.sign_digest(&digest)?;
    if signature.len() != 65 {
        return Err(X402Error::InvalidSignature(format!(
            "signer returned {} bytes, expected 65",
            signature.len()
        )));
    }
    Ok(ExactPayload {
        signature: signature_to_hex(&signature),
        authorization,
    })
}

/// Build a canonical v2 [`PaymentPayload`] and its base64
/// `PAYMENT-SIGNATURE` header value.
///
/// `validAfter = now_unix`, `validBefore = now_unix + min(maxTimeoutSeconds,
/// 600)`, fresh random 32-byte nonce, EIP-712 digest over the USDC domain.
/// Fails (without signing) if the requirements are not the known USDC preset.
pub fn build_payment_payload(
    requirements: &PaymentRequirements,
    signer: &dyn PaymentSigner,
    now_unix: u64,
) -> Result<(PaymentPayload, String), X402Error> {
    let exact = build_exact_payload(requirements, signer, now_unix)?;
    let payload = PaymentPayload::v2(requirements.clone(), exact);
    let header = encode_payment_signature(&payload)?;
    Ok((payload, header))
}

/// Build a legacy v1 flat [`PaymentPayload`] and its base64 `X-PAYMENT` header
/// value, for servers that answered with a v1 body challenge.
pub fn build_legacy_payment_payload(
    requirements: &PaymentRequirements,
    signer: &dyn PaymentSigner,
    now_unix: u64,
) -> Result<(PaymentPayload, String), X402Error> {
    let exact = build_exact_payload(requirements, signer, now_unix)?;
    let payload = PaymentPayload::v1("exact", requirements.network.clone(), exact);
    let header = encode_legacy_payment(&payload)?;
    Ok((payload, header))
}

/// Where a 402 challenge was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeSource {
    /// v2 `PAYMENT-REQUIRED` response header.
    V2Header,
    /// JSON body (v1 challenge, or a v2 body copy).
    Body,
}

/// A decoded 402 challenge.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedChallenge {
    /// The decoded challenge.
    pub required: PaymentRequired,
    /// Where it came from.
    pub source: ChallengeSource,
}

/// Decode a 402 response: prefer the v2 `PAYMENT-REQUIRED` header, fall back
/// to parsing the body as JSON (v1 format or a v2 body copy).
pub async fn parse_challenge_response(
    response: reqwest::Response,
) -> Result<ParsedChallenge, X402Error> {
    if let Some(value) = response.headers().get(PAYMENT_REQUIRED_HEADER) {
        let text = value.to_str().map_err(|e| {
            X402Error::Encoding(format!(
                "{PAYMENT_REQUIRED_HEADER} header is not ASCII: {e}"
            ))
        })?;
        let required = decode_payment_required(text)?;
        return Ok(ParsedChallenge {
            required,
            source: ChallengeSource::V2Header,
        });
    }
    // Bound the fallback body read so a malicious 402 peer cannot make the
    // payer buffer an unbounded response.
    let body =
        crate::http::read_body_string(response, crate::http::MAX_RESPONSE_BODY_BYTES).await?;
    if body.trim().is_empty() {
        return Err(X402Error::MissingChallenge(format!(
            "402 response has no {PAYMENT_REQUIRED_HEADER} header and an empty body"
        )));
    }
    let required = parse_payment_required_json(&body)?;
    Ok(ParsedChallenge {
        required,
        source: ChallengeSource::Body,
    })
}

/// Inspection record of the payment made by [`pay_and_fetch_traced`].
#[derive(Debug, Clone, Default)]
pub struct PaymentTrace {
    /// Challenge parsed from the first 402 response, when one was seen.
    pub challenge: Option<PaymentRequired>,
    /// Payload that was signed and sent, when a payment was made.
    pub payload: Option<PaymentPayload>,
    /// Name of the payment header sent (`PAYMENT-SIGNATURE` or `X-PAYMENT`).
    pub payment_header_name: Option<String>,
    /// Base64 value of the payment header sent.
    pub payment_header_value: Option<String>,
    /// Raw `PAYMENT-RESPONSE` / `X-PAYMENT-RESPONSE` header value from the
    /// final response, when present.
    pub settlement_header: Option<String>,
    /// Decoded settlement response from the final response, when valid.
    pub settlement: Option<SettlementResponse>,
}

/// A final HTTP response plus the payment trace.
pub struct PaidResponse {
    /// The final response (the original one if no payment was required, or the
    /// retried one after paying).
    pub response: reqwest::Response,
    /// What was parsed, signed, and returned (for inspection/logging).
    pub trace: PaymentTrace,
}

/// Pay for `url` if it answers `402`.
///
/// 1. Sends the request once. If the response is not `402`, it is returned
///    as-is (with any settlement header captured).
/// 2. On `402`, parses the challenge (`PAYMENT-REQUIRED` header, else JSON
///    body), selects an acceptable requirement, calls `approval` with the
///    terms, and only then builds and signs the EIP-3009 authorization.
/// 3. Retries the same method/URL once with `PAYMENT-SIGNATURE` (v2) or
///    `X-PAYMENT` (v1). A second `402` is returned, never looped.
///
/// Approval denial returns [`X402Error::ApprovalDenied`] and no signature is
/// created. The trace (payload and settlement header) is available via
/// [`pay_and_fetch_traced`].
pub async fn pay_and_fetch(
    client: &reqwest::Client,
    url: &reqwest::Url,
    method: reqwest::Method,
    approval: &dyn ApprovalCallback,
    signer: &dyn PaymentSigner,
) -> Result<reqwest::Response, X402Error> {
    Ok(pay_and_fetch_traced(client, url, method, approval, signer)
        .await?
        .response)
}

/// Like [`pay_and_fetch`], but also returns the [`PaymentTrace`] (payload,
/// header value, settlement header/response).
pub async fn pay_and_fetch_traced(
    client: &reqwest::Client,
    url: &reqwest::Url,
    method: reqwest::Method,
    approval: &dyn ApprovalCallback,
    signer: &dyn PaymentSigner,
) -> Result<PaidResponse, X402Error> {
    let mut trace = PaymentTrace::default();
    let first = client
        .request(method.clone(), url.clone())
        .send()
        .await
        .map_err(http_error)?;
    if first.status() != StatusCode::PAYMENT_REQUIRED {
        capture_settlement(&first, &mut trace);
        return Ok(PaidResponse {
            response: first,
            trace,
        });
    }

    let parsed = parse_challenge_response(first).await?;
    trace.challenge = Some(parsed.required.clone());
    let requirements = select_accept(&parsed.required)
        .ok_or(X402Error::NoAcceptableRequirements)?
        .clone();

    // Approval before anything is built or signed.
    let approved = approval
        .approve(
            &requirements,
            &requirements.amount,
            &requirements.asset,
            &requirements.pay_to,
        )
        .await;
    if !approved {
        return Err(X402Error::ApprovalDenied);
    }

    let now = unix_now();
    let (payload, header_name, header_value) = if parsed.required.x402_version == X402_VERSION_V1 {
        let (payload, value) = build_legacy_payment_payload(&requirements, signer, now)?;
        (payload, X_PAYMENT_HEADER, value)
    } else {
        let (payload, value) = build_payment_payload(&requirements, signer, now)?;
        (payload, PAYMENT_SIGNATURE_HEADER, value)
    };

    trace.payload = Some(payload);
    trace.payment_header_name = Some(header_name.to_string());
    trace.payment_header_value = Some(header_value.clone());

    let second = client
        .request(method, url.clone())
        .header(header_name, header_value)
        .send()
        .await
        .map_err(http_error)?;
    capture_settlement(&second, &mut trace);
    Ok(PaidResponse {
        response: second,
        trace,
    })
}

fn capture_settlement(response: &reqwest::Response, trace: &mut PaymentTrace) {
    let header = response
        .headers()
        .get(PAYMENT_RESPONSE_HEADER)
        .or_else(|| response.headers().get(X_PAYMENT_RESPONSE_HEADER));
    if let Some(value) = header
        && let Ok(text) = value.to_str()
    {
        trace.settlement_header = Some(text.to_string());
        trace.settlement = decode_payment_response(text).ok();
    }
}

fn http_error(error: reqwest::Error) -> X402Error {
    X402Error::Http(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eip712::{USDC_BASE, USDC_BASE_SEPOLIA, authorization_digest, parse_nonce_hex};
    use crate::headers::{decode_legacy_payment, decode_payment_signature};
    use crate::payee::{InMemoryNonceStore, verify_payment, verify_payment_and_consume};
    use crate::sig::{parse_address, recover_address};
    use crate::test_util::{
        SAMPLE_PAY_TO, base_sepolia_requirements, signing_key, signing_key_address_string,
    };
    use crate::types::{Extra, NETWORK_BASE, NETWORK_BASE_SEPOLIA, ResourceInfo};

    const NOW: u64 = 1_740_672_100;

    #[test]
    fn select_accept_skips_unsupported_and_prefers_exact_eip3009() {
        let valid = base_sepolia_requirements();
        let mut wrong_scheme = valid.clone();
        wrong_scheme.scheme = "upto".into();
        let mut wrong_network = valid.clone();
        wrong_network.network = "solana:mainnet".into();
        let mut wrong_asset = valid.clone();
        wrong_asset.asset = USDC_BASE.into();
        let mut bad_amount = valid.clone();
        bad_amount.amount = "1.5".into();
        let mut wrong_extra = valid.clone();
        wrong_extra.extra = Some(Extra::new("Wrong", "2"));
        let mut unsupported_method = valid.clone();
        if let Some(extra) = unsupported_method.extra.as_mut() {
            extra.fields.insert(
                "assetTransferMethod".into(),
                serde_json::Value::String("permit2".into()),
            );
        }
        let mut unsupported_flow = valid.clone();
        if let Some(extra) = unsupported_flow.extra.as_mut() {
            extra.fields.insert(
                "paymentFlow".into(),
                serde_json::Value::String("escrow".into()),
            );
        }
        let mut explicit_eip3009 = valid.clone();
        if let Some(extra) = explicit_eip3009.extra.as_mut() {
            extra.fields.insert(
                "assetTransferMethod".into(),
                serde_json::Value::String("eip3009".into()),
            );
            extra.fields.insert(
                "paymentFlow".into(),
                serde_json::Value::String("authorization".into()),
            );
        }

        let required = PaymentRequired::new(vec![
            wrong_scheme,
            wrong_network,
            wrong_asset.clone(),
            bad_amount,
            wrong_extra,
            unsupported_method,
            unsupported_flow,
            explicit_eip3009.clone(),
            valid.clone(),
        ]);
        let selected = select_accept(&required).expect("an acceptable entry");
        assert_eq!(selected, &explicit_eip3009);

        let none = PaymentRequired::new(vec![wrong_asset]);
        assert!(select_accept(&none).is_none());

        assert!(!is_supported_requirement(&{
            let mut req = valid.clone();
            req.network = NETWORK_BASE.into();
            req.asset = USDC_BASE_SEPOLIA.into();
            req
        }));
        assert!(is_supported_requirement(&valid));
    }

    #[test]
    fn select_accept_accepts_legacy_network_names_and_base_mainnet() {
        let mut legacy = base_sepolia_requirements();
        legacy.network = "base-sepolia".into();
        assert!(is_supported_requirement(&legacy));

        let mut mainnet = base_sepolia_requirements();
        mainnet.network = NETWORK_BASE.into();
        mainnet.asset = USDC_BASE.into();
        mainnet.extra = Some(Extra::new("USD Coin", "2"));
        assert!(is_supported_requirement(&mainnet));

        let mut mainnet_wrong_name = mainnet.clone();
        mainnet_wrong_name.extra = Some(Extra::new("USDC", "2"));
        assert!(!is_supported_requirement(&mainnet_wrong_name));
    }

    #[test]
    fn build_payment_payload_validates_domain_and_builds_signed_v2() {
        let req = base_sepolia_requirements();
        let signer = signing_key();
        let (payload, header) = build_payment_payload(&req, &signer, NOW).expect("payload");

        assert_eq!(payload.x402_version, 2);
        assert_eq!(payload.accepted.as_ref(), Some(&req));
        let auth = &payload.payload.authorization;
        assert_eq!(auth.from, signing_key_address_string());
        assert_eq!(auth.to, SAMPLE_PAY_TO);
        assert_eq!(auth.value, "10000");
        assert_eq!(auth.valid_after, NOW.to_string());
        assert_eq!(auth.valid_before, (NOW + 60).to_string());
        assert_eq!(parse_nonce_hex(&auth.nonce).expect("nonce").len(), 32);

        // Header is base64 JSON of the same payload and decodes back.
        let decoded = decode_payment_signature(&header).expect("decode header");
        assert_eq!(decoded, payload);

        // Signature covers the EIP-712 digest and recovers to the signer.
        let domain = DomainInfo::from_requirements(&req).expect("domain");
        let digest = authorization_digest(&domain, auth).expect("digest");
        let sig = crate::sig::signature_from_hex(&payload.payload.signature).expect("sig");
        assert_eq!(
            recover_address(&digest, &sig).expect("recover"),
            parse_address(&signing_key_address_string()).expect("addr")
        );

        // Payee verification + replay store accept the payload.
        let mut store = InMemoryNonceStore::new();
        assert!(verify_payment_and_consume(&req, &payload, NOW, &mut store).is_ok());
        assert!(verify_payment(&req, &payload, NOW).is_ok());
    }

    #[test]
    fn build_payment_payload_caps_valid_before_at_600_seconds() {
        let mut req = base_sepolia_requirements();
        req.max_timeout_seconds = 86_400;
        let (payload, _) = build_payment_payload(&req, &signing_key(), NOW).expect("payload");
        assert_eq!(
            payload.payload.authorization.valid_before,
            (NOW + MAX_AUTHORIZATION_TIMEOUT_SECONDS).to_string()
        );

        req.max_timeout_seconds = 0;
        let (payload, _) = build_payment_payload(&req, &signing_key(), NOW).expect("payload");
        assert_eq!(payload.payload.authorization.valid_before, NOW.to_string());
    }

    #[test]
    fn build_payment_payload_refuses_unknown_assets_and_domains() {
        let signer = signing_key();
        let mut req = base_sepolia_requirements();
        req.asset = "0x1111111111111111111111111111111111111111".into();
        assert!(matches!(
            build_payment_payload(&req, &signer, NOW),
            Err(X402Error::AssetMismatch { .. })
        ));

        let mut req = base_sepolia_requirements();
        req.extra = Some(Extra::new("USDC", "1"));
        assert!(matches!(
            build_payment_payload(&req, &signer, NOW),
            Err(X402Error::InvalidDomain(_))
        ));

        let mut req = base_sepolia_requirements();
        req.extra = None;
        assert!(matches!(
            build_payment_payload(&req, &signer, NOW),
            Err(X402Error::InvalidDomain(_))
        ));

        let mut req = base_sepolia_requirements();
        req.network = "solana:mainnet".into();
        assert!(matches!(
            build_payment_payload(&req, &signer, NOW),
            Err(X402Error::UnsupportedNetwork(_))
        ));

        let mut req = base_sepolia_requirements();
        req.scheme = "upto".into();
        assert!(matches!(
            build_payment_payload(&req, &signer, NOW),
            Err(X402Error::UnsupportedScheme(_))
        ));
    }

    #[test]
    fn build_legacy_payload_roundtrips_x_payment() {
        let mut req = base_sepolia_requirements();
        req.network = "base-sepolia".into();
        let signer = signing_key();
        let (payload, header) =
            build_legacy_payment_payload(&req, &signer, NOW).expect("legacy payload");
        assert_eq!(payload.x402_version, X402_VERSION_V1);
        assert!(payload.accepted.is_none());
        assert_eq!(payload.scheme.as_deref(), Some("exact"));
        assert_eq!(payload.network.as_deref(), Some("base-sepolia"));

        let decoded = decode_legacy_payment(&header).expect("decode X-PAYMENT");
        assert_eq!(decoded, payload);

        // A server with canonical CAIP-2 requirements accepts the v1 payload.
        let server_req = base_sepolia_requirements();
        assert!(verify_payment(&server_req, &decoded, NOW).is_ok());
    }

    #[test]
    fn challenge_roundtrip_example() {
        let req = base_sepolia_requirements();
        let required = PaymentRequired::new(vec![req.clone()])
            .with_error("PAYMENT-SIGNATURE header is required")
            .with_resource(ResourceInfo {
                url: "https://api.example.com/premium-data".into(),
                description: Some("premium".into()),
                mime_type: Some("application/json".into()),
            });
        let selected = select_accept(&required).expect("selected");
        assert_eq!(selected.network, NETWORK_BASE_SEPOLIA);
        assert_eq!(selected.asset, USDC_BASE_SEPOLIA);
    }
}
