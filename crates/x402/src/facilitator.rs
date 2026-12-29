//! Facilitator support: an in-process verify + self-settle helper
//! ([`LocalFacilitator`]) and an optional remote HTTP client
//! ([`FacilitatorClient`]) speaking the x402 facilitator API
//! (`POST /verify`, `POST /settle`, `GET /supported`).
//!
//! The remote client defaults to the testnet facilitator
//! `https://x402.org/facilitator`; path prefixes are configurable for CDP
//! (`https://api.cdp.coinbase.com/platform/v2/x402`) or self-hosted services.

use std::time::Duration;

use async_trait::async_trait;
use k256::SecretKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::eip712::parse_u256_decimal;
use crate::error::X402Error;
use crate::headers::decode_payment_response;
use crate::payee::verify_payment;
use crate::settle::settle_transfer_with_authorization;
use crate::sig::{parse_address, signature_from_hex};
use crate::types::{
    Authorization, PaymentPayload, PaymentRequirements, SettlementResponse, chain_id_from_network,
};

/// Default remote facilitator base URL (testnet-only, no setup).
pub const DEFAULT_FACILITATOR_URL: &str = "https://x402.org/facilitator";
/// Default per-request timeout for facilitator HTTP calls (matches the SDKs).
pub const DEFAULT_FACILITATOR_TIMEOUT_SECS: u64 = 90;

/// `POST /verify` and `POST /settle` request envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FacilitatorRequest {
    /// Protocol version of the payload (1 or 2).
    pub x402_version: u32,
    /// The payment payload the client submitted.
    pub payment_payload: PaymentPayload,
    /// The server's requirements that payload is bound to.
    pub payment_requirements: PaymentRequirements,
}

/// `POST /verify` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    /// Whether the facilitator considers the payment valid.
    pub is_valid: bool,
    /// Machine-readable reason when invalid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
    /// Human-readable reason when invalid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_message: Option<String>,
    /// Payer address, when the facilitator recovered one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
    /// Scheme-specific extras echoed by the facilitator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Value>,
    /// Extension data echoed by the facilitator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

/// One supported `(scheme, network)` pair from `GET /supported`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupportedKind {
    /// Protocol version (1 or 2).
    pub x402_version: u32,
    /// Scheme name (`exact`, ...).
    pub scheme: String,
    /// Network id (CAIP-2 in v2, legacy name in v1).
    pub network: String,
    /// Optional scheme-specific extra.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Value>,
}

/// `GET /supported` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SupportedResponse {
    /// Supported kinds.
    #[serde(default)]
    pub kinds: Vec<SupportedKind>,
    /// Supported extensions, opaque here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
    /// Signer addresses per network, opaque here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signers: Option<Value>,
}

/// Remote facilitator HTTP client.
#[derive(Debug, Clone)]
pub struct FacilitatorClient {
    base_url: String,
    verify_path: String,
    settle_path: String,
    supported_path: String,
    client: reqwest::Client,
}

impl FacilitatorClient {
    /// Client for `base_url` (e.g. `https://x402.org/facilitator`) with the
    /// default 90-second timeout and `/verify`, `/settle`, `/supported` paths.
    pub fn new(base_url: impl Into<String>) -> Result<Self, X402Error> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(DEFAULT_FACILITATOR_TIMEOUT_SECS))
            .build()
            .map_err(|e| X402Error::Http(e.to_string()))?;
        Self::with_client(base_url, client)
    }

    /// Client for the public testnet facilitator (`https://x402.org/facilitator`).
    pub fn testnet() -> Result<Self, X402Error> {
        Self::new(DEFAULT_FACILITATOR_URL)
    }

    /// Build a client around a caller-provided `reqwest::Client`.
    pub fn with_client(
        base_url: impl Into<String>,
        client: reqwest::Client,
    ) -> Result<Self, X402Error> {
        let base_url = base_url.into();
        let trimmed = base_url.trim_end_matches('/').to_string();
        reqwest::Url::parse(&trimmed)
            .map_err(|e| X402Error::Http(format!("invalid facilitator URL {base_url:?}: {e}")))?;
        Ok(Self {
            base_url: trimmed,
            verify_path: "/verify".to_string(),
            settle_path: "/settle".to_string(),
            supported_path: "/supported".to_string(),
            client,
        })
    }

    /// Override the endpoint paths (e.g. CDP prefix or a custom deployment).
    #[must_use]
    pub fn with_paths(
        mut self,
        verify_path: impl Into<String>,
        settle_path: impl Into<String>,
        supported_path: impl Into<String>,
    ) -> Self {
        self.verify_path = verify_path.into();
        self.settle_path = settle_path.into();
        self.supported_path = supported_path.into();
        self
    }

    /// The configured base URL (without trailing slash).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn endpoint(&self, path: &str) -> Result<String, X402Error> {
        let path = path.trim_start_matches('/');
        let url = if path.is_empty() {
            self.base_url.clone()
        } else {
            format!("{}/{path}", self.base_url)
        };
        reqwest::Url::parse(&url)
            .map_err(|e| X402Error::Http(format!("invalid facilitator endpoint {url:?}: {e}")))?;
        Ok(url)
    }

    /// `POST /verify` — read-only validation of `payload` against `requirements`.
    pub async fn verify(
        &self,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<VerifyResponse, X402Error> {
        let request = FacilitatorRequest {
            x402_version: payload.x402_version,
            payment_payload: payload.clone(),
            payment_requirements: requirements.clone(),
        };
        let url = self.endpoint(&self.verify_path)?;
        let response = self
            .client
            .post(&url)
            .json(&request)
            .send()
            .await
            .map_err(|e| X402Error::Http(format!("facilitator verify: {e}")))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|e| X402Error::Http(format!("facilitator verify: {e}")))?;
        if !status.is_success() {
            return Err(X402Error::Facilitator {
                status: status.as_u16(),
                message: truncate(&text),
            });
        }
        serde_json::from_str(&text)
            .map_err(|e| X402Error::Json(format!("facilitator verify response: {e}")))
    }

    /// `POST /settle` — broadcast and confirm the payment; returns the
    /// settlement response (`success`, `transaction`, `network`, errors).
    pub async fn settle(
        &self,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<SettlementResponse, X402Error> {
        let request = FacilitatorRequest {
            x402_version: payload.x402_version,
            payment_payload: payload.clone(),
            payment_requirements: requirements.clone(),
        };
        let url = self.endpoint(&self.settle_path)?;
        let response = self
            .client
            .post(&url)
            .json(&request)
            .send()
            .await
            .map_err(|e| X402Error::Http(format!("facilitator settle: {e}")))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|e| X402Error::Http(format!("facilitator settle: {e}")))?;
        if !status.is_success() {
            return Err(X402Error::Facilitator {
                status: status.as_u16(),
                message: truncate(&text),
            });
        }
        // Accept either a raw settlement object or a base64 header-wrapped one
        // (some facilitators echo `PAYMENT-RESPONSE`); plain JSON is standard.
        serde_json::from_str(&text)
            .or_else(|_| decode_payment_response(text.trim()))
            .map_err(|e| X402Error::Json(format!("facilitator settle response: {e}")))
    }

    /// `GET /supported` — advertised kinds, extensions, and signers.
    pub async fn supported(&self) -> Result<SupportedResponse, X402Error> {
        let url = self.endpoint(&self.supported_path)?;
        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| X402Error::Http(format!("facilitator supported: {e}")))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|e| X402Error::Http(format!("facilitator supported: {e}")))?;
        if !status.is_success() {
            return Err(X402Error::Facilitator {
                status: status.as_u16(),
                message: truncate(&text),
            });
        }
        serde_json::from_str(&text)
            .map_err(|e| X402Error::Json(format!("facilitator supported response: {e}")))
    }
}

fn truncate(text: &str) -> String {
    text.chars().take(300).collect()
}

/// In-process facilitator: local verification plus self-submitted EIP-1559
/// settlement with the payee's own facilitator key.
///
/// Holds no user funds; the key only pays gas for the EIP-3009 call. Verify
/// checks the configured chain/token match the asked requirements before
/// delegating to [`verify_payment`]. Replay protection is still the caller's
/// responsibility (the middleware nonce store).
pub struct LocalFacilitator {
    rpc_url: String,
    chain_id: u64,
    usdc_address: String,
    facilitator_key: SecretKey,
}

impl LocalFacilitator {
    /// Configure the RPC endpoint, expected chain id, USDC contract, and the
    /// gas-paying facilitator key.
    pub fn new(
        rpc_url: impl Into<String>,
        chain_id: u64,
        usdc_address: impl Into<String>,
        facilitator_key: SecretKey,
    ) -> Self {
        Self {
            rpc_url: rpc_url.into(),
            chain_id,
            usdc_address: usdc_address.into(),
            facilitator_key,
        }
    }

    /// Verify `payload` against `requirements` for this facilitator's chain
    /// and token (no network I/O).
    pub fn verify(
        &self,
        requirements: &PaymentRequirements,
        payload: &PaymentPayload,
        now_unix: u64,
    ) -> Result<Authorization, X402Error> {
        let chain_id = chain_id_from_network(&requirements.network)
            .ok_or_else(|| X402Error::UnsupportedNetwork(requirements.network.clone()))?;
        if chain_id != self.chain_id {
            return Err(X402Error::NetworkMismatch {
                network: requirements.network.clone(),
                expected_chain: self.chain_id,
                actual_chain: chain_id,
            });
        }
        let expected_asset = parse_address(&self.usdc_address)?;
        let actual_asset = parse_address(&requirements.asset)?;
        if expected_asset != actual_asset {
            return Err(X402Error::AssetMismatch {
                expected: crate::sig::format_address(&expected_asset),
                actual: crate::sig::format_address(&actual_asset),
            });
        }
        parse_u256_decimal(&requirements.amount)?;
        verify_payment(requirements, payload, now_unix)
    }

    /// Self-settle a verified authorization (broadcasts and waits for the
    /// receipt); returns the transaction hash.
    pub async fn settle(
        &self,
        auth: &Authorization,
        signature: &[u8; 65],
    ) -> Result<String, X402Error> {
        settle_transfer_with_authorization(
            &self.rpc_url,
            self.chain_id,
            &self.usdc_address,
            &self.facilitator_key,
            auth,
            signature,
        )
        .await
    }

    /// Convenience: settle straight from a [`PaymentPayload`]'s signature.
    pub async fn settle_payload(&self, payload: &PaymentPayload) -> Result<String, X402Error> {
        let signature = signature_from_hex(&payload.payload.signature)?;
        self.settle(&payload.payload.authorization, &signature)
            .await
    }
}

#[async_trait]
impl crate::middleware::Settler for LocalFacilitator {
    async fn settle(
        &self,
        auth: &Authorization,
        signature: &[u8; 65],
    ) -> Result<String, X402Error> {
        LocalFacilitator::settle(self, auth, signature).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};

    use super::*;
    use crate::eip712::{DomainInfo, USDC_BASE_SEPOLIA, authorization_digest};
    use crate::headers::encode_payment_signature;
    use crate::sig::{sign_digest_bytes, signature_to_hex};
    use crate::test_util::{
        SAMPLE_PAY_TO, base_sepolia_requirements, sample_authorization, signing_key,
    };
    use crate::types::ExactPayload;

    const NOW: u64 = 1_740_672_100;

    fn sample_payload_and_requirements() -> (PaymentPayload, PaymentRequirements) {
        let requirements = base_sepolia_requirements();
        let domain = DomainInfo::from_requirements(&requirements).expect("domain");
        let auth = sample_authorization(NOW);
        let digest = authorization_digest(&domain, &auth).expect("digest");
        let sig = sign_digest_bytes(&signing_key(), &digest).expect("sign");
        let payload = PaymentPayload::v2(
            requirements.clone(),
            ExactPayload {
                signature: signature_to_hex(&sig),
                authorization: auth,
            },
        );
        (payload, requirements)
    }

    #[derive(Clone, Default)]
    struct MockFacilitator {
        last_verify: Arc<Mutex<Option<FacilitatorRequest>>>,
        last_settle: Arc<Mutex<Option<FacilitatorRequest>>>,
        fail_status: Option<u16>,
    }

    async fn mock_verify(
        State(state): State<MockFacilitator>,
        Json(request): Json<FacilitatorRequest>,
    ) -> Response {
        *state.last_verify.lock().expect("lock") = Some(request);
        if let Some(status) = state.fail_status {
            return (StatusCode::from_u16(status).expect("status"), "boom").into_response();
        }
        Json(serde_json::json!({
            "isValid": true,
            "payer": "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        }))
        .into_response()
    }

    async fn mock_settle(
        State(state): State<MockFacilitator>,
        Json(request): Json<FacilitatorRequest>,
    ) -> Response {
        *state.last_settle.lock().expect("lock") = Some(request);
        if let Some(status) = state.fail_status {
            return (StatusCode::from_u16(status).expect("status"), "boom").into_response();
        }
        Json(serde_json::json!({
            "success": true,
            "transaction": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "network": "eip155:84532",
            "payer": "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        }))
        .into_response()
    }

    async fn mock_supported() -> Json<Value> {
        Json(serde_json::json!({
            "kinds": [
                {"x402Version": 2, "scheme": "exact", "network": "eip155:84532"},
                {"x402Version": 1, "scheme": "exact", "network": "base-sepolia"}
            ],
            "extensions": [],
            "signers": {"eip155:*": []}
        }))
    }

    async fn spawn_facilitator(state: MockFacilitator) -> String {
        let app = Router::new()
            .route("/verify", post(mock_verify))
            .route("/settle", post(mock_settle))
            .route("/supported", get(mock_supported))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock facilitator");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[test]
    fn response_shapes_parse_from_wire_json() {
        let verify: VerifyResponse = serde_json::from_str(
            r#"{"isValid":false,"invalidReason":"invalid_network","invalidMessage":"nope"}"#,
        )
        .expect("verify response");
        assert!(!verify.is_valid);
        assert_eq!(verify.invalid_reason.as_deref(), Some("invalid_network"));
        assert_eq!(verify.invalid_message.as_deref(), Some("nope"));
        assert!(verify.payer.is_none());

        let supported: SupportedResponse = serde_json::from_str(
            r#"{"kinds":[{"x402Version":2,"scheme":"exact","network":"eip155:84532","extra":{"name":"USDC"}}],"signers":{"eip155:*":["0xabc"]}}"#,
        )
        .expect("supported response");
        assert_eq!(supported.kinds.len(), 1);
        assert_eq!(supported.kinds[0].x402_version, 2);
        assert_eq!(supported.kinds[0].scheme, "exact");
        assert_eq!(supported.kinds[0].network, "eip155:84532");
        assert!(supported.extensions.is_none());
        assert!(supported.signers.is_some());

        let (payload, requirements) = sample_payload_and_requirements();
        let request = FacilitatorRequest {
            x402_version: payload.x402_version,
            payment_payload: payload,
            payment_requirements: requirements,
        };
        let value = serde_json::to_value(&request).expect("request json");
        assert_eq!(value["x402Version"], 2);
        assert!(value["paymentPayload"]["accepted"].is_object());
        assert_eq!(value["paymentRequirements"]["amount"], "10000");
    }

    #[tokio::test]
    async fn client_calls_verify_settle_supported() {
        let state = MockFacilitator::default();
        let last_verify = state.last_verify.clone();
        let last_settle = state.last_settle.clone();
        let base = spawn_facilitator(state).await;

        // Trailing slash on the base URL is tolerated.
        let client = FacilitatorClient::new(format!("{base}/")).expect("client");
        assert_eq!(client.base_url(), base.as_str());

        let (payload, requirements) = sample_payload_and_requirements();
        let verify = client
            .verify(&payload, &requirements)
            .await
            .expect("verify");
        assert!(verify.is_valid);
        let captured = last_verify
            .lock()
            .expect("lock")
            .clone()
            .expect("verify request captured");
        assert_eq!(captured.x402_version, 2);
        assert_eq!(captured.payment_payload, payload);
        assert_eq!(captured.payment_requirements, requirements);

        let settlement = client
            .settle(&payload, &requirements)
            .await
            .expect("settle");
        assert!(settlement.success);
        assert_eq!(settlement.network, "eip155:84532");
        assert!(
            last_settle
                .lock()
                .expect("lock")
                .as_ref()
                .is_some_and(|request| request.payment_payload == payload)
        );

        let supported = client.supported().await.expect("supported");
        assert_eq!(supported.kinds.len(), 2);
        assert_eq!(supported.kinds[1].x402_version, 1);
        assert_eq!(supported.kinds[1].network, "base-sepolia");
    }

    #[tokio::test]
    async fn client_custom_paths_and_error_status() {
        let state = MockFacilitator {
            fail_status: Some(503),
            ..MockFacilitator::default()
        };
        let base = spawn_facilitator(state).await;
        let client = FacilitatorClient::new(base).expect("client").with_paths(
            "/verify",
            "/settle",
            "/supported",
        );
        let (payload, requirements) = sample_payload_and_requirements();
        let err = client
            .verify(&payload, &requirements)
            .await
            .expect_err("503");
        match err {
            X402Error::Facilitator { status, message } => {
                assert_eq!(status, 503);
                assert!(message.contains("boom"), "{message}");
            }
            other => panic!("expected Facilitator error, got {other:?}"),
        }
    }

    #[test]
    fn client_rejects_invalid_base_url() {
        assert!(matches!(
            FacilitatorClient::new("not a url"),
            Err(X402Error::Http(_))
        ));
        let client = FacilitatorClient::new("https://x402.org/facilitator").expect("client");
        assert_eq!(
            client.endpoint("/verify").expect("endpoint"),
            "https://x402.org/facilitator/verify"
        );
    }

    #[test]
    fn local_facilitator_checks_chain_and_asset_then_verifies() {
        let (payload, requirements) = sample_payload_and_requirements();
        let key_bytes = hex::decode(crate::test_util::TEST_PRIVATE_KEY).expect("key hex");
        let secret = SecretKey::from_slice(&key_bytes).expect("secret");
        let facilitator =
            LocalFacilitator::new("http://127.0.0.1:1", 84532, USDC_BASE_SEPOLIA, secret);
        let auth = facilitator
            .verify(&requirements, &payload, NOW)
            .expect("verify");
        assert_eq!(auth.to, SAMPLE_PAY_TO);

        let wrong_chain = LocalFacilitator::new(
            "http://127.0.0.1:1",
            8453,
            USDC_BASE_SEPOLIA,
            SecretKey::from_slice(
                &hex::decode(crate::test_util::TEST_PRIVATE_KEY).expect("key hex"),
            )
            .expect("secret"),
        );
        assert!(matches!(
            wrong_chain.verify(&requirements, &payload, NOW),
            Err(X402Error::NetworkMismatch { .. })
        ));
    }

    #[test]
    fn encoded_payment_signature_helper_decodes() {
        // Guards the fixtures used above: the v2 header round-trips.
        let (payload, _) = sample_payload_and_requirements();
        let header = encode_payment_signature(&payload).expect("header");
        assert_eq!(
            crate::headers::decode_payment_signature(&header).expect("decode"),
            payload
        );
    }
}
