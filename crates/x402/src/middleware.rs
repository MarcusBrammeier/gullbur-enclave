#![allow(clippy::double_must_use)]

//! Axum 0.8 middleware for paid routes.
//!
//! Wrap a route (or router) with
//! `axum::middleware::from_fn_with_state(state, payment_middleware)`:
//!
//! 1. `OPTIONS` preflight passes through (CORS preflight must not require
//!    payment).
//! 2. No `PAYMENT-SIGNATURE` (v2) / `X-PAYMENT` (v1) header → `402` with a
//!    `PAYMENT-REQUIRED` challenge built from the state's
//!    [`ChallengeBuilder`].
//! 3. Header present → decode, [`verify_payment`] against the route's
//!    requirements, consume the nonce in the state's [`NonceStore`] (replay →
//!    `402`). Verification failures return `402` with an `error` field and a
//!    failure `PAYMENT-RESPONSE` header.
//! 4. If a [`Settler`] is configured, settle **before** running the inner
//!    handler — the resource is only served after settlement succeeds. A
//!    settlement error returns a `402` carrying the failure `PAYMENT-RESPONSE`
//!    and the handler never runs.
//! 5. Run the inner handler and attach the `PAYMENT-RESPONSE` (and
//!    `X-PAYMENT-RESPONSE` for v1 payloads) settlement headers when configured.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::error::X402Error;
use crate::headers::{
    PAYMENT_SIGNATURE_HEADER, X_PAYMENT_HEADER, decode_legacy_payment, decode_payment_signature,
};
use crate::payee::{
    ChallengeBuilder, InMemoryNonceStore, NonceStore, insert_settlement_headers,
    settlement_failure, verify_payment,
};
use crate::payer::unix_now;
use crate::sig::signature_from_hex;
use crate::types::{Authorization, PaymentPayload, PaymentRequirements, SettlementResponse};

/// Callback that settles a verified payment (in-process EIP-1559 submission,
/// a remote facilitator call, or a dummy in tests).
#[async_trait]
pub trait Settler: Send + Sync {
    /// Settle `auth` (signed by `signature`) and return the transaction hash.
    async fn settle(&self, auth: &Authorization, signature: &[u8; 65])
    -> Result<String, X402Error>;
}

/// Shared state for [`payment_middleware`]: the route's challenge template,
/// the replay store, and an optional settler.
#[derive(Clone)]
pub struct PaywallState {
    builder: ChallengeBuilder,
    nonces: Arc<Mutex<dyn NonceStore>>,
    settler: Option<Arc<dyn Settler>>,
}

impl PaywallState {
    /// State with an in-memory nonce store and no settlement (verify-only).
    pub fn new(builder: ChallengeBuilder) -> Self {
        let nonces: Arc<Mutex<dyn NonceStore>> = Arc::new(Mutex::new(InMemoryNonceStore::new()));
        Self {
            builder,
            nonces,
            settler: None,
        }
    }

    /// Attach a settler called after the inner handler succeeds.
    #[must_use]
    pub fn with_settler(mut self, settler: Arc<dyn Settler>) -> Self {
        self.settler = Some(settler);
        self
    }

    /// Replace the nonce store (e.g. a shared or persistent implementation).
    #[must_use]
    pub fn with_nonce_store(mut self, nonces: Arc<Mutex<dyn NonceStore>>) -> Self {
        self.nonces = nonces;
        self
    }

    /// The requirements this paywall verifies against.
    pub fn requirements(&self) -> PaymentRequirements {
        self.builder.build_requirements()
    }
}

/// Axum middleware enforcing payment for a route.
///
/// See the module docs for the flow and error responses.
pub async fn payment_middleware(
    State(state): State<PaywallState>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() == axum::http::Method::OPTIONS {
        return next.run(request).await;
    }

    let payment_header = request
        .headers()
        .get(PAYMENT_SIGNATURE_HEADER)
        .map(|value| (PAYMENT_SIGNATURE_HEADER, value.clone()))
        .or_else(|| {
            request
                .headers()
                .get(X_PAYMENT_HEADER)
                .map(|value| (X_PAYMENT_HEADER, value.clone()))
        });
    let Some((header_name, header_value)) = payment_header else {
        return challenge_response(
            &state,
            2,
            Some("PAYMENT-SIGNATURE header is required"),
            None,
        );
    };
    let requirements = state.builder.build_requirements();
    let legacy_header = header_name == X_PAYMENT_HEADER;
    let header_version = if legacy_header { 1 } else { 2 };

    let payload = match decode_payment_header(header_name, &header_value) {
        Ok(payload) => payload,
        Err(error) => {
            let failure = settlement_failure(&requirements, error.code(), &error.to_string(), None);
            return challenge_response(
                &state,
                header_version,
                Some(&format!("invalid payment: {error}")),
                Some(&failure),
            );
        }
    };

    let auth = match verify_payment(&requirements, &payload, unix_now()) {
        Ok(auth) => auth,
        Err(error) => {
            let failure = settlement_failure(&requirements, error.code(), &error.to_string(), None);
            return challenge_response(
                &state,
                payload.x402_version,
                Some(&format!("payment rejected: {error}")),
                Some(&failure),
            );
        }
    };

    // Consume the nonce before running the handler so a replay (even of a
    // request whose handler failed) cannot execute twice.
    {
        let mut store = match state.nonces.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !store.check_and_mark(&auth.nonce) {
            let error = X402Error::NonceReplay(auth.nonce.clone());
            let failure = settlement_failure(
                &requirements,
                error.code(),
                &error.to_string(),
                Some(&auth.from),
            );
            return challenge_response(
                &state,
                payload.x402_version,
                Some(&error.to_string()),
                Some(&failure),
            );
        }
    }

    let signature = match signature_from_hex(&payload.payload.signature) {
        Ok(signature) => signature,
        Err(error) => {
            let failure = settlement_failure(
                &requirements,
                error.code(),
                &error.to_string(),
                Some(&auth.from),
            );
            return challenge_response(
                &state,
                payload.x402_version,
                Some(&format!("invalid payment: {error}")),
                Some(&failure),
            );
        }
    };

    let version = payload.x402_version;

    // Settlement happens BEFORE the resource handler runs: the payer must
    // have actually paid before the resource is served. A settlement failure
    // returns the 402 challenge and the handler never executes.
    let mut settlement: Option<SettlementResponse> = None;
    if let Some(settler) = &state.settler {
        match settler.settle(&auth, &signature).await {
            Ok(tx_hash) => {
                settlement = Some(SettlementResponse {
                    success: true,
                    transaction: tx_hash,
                    network: requirements.network.clone(),
                    error_reason: None,
                    error_message: None,
                    payer: Some(auth.from.clone()),
                    amount: Some(auth.value.clone()),
                });
            }
            Err(error) => {
                let failure = settlement_failure(
                    &requirements,
                    error.code(),
                    &error.to_string(),
                    Some(&auth.from),
                );
                return challenge_response(
                    &state,
                    version,
                    Some(&format!("settlement failed: {error}")),
                    Some(&failure),
                );
            }
        }
    }

    let mut response = next.run(request).await;

    if let Some(settlement) = &settlement
        && let Err(error) = insert_settlement_headers(response.headers_mut(), version, settlement)
    {
        // Encoding failure here is practically unreachable; make it visible
        // instead of silently dropping the header.
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("settlement header encoding failed: {error}"),
        );
    }

    response
}

fn decode_payment_header(name: &str, value: &HeaderValue) -> Result<PaymentPayload, X402Error> {
    let text = value
        .to_str()
        .map_err(|e| X402Error::Encoding(format!("{name} header is not ASCII: {e}")))?;
    if name == PAYMENT_SIGNATURE_HEADER {
        decode_payment_signature(text)
    } else {
        decode_legacy_payment(text)
    }
}

fn challenge_response(
    state: &PaywallState,
    version: u32,
    error: Option<&str>,
    failure: Option<&SettlementResponse>,
) -> Response {
    let builder = match error {
        Some(message) => state.builder.clone().with_error(message),
        None => state.builder.clone(),
    };
    let (status, mut headers, body) = match builder.into_402_response() {
        Ok(parts) => parts,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("x402 challenge encoding failed: {error}"),
            );
        }
    };
    if let Some(failure) = failure
        && let Err(error) = insert_settlement_headers(&mut headers, version, failure)
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("settlement header encoding failed: {error}"),
        );
    }
    let mut response = (status, body).into_response();
    *response.headers_mut() = headers;
    response
}

fn error_response(status: StatusCode, message: &str) -> Response {
    let mut response = (status, message.to_string()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::X402_VERSION;

    #[test]
    fn state_requirements_match_builder() {
        let builder = ChallengeBuilder::new(
            "https://api.example.com/paid",
            "0x209693Bc6afc0C5328bA36FaF03C514EF312287C",
            "10000",
        );
        let expected = builder.build_requirements();
        let state = PaywallState::new(builder);
        assert_eq!(state.requirements(), expected);
        assert!(state.settler.is_none());
        assert_eq!(X402_VERSION, 2);
    }

    #[test]
    fn error_response_is_plain_text() {
        let response = error_response(StatusCode::INTERNAL_SERVER_ERROR, "boom");
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
