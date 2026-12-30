//! End-to-end HTTP tests: local axum payee server + payer client.
//!
//! Covers the v2 canonical flow (402 with `PAYMENT-REQUIRED` → approve → sign
//! → retry with `PAYMENT-SIGNATURE` → 200 with `PAYMENT-RESPONSE`), replay
//! rejection via the nonce store, approval denial without signing, and the v1
//! body-challenge / `X-PAYMENT` compatibility path. Settlement is a dummy
//! [`Settler`] returning a fixed tx hash — no chain I/O.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Router, middleware};
use k256::ecdsa::SigningKey;
use x402::{
    Authorization, ChallengeBuilder, EIP712_DOMAIN_TYPEHASH, Extra, FnApproval, InMemoryNonceStore,
    NETWORK_BASE_SEPOLIA, PAYMENT_REQUIRED_HEADER, PAYMENT_RESPONSE_HEADER,
    PAYMENT_SIGNATURE_HEADER, PaymentPayload, PaymentRequirements, PaymentSigner, PaywallState,
    SettlementResponse, Settler, X_PAYMENT_HEADER, X_PAYMENT_RESPONSE_HEADER, X402Error,
    decode_legacy_payment, decode_payment_required, decode_payment_response,
    encode_legacy_payment_response, format_address, parse_payment_required_json, pay_and_fetch,
    pay_and_fetch_traced, payment_middleware, sign_digest_bytes, signing_key_address, unix_now,
    usdc_preset, verify_payment,
};

const PAY_TO: &str = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C";
const PAYER_KEY_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const USDC_BASE_SEPOLIA: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const TX_HASH: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

struct CountingSigner {
    key: SigningKey,
    sign_calls: Arc<AtomicUsize>,
}

impl CountingSigner {
    fn new() -> Self {
        let key_bytes = hex::decode(PAYER_KEY_HEX).expect("test key hex");
        Self {
            key: SigningKey::from_slice(&key_bytes).expect("valid test key"),
            sign_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl PaymentSigner for CountingSigner {
    fn address(&self) -> [u8; 20] {
        signing_key_address(&self.key)
    }

    fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 65], X402Error> {
        self.sign_calls.fetch_add(1, Ordering::SeqCst);
        sign_digest_bytes(&self.key, digest)
    }
}

struct DummySettler {
    tx_hash: String,
    calls: Arc<AtomicUsize>,
    seen_from: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl Settler for DummySettler {
    async fn settle(
        &self,
        auth: &Authorization,
        signature: &[u8; 65],
    ) -> Result<String, X402Error> {
        assert_eq!(signature.len(), 65);
        assert_eq!(auth.value, "10000");
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen_from
            .lock()
            .expect("settler lock")
            .push(auth.from.clone());
        Ok(self.tx_hash.clone())
    }
}

async fn paid_resource() -> &'static str {
    "premium data"
}

struct PaidServer {
    url: String,
    settler_calls: Arc<AtomicUsize>,
    settler_saw_from: Arc<Mutex<Vec<String>>>,
    _task: tokio::task::JoinHandle<()>,
}

async fn spawn_paid_server() -> PaidServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    let url = format!("http://{addr}/paid");
    let builder = ChallengeBuilder::new(url.clone(), PAY_TO, "10000")
        .description("premium data")
        .mime_type("application/json");
    let settler_calls = Arc::new(AtomicUsize::new(0));
    let settler_saw_from = Arc::new(Mutex::new(Vec::new()));
    let settler = DummySettler {
        tx_hash: TX_HASH.to_string(),
        calls: settler_calls.clone(),
        seen_from: settler_saw_from.clone(),
    };
    let state = PaywallState::new(builder).with_settler(Arc::new(settler));
    let app = Router::new()
        .route("/paid", get(paid_resource))
        .layer(middleware::from_fn_with_state(state, payment_middleware));
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    PaidServer {
        url,
        settler_calls,
        settler_saw_from,
        _task: task,
    }
}

fn approval_calls() -> Arc<AtomicUsize> {
    Arc::new(AtomicUsize::new(0))
}

#[tokio::test]
async fn axum_paywall_v2_flow_and_replay() {
    let server = spawn_paid_server().await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");

    // 1. Unpaid request: 402 with a decodable PAYMENT-REQUIRED header + JSON body.
    let unpaid = client
        .get(&server.url)
        .send()
        .await
        .expect("unpaid request");
    assert_eq!(unpaid.status(), StatusCode::PAYMENT_REQUIRED);
    let challenge_header = unpaid
        .headers()
        .get(PAYMENT_REQUIRED_HEADER)
        .expect("PAYMENT-REQUIRED header")
        .to_str()
        .expect("ascii")
        .to_string();
    let challenge = decode_payment_required(&challenge_header).expect("decode challenge");
    assert_eq!(challenge.x402_version, 2);
    assert_eq!(challenge.accepts.len(), 1);
    let requirements = &challenge.accepts[0];
    assert_eq!(requirements.scheme, "exact");
    assert_eq!(requirements.network, NETWORK_BASE_SEPOLIA);
    assert_eq!(requirements.asset, USDC_BASE_SEPOLIA);
    assert_eq!(requirements.amount, "10000");
    assert_eq!(requirements.pay_to, PAY_TO);
    assert_eq!(
        challenge.resource.as_ref().map(|r| r.url.as_str()),
        Some(server.url.as_str())
    );
    let body = unpaid.text().await.expect("unpaid body");
    let body_challenge = parse_payment_required_json(&body).expect("body is JSON challenge");
    assert_eq!(body_challenge, challenge);

    // 2. Pay via the helper: approval is called once, then signing happens.
    let signer = CountingSigner::new();
    let approval_hits = approval_calls();
    type SeenTerms = Arc<Mutex<Vec<(String, String, String, String)>>>;
    let seen_terms: SeenTerms = Arc::new(Mutex::new(Vec::new()));
    let approval = FnApproval({
        let approval_hits = approval_hits.clone();
        let seen_terms = seen_terms.clone();
        move |terms: &PaymentRequirements, amount: &str, asset: &str, pay_to: &str| {
            approval_hits.fetch_add(1, Ordering::SeqCst);
            seen_terms.lock().expect("terms lock").push((
                terms.network.clone(),
                amount.to_string(),
                asset.to_string(),
                pay_to.to_string(),
            ));
            true
        }
    });
    let url = reqwest::Url::parse(&server.url).expect("url");
    let paid = pay_and_fetch_traced(&client, &url, reqwest::Method::GET, &approval, &signer)
        .await
        .expect("pay and fetch");
    assert_eq!(paid.response.status(), StatusCode::OK);
    let response_header = paid
        .response
        .headers()
        .get(PAYMENT_RESPONSE_HEADER)
        .expect("PAYMENT-RESPONSE header")
        .to_str()
        .expect("ascii")
        .to_string();
    let settlement_header = decode_payment_response(&response_header).expect("decode settlement");
    let settlement = paid.trace.settlement.clone().expect("trace settlement");
    assert_eq!(settlement, settlement_header);
    assert!(settlement.success);
    assert_eq!(settlement.transaction, TX_HASH);
    assert_eq!(settlement.network, NETWORK_BASE_SEPOLIA);
    assert_eq!(
        settlement.payer.as_deref(),
        Some(format_address(&signer.address()).as_str())
    );
    assert_eq!(settlement.amount.as_deref(), Some("10000"));

    let trace_payload = paid.trace.payload.clone().expect("trace payload");
    assert_eq!(trace_payload.x402_version, 2);
    assert_eq!(trace_payload.accepted.as_ref(), Some(requirements));
    assert_eq!(
        paid.trace.payment_header_name.as_deref(),
        Some(PAYMENT_SIGNATURE_HEADER)
    );
    assert!(paid.trace.payment_header_value.is_some());
    assert!(paid.trace.settlement_header.is_some());

    assert_eq!(approval_hits.load(Ordering::SeqCst), 1);
    assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 1);
    assert_eq!(server.settler_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        server.settler_saw_from.lock().expect("lock").as_slice(),
        &[format_address(&signer.address())]
    );
    let terms = seen_terms.lock().expect("terms lock").clone();
    assert_eq!(
        terms,
        vec![(
            NETWORK_BASE_SEPOLIA.to_string(),
            "10000".to_string(),
            USDC_BASE_SEPOLIA.to_string(),
            PAY_TO.to_string(),
        )]
    );
    assert_eq!(
        paid.response.text().await.expect("paid body"),
        "premium data"
    );

    // 3. Replay of the exact same payment header is rejected by the nonce store.
    let payment_header = paid
        .trace
        .payment_header_value
        .clone()
        .expect("payment header value");
    let replay = client
        .get(&server.url)
        .header(PAYMENT_SIGNATURE_HEADER, payment_header)
        .send()
        .await
        .expect("replay request");
    assert_eq!(replay.status(), StatusCode::PAYMENT_REQUIRED);
    let failure_header = replay
        .headers()
        .get(PAYMENT_RESPONSE_HEADER)
        .expect("failure PAYMENT-RESPONSE")
        .to_str()
        .expect("ascii")
        .to_string();
    let failure = decode_payment_response(&failure_header).expect("decode failure");
    assert!(!failure.success);
    assert_eq!(
        failure.error_reason.as_deref(),
        Some("invalid_exact_evm_payload_authorization_nonce_used")
    );
    let replay_body = replay.text().await.expect("replay body");
    let replay_challenge = parse_payment_required_json(&replay_body).expect("replay challenge");
    assert!(
        replay_challenge
            .error
            .as_deref()
            .unwrap_or("")
            .contains("already used"),
        "error field should explain the replay: {:?}",
        replay_challenge.error
    );
    assert_eq!(
        server.settler_calls.load(Ordering::SeqCst),
        1,
        "replay must not trigger a second settlement"
    );
}

#[tokio::test]
async fn approval_denied_does_not_sign_or_settle() {
    let server = spawn_paid_server().await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let signer = CountingSigner::new();
    let approval_hits = approval_calls();
    let approval = FnApproval({
        let approval_hits = approval_hits.clone();
        move |_terms: &PaymentRequirements, _amount: &str, _asset: &str, _pay_to: &str| {
            approval_hits.fetch_add(1, Ordering::SeqCst);
            false
        }
    });
    let url = reqwest::Url::parse(&server.url).expect("url");
    let result = pay_and_fetch(&client, &url, reqwest::Method::GET, &approval, &signer).await;
    match result {
        Err(X402Error::ApprovalDenied) => {}
        Err(other) => panic!("expected ApprovalDenied, got {other:?}"),
        Ok(response) => panic!("expected ApprovalDenied, got {}", response.status()),
    }
    assert_eq!(approval_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        signer.sign_calls.load(Ordering::SeqCst),
        0,
        "denied payment must not be signed"
    );
    assert_eq!(server.settler_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn axum_paywall_honors_shared_nonce_store() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let url = format!("http://{addr}/paid");
    let shared: Arc<Mutex<dyn x402::NonceStore>> = Arc::new(Mutex::new(InMemoryNonceStore::new()));
    let builder = ChallengeBuilder::new(url.clone(), PAY_TO, "10000");
    let state = PaywallState::new(builder).with_nonce_store(shared.clone());
    let app = Router::new()
        .route("/paid", get(paid_resource))
        .layer(middleware::from_fn_with_state(state, payment_middleware));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let signer = CountingSigner::new();
    let approval = FnApproval(|_: &PaymentRequirements, _: &str, _: &str, _: &str| true);
    let parsed_url = reqwest::Url::parse(&url).expect("url");
    let paid = pay_and_fetch_traced(
        &client,
        &parsed_url,
        reqwest::Method::GET,
        &approval,
        &signer,
    )
    .await
    .expect("pay");
    assert_eq!(paid.response.status(), StatusCode::OK);
    // No settler configured: the response is passed through untouched.
    assert!(
        paid.response
            .headers()
            .get(PAYMENT_RESPONSE_HEADER)
            .is_none()
    );
    let nonce = paid
        .trace
        .payload
        .as_ref()
        .expect("payload")
        .payload
        .authorization
        .nonce
        .clone();
    assert!(
        !shared.lock().expect("lock").check_and_mark(&nonce),
        "middleware must consume the nonce in the shared store"
    );
}

// ── v1 body challenge compatibility ─────────────────────────────────────────

fn legacy_requirements(resource_url: &str) -> PaymentRequirements {
    PaymentRequirements {
        scheme: "exact".to_string(),
        network: "base-sepolia".to_string(),
        asset: USDC_BASE_SEPOLIA.to_string(),
        amount: "10000".to_string(),
        pay_to: PAY_TO.to_string(),
        max_timeout_seconds: 60,
        resource: Some(resource_url.to_string()),
        description: Some("legacy resource".to_string()),
        mime_type: Some("application/json".to_string()),
        extra: Some(Extra::new("USDC", "2")),
    }
}

async fn legacy_handler(State(resource_url): State<String>, request: Request) -> Response {
    let requirements = legacy_requirements(&resource_url);
    if let Some(value) = request.headers().get(X_PAYMENT_HEADER) {
        let text = match value.to_str() {
            Ok(text) => text,
            Err(error) => return (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
        };
        let payload = match decode_legacy_payment(text) {
            Ok(payload) => payload,
            Err(error) => {
                return (StatusCode::PAYMENT_REQUIRED, error.to_string()).into_response();
            }
        };
        let auth = match verify_payment(&requirements, &payload, unix_now()) {
            Ok(auth) => auth,
            Err(error) => {
                return (StatusCode::PAYMENT_REQUIRED, error.to_string()).into_response();
            }
        };
        let settlement = SettlementResponse {
            success: true,
            transaction: TX_HASH.to_string(),
            network: requirements.network.clone(),
            error_reason: None,
            error_message: None,
            payer: Some(auth.from),
            amount: Some(auth.value),
        };
        let mut response = (StatusCode::OK, "legacy ok").into_response();
        let encoded = encode_legacy_payment_response(&settlement).expect("encode v1 response");
        response.headers_mut().insert(
            X_PAYMENT_RESPONSE_HEADER,
            HeaderValue::from_str(&encoded).expect("header value"),
        );
        response
    } else {
        // A genuine v1 body: x402Version 1, legacy network name,
        // maxAmountRequired, nested resource.
        let body = format!(
            r#"{{"x402Version":1,"error":"X-PAYMENT header is required","accepts":[{{"scheme":"exact","network":"base-sepolia","maxAmountRequired":"10000","resource":"{resource_url}","description":"legacy resource","mimeType":"application/json","payTo":"{PAY_TO}","maxTimeoutSeconds":60,"asset":"{USDC_BASE_SEPOLIA}","extra":{{"name":"USDC","version":"2"}}}}]}}"#
        );
        (
            StatusCode::PAYMENT_REQUIRED,
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response()
    }
}

#[tokio::test]
async fn axum_v1_body_challenge_uses_x_payment_header() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let resource_url = format!("http://{addr}/legacy");
    let app = Router::new()
        .route("/legacy", get(legacy_handler))
        .with_state(resource_url.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let signer = CountingSigner::new();
    let approval = FnApproval(|_: &PaymentRequirements, _: &str, _: &str, _: &str| true);
    let url = reqwest::Url::parse(&resource_url).expect("url");
    let paid = pay_and_fetch_traced(&client, &url, reqwest::Method::GET, &approval, &signer)
        .await
        .expect("legacy pay");
    assert_eq!(paid.response.status(), StatusCode::OK);
    assert_eq!(
        paid.trace.payment_header_name.as_deref(),
        Some(X_PAYMENT_HEADER)
    );
    let payload: &PaymentPayload = paid.trace.payload.as_ref().expect("payload");
    assert_eq!(payload.x402_version, 1);
    assert_eq!(payload.scheme.as_deref(), Some("exact"));
    assert_eq!(payload.network.as_deref(), Some("base-sepolia"));
    assert!(payload.accepted.is_none());

    let settlement = paid.trace.settlement.clone().expect("v1 settlement");
    assert!(settlement.success);
    assert_eq!(settlement.transaction, TX_HASH);
    assert_eq!(
        paid.response
            .headers()
            .get(X_PAYMENT_RESPONSE_HEADER)
            .expect("X-PAYMENT-RESPONSE header")
            .to_str()
            .expect("ascii"),
        encode_legacy_payment_response(&settlement).expect("encode")
    );
    assert_eq!(paid.response.text().await.expect("body"), "legacy ok");
    assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 1);

    // The body challenge itself still decodes as a PaymentRequired.
    let challenge_body = client
        .get(&resource_url)
        .send()
        .await
        .expect("unpaid legacy")
        .text()
        .await
        .expect("body");
    let challenge = parse_payment_required_json(&challenge_body).expect("v1 challenge");
    assert_eq!(challenge.x402_version, 1);
    assert_eq!(challenge.accepts[0].amount, "10000");
    assert_eq!(challenge.accepts[0].network, "base-sepolia");

    // Fixture sanity: preset + digest typehash constants are re-exported.
    let preset = usdc_preset(84532).expect("base sepolia preset");
    assert_eq!(preset.asset, USDC_BASE_SEPOLIA);
    assert_eq!(EIP712_DOMAIN_TYPEHASH[0], 0x8b);
}

// ── Settlement ordering + bounded challenge body ─────────────────────────────

struct OrderingSettler {
    calls: Arc<AtomicUsize>,
    handler_hits: Arc<AtomicUsize>,
    hits_at_settle: Arc<Mutex<Vec<usize>>>,
    fail: bool,
}

#[async_trait]
impl Settler for OrderingSettler {
    async fn settle(
        &self,
        _auth: &Authorization,
        _signature: &[u8; 65],
    ) -> Result<String, X402Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.hits_at_settle
            .lock()
            .expect("hits lock")
            .push(self.handler_hits.load(Ordering::SeqCst));
        if self.fail {
            Err(X402Error::SimulationFailed("simulated revert".into()))
        } else {
            Ok(TX_HASH.to_string())
        }
    }
}

async fn counted_paid_resource(State(hits): State<Arc<AtomicUsize>>) -> &'static str {
    hits.fetch_add(1, Ordering::SeqCst);
    "served"
}

async fn spawn_ordering_server(
    fail: bool,
) -> (
    String,
    reqwest::Client,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<usize>>>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let url = format!("http://{addr}/paid");
    let builder = ChallengeBuilder::new(url.clone(), PAY_TO, "10000");
    let calls = Arc::new(AtomicUsize::new(0));
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_at_settle = Arc::new(Mutex::new(Vec::new()));
    let settler = OrderingSettler {
        calls: Arc::clone(&calls),
        handler_hits: Arc::clone(&hits),
        hits_at_settle: Arc::clone(&hits_at_settle),
        fail,
    };
    let state = PaywallState::new(builder.clone()).with_settler(Arc::new(settler));
    let app = Router::new()
        .route("/paid", get(counted_paid_resource))
        .layer(middleware::from_fn_with_state(state, payment_middleware))
        .with_state(Arc::clone(&hits));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    (url, client, calls, hits, hits_at_settle)
}

#[tokio::test]
async fn axum_paywall_settles_before_running_the_handler() {
    let (url, client, calls, hits, hits_at_settle) = spawn_ordering_server(false).await;
    let requirements = ChallengeBuilder::new(url.clone(), PAY_TO, "10000").build_requirements();
    let signer = CountingSigner::new();
    let (_payload, header) =
        x402::build_payment_payload(&requirements, &signer, unix_now()).expect("payload");
    let response = client
        .get(&url)
        .header(PAYMENT_SIGNATURE_HEADER, header)
        .send()
        .await
        .expect("paid request");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(PAYMENT_RESPONSE_HEADER).is_some());
    assert_eq!(response.text().await.expect("body"), "served");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        hits_at_settle.lock().expect("hits lock").as_slice(),
        &[0],
        "settle must run before the resource handler"
    );
}

#[tokio::test]
async fn axum_paywall_settlement_failure_never_serves_the_resource() {
    let (url, client, calls, hits, hits_at_settle) = spawn_ordering_server(true).await;
    let requirements = ChallengeBuilder::new(url.clone(), PAY_TO, "10000").build_requirements();
    let signer = CountingSigner::new();
    let (_payload, header) =
        x402::build_payment_payload(&requirements, &signer, unix_now()).expect("payload");
    let response = client
        .get(&url)
        .header(PAYMENT_SIGNATURE_HEADER, header)
        .send()
        .await
        .expect("paid request");
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "handler must not run when settlement fails"
    );
    assert_eq!(hits_at_settle.lock().expect("hits lock").as_slice(), &[0]);
    let settlement_header = response
        .headers()
        .get(PAYMENT_RESPONSE_HEADER)
        .expect("failure PAYMENT-RESPONSE")
        .to_str()
        .expect("ascii");
    let settlement = decode_payment_response(settlement_header).expect("decode failure");
    assert!(!settlement.success);
}

async fn huge_challenge_body() -> Response {
    (StatusCode::PAYMENT_REQUIRED, vec![b'x'; 2 * 1024 * 1024]).into_response()
}

#[tokio::test]
async fn parse_challenge_response_bounds_body_size() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app = Router::new().route("/huge", get(huge_challenge_body));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let response = client
        .get(format!("http://{addr}/huge"))
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    let err = x402::parse_challenge_response(response)
        .await
        .expect_err("oversized challenge body must be rejected");
    assert!(
        matches!(
            err,
            X402Error::BodyTooLarge { limit } if limit == x402::MAX_RESPONSE_BODY_BYTES
        ),
        "expected BodyTooLarge, got {err:?}"
    );
}
