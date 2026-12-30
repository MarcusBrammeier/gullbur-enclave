#![allow(unsafe_code)]
// Test-only binary: process-global env overrides for isolated integration runs.
//! Integration tests for `vault.x402_pay` against a local axum x402 paywall.
//!
//! Covers: approval prompt (origin, summary, digest) and approved payment →
//! retry with `PAYMENT-SIGNATURE` → 200 + settlement header; denial (-32001)
//! without a retry; non-402 URL passthrough; http(s)-only / param validation;
//! and an approved request on an uninitialized vault returning -32000.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use async_trait::async_trait;
use auth_core::AuthManager;
use axum::extract::State;
use axum::routing::get;
use axum::{Router, middleware};
use serde_json::json;
use tokio::sync::RwLock;
use vault_core::approval::{ApprovalQueue, ApprovalRequest, approval_digest};
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers::VaultDispatcher;
use x402::{
    Authorization, ChallengeBuilder, InMemoryNonceStore, NETWORK_BASE_SEPOLIA, PaywallState,
    Settler, X402Error, decode_payment_response, format_address, payment_middleware,
    signing_key_address,
};
use zeroize::Zeroizing;

const PAY_TO: &str = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C";
const USDC_BASE_SEPOLIA: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const TX_HASH: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
const AMOUNT: &str = "10000";

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-x402-pay-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

fn test_seed() -> Vec<u8> {
    (0u8..64).collect()
}

fn derived_address() -> String {
    let seed_vec = test_seed();
    let seed: [u8; 64] = seed_vec.as_slice().try_into().expect("64-byte seed");
    let secret = crypto_core::keys::derive_bip44_eth_key(&seed, 0).expect("derive key");
    let signing_key = k256::ecdsa::SigningKey::from(&secret);
    format_address(&signing_key_address(&signing_key))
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
        assert_eq!(auth.value, AMOUNT);
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen_from
            .lock()
            .expect("settler lock")
            .push(auth.from.clone());
        Ok(self.tx_hash.clone())
    }
}

async fn paid_resource(State(hits): State<Arc<AtomicUsize>>) -> &'static str {
    hits.fetch_add(1, Ordering::SeqCst);
    "paid-ok"
}

async fn free_resource() -> &'static str {
    "free-ok"
}

struct PaidServer {
    url: String,
    free_url: String,
    settler_calls: Arc<AtomicUsize>,
    settler_saw_from: Arc<Mutex<Vec<String>>>,
    paid_hits: Arc<AtomicUsize>,
    _task: tokio::task::JoinHandle<()>,
}

async fn spawn_paid_server() -> PaidServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    let paid_url = format!("http://{addr}/paid");
    let free_url = format!("http://{addr}/free");

    let builder = ChallengeBuilder::new(paid_url.clone(), PAY_TO, AMOUNT)
        .description("premium data")
        .mime_type("text/plain");
    let settler_calls = Arc::new(AtomicUsize::new(0));
    let settler_saw_from = Arc::new(Mutex::new(Vec::new()));
    let settler = DummySettler {
        tx_hash: TX_HASH.to_string(),
        calls: Arc::clone(&settler_calls),
        seen_from: Arc::clone(&settler_saw_from),
    };
    let nonces: Arc<Mutex<dyn x402::NonceStore>> = Arc::new(Mutex::new(InMemoryNonceStore::new()));
    let state = PaywallState::new(builder)
        .with_nonce_store(nonces)
        .with_settler(Arc::new(settler));

    let paid_hits = Arc::new(AtomicUsize::new(0));
    let paid_app = Router::new()
        .route("/paid", get(paid_resource))
        .layer(middleware::from_fn_with_state(state, payment_middleware))
        .with_state(Arc::clone(&paid_hits));
    let app = Router::new()
        .route("/free", get(free_resource))
        .merge(paid_app);

    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    PaidServer {
        url: paid_url,
        free_url,
        settler_calls,
        settler_saw_from,
        paid_hits,
        _task: task,
    }
}

struct Harness {
    dispatcher: VaultDispatcher,
    queue: Arc<RwLock<ApprovalQueue>>,
    token: String,
    _dir: PathBuf,
}

/// The axum paywall binds to 127.0.0.1 over http; the egress policy blocks
/// loopback by default, so these tests opt in in-process (never in production).
fn allow_loopback_for_tests() {
    static ALLOW: Once = Once::new();
    ALLOW.call_once(|| unsafe {
        std::env::set_var("GULLBUR_X402_ALLOW_LOOPBACK", "1");
    });
}

async fn harness(seed_present: bool) -> Harness {
    allow_loopback_for_tests();
    let plugin_host = Arc::new(RwLock::new(PluginHost::new()));
    let seed = Arc::new(RwLock::new(if seed_present {
        Some(Zeroizing::new(test_seed()))
    } else {
        None
    }));
    let mnemonic: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
    let initialized = Arc::new(AtomicBool::new(seed_present));
    let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
    // `wait_for_approval` cancels when the auth manager is Unauthenticated.
    auth.try_biometric()
        .expect("unlock auth manager for approval");
    let capabilities = Arc::new(CapabilityAuthority::new());
    let token = capabilities.issue(auth.status());
    let dir = temp_root("beta");
    let beta_gate = Arc::new(BetaGate::new(&dir));

    let dispatcher = VaultDispatcher::new(
        plugin_host,
        seed,
        mnemonic,
        initialized,
        Arc::clone(&queue),
        Arc::clone(&auth),
        Arc::clone(&capabilities),
        beta_gate,
    );

    Harness {
        dispatcher,
        queue,
        token,
        _dir: dir,
    }
}

async fn wait_for_one_pending(queue: &Arc<RwLock<ApprovalQueue>>) -> ApprovalRequest {
    for _ in 0..400 {
        let pending = queue.read().await.list_pending();
        if pending.len() == 1 {
            return pending.into_iter().next().expect("one pending");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("approval request was never queued");
}

fn host_with_port(url: &str) -> String {
    let parsed = reqwest::Url::parse(url).expect("parse url");
    format!(
        "{}:{}",
        parsed.host_str().expect("host"),
        parsed.port().expect("explicit port")
    )
}

#[tokio::test]
async fn approved_x402_payment_signs_retries_and_returns_settlement() {
    let server = spawn_paid_server().await;
    let h = harness(true).await;
    let host = host_with_port(&server.url);
    let url = server.url.clone();
    let params = json!({
        "url": url,
        "network": "base-sepolia",
        "__capability": h.token,
    });
    let dispatcher = h.dispatcher;
    let task = tokio::spawn(async move { dispatcher.dispatch("vault.x402_pay", params).await });

    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(pending.origin, format!("x402:{host}"));
    assert_eq!(pending.method, "vault.x402_pay");
    assert_eq!(pending.description, "Approve x402 payment");
    assert_eq!(
        pending.summary.get("url").map(String::as_str),
        Some(server.url.as_str())
    );
    assert_eq!(
        pending.summary.get("host").map(String::as_str),
        Some(host.as_str())
    );
    assert_eq!(
        pending.summary.get("amount").map(String::as_str),
        Some("0.01 USDC")
    );
    assert_eq!(
        pending.summary.get("amount_atomic").map(String::as_str),
        Some(AMOUNT)
    );
    assert!(
        pending
            .summary
            .get("provenance")
            .is_some_and(|value| value.contains(&host) && value.contains(&server.url)),
        "provenance must name the challenge host and resource: {:?}",
        pending.summary.get("provenance")
    );
    assert_eq!(
        pending.summary.get("asset").map(String::as_str),
        Some(USDC_BASE_SEPOLIA)
    );
    assert_eq!(
        pending.summary.get("network").map(String::as_str),
        Some(NETWORK_BASE_SEPOLIA)
    );
    assert_eq!(
        pending.summary.get("pay_to").map(String::as_str),
        Some(PAY_TO)
    );
    assert_eq!(
        pending.summary.get("description").map(String::as_str),
        Some("premium data")
    );

    let normalized = json!({
        "url": server.url,
        "method": "GET",
        "network": NETWORK_BASE_SEPOLIA,
        "asset": USDC_BASE_SEPOLIA,
        "amount": AMOUNT,
        "pay_to": PAY_TO,
        "max_timeout_seconds": 60,
    });
    assert_eq!(
        pending.digest,
        approval_digest("vault.x402_pay", &normalized),
        "approval digest must cover the destination and selected payment terms"
    );

    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let result = task
        .await
        .expect("dispatch task")
        .expect("approved payment must succeed");
    assert_eq!(result["paid"], json!(true));
    assert_eq!(result["status"], json!(200));
    assert_eq!(result["body"].as_str().expect("body string"), "paid-ok");
    assert_eq!(result["payment"]["amount"], json!(AMOUNT));
    assert_eq!(result["payment"]["network"], json!(NETWORK_BASE_SEPOLIA));
    assert_eq!(result["payment"]["asset"], json!(USDC_BASE_SEPOLIA));
    assert_eq!(result["payment"]["pay_to"], json!(PAY_TO));
    let valid_before = result["payment"]["valid_before"]
        .as_str()
        .expect("valid_before string")
        .parse::<u64>()
        .expect("valid_before integer");
    assert!(valid_before > x402::unix_now());
    assert_eq!(result["url"], json!(server.url));

    let settlement_header = result["settlement_header"]
        .as_str()
        .expect("settlement header present")
        .to_string();
    let settlement = decode_payment_response(&settlement_header).expect("decode settlement");
    assert!(settlement.success);
    assert_eq!(settlement.transaction, TX_HASH);
    assert_eq!(settlement.network, NETWORK_BASE_SEPOLIA);
    assert_eq!(settlement.amount.as_deref(), Some(AMOUNT));
    assert_eq!(
        settlement.payer.as_deref(),
        Some(derived_address().as_str())
    );
    assert_eq!(
        result["settlement_header"],
        json!(settlement_header),
        "raw PAYMENT-RESPONSE header is returned verbatim"
    );

    assert_eq!(server.settler_calls.load(Ordering::SeqCst), 1);
    assert_eq!(server.paid_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        server.settler_saw_from.lock().expect("lock").as_slice(),
        &[derived_address()]
    );
    assert!(h.queue.read().await.list_pending().is_empty());
}

#[tokio::test]
async fn denied_x402_payment_returns_minus_32001_without_payment() {
    let server = spawn_paid_server().await;
    let h = harness(true).await;
    let params = json!({
        "url": server.url,
        "origin": "https://trusted.example",
        "__capability": h.token,
    });
    let dispatcher = h.dispatcher;
    let task = tokio::spawn(async move { dispatcher.dispatch("vault.x402_pay", params).await });

    let pending = wait_for_one_pending(&h.queue).await;
    assert_eq!(
        pending.origin,
        format!("x402:{}", host_with_port(&server.url))
    );
    assert!(
        h.queue
            .write()
            .await
            .respond(&pending.id, false, Some("too expensive".into()))
    );
    let err = task
        .await
        .expect("dispatch task")
        .expect_err("denied payment must fail");
    assert_eq!(err.code, -32001);
    assert!(err.message.contains("denied"), "message: {}", err.message);
    assert!(
        err.message.contains("too expensive"),
        "message: {}",
        err.message
    );
    assert_eq!(server.settler_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        server.paid_hits.load(Ordering::SeqCst),
        0,
        "denied payment must never reach the paid handler"
    );
    assert!(h.queue.read().await.list_pending().is_empty());
}

#[tokio::test]
async fn non_402_url_returns_unpaid_body_without_approval() {
    let server = spawn_paid_server().await;
    let h = harness(true).await;
    let result = h
        .dispatcher
        .dispatch(
            "vault.x402_pay",
            json!({ "url": server.free_url, "__capability": h.token }),
        )
        .await
        .expect("free request must succeed");
    assert_eq!(result["paid"], json!(false));
    assert_eq!(result["status"], json!(200));
    assert_eq!(result["body"], json!("free-ok"));
    assert!(h.queue.read().await.list_pending().is_empty());
    assert_eq!(server.settler_calls.load(Ordering::SeqCst), 0);
    assert_eq!(server.paid_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn invalid_params_and_non_http_urls_are_rejected_without_network_or_approval() {
    let server = spawn_paid_server().await;
    let h = harness(true).await;
    let cases = [
        json!({ "__capability": h.token }),
        json!({ "url": "file:///etc/passwd", "__capability": h.token }),
        json!({ "url": "ftp://example.com/x", "__capability": h.token }),
        json!({ "url": "http://", "__capability": h.token }),
        json!({ "url": "https://example.com", "method": "PUT", "__capability": h.token }),
        json!({ "url": "https://example.com", "body": 7, "__capability": h.token }),
        json!({ "url": "https://example.com", "headers": { "x-a": 1 }, "__capability": h.token }),
        json!({ "url": "https://example.com", "headers": "nope", "__capability": h.token }),
        json!({ "url": "https://example.com", "network": "ethereum", "__capability": h.token }),
        json!({ "url": server.url, "network": "ethereum", "__capability": h.token }),
    ];
    for params in cases {
        let err = h
            .dispatcher
            .dispatch("vault.x402_pay", params.clone())
            .await
            .expect_err("invalid params must fail");
        assert_eq!(
            err.code, -32602,
            "params {params}: expected -32602, got {err:?}"
        );
    }
    assert!(h.queue.read().await.list_pending().is_empty());
    assert_eq!(server.settler_calls.load(Ordering::SeqCst), 0);
    assert_eq!(server.paid_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn approved_payment_without_seed_returns_not_initialized() {
    let server = spawn_paid_server().await;
    let h = harness(false).await;
    let params = json!({ "url": server.url, "__capability": h.token });
    let dispatcher = h.dispatcher;
    let task = tokio::spawn(async move { dispatcher.dispatch("vault.x402_pay", params).await });

    let pending = wait_for_one_pending(&h.queue).await;
    assert!(h.queue.write().await.respond(&pending.id, true, None));
    let err = task
        .await
        .expect("dispatch task")
        .expect_err("missing seed must fail");
    assert_eq!(err.code, -32000);
    assert_eq!(err.message, "Vault is not initialized");
    assert_eq!(server.settler_calls.load(Ordering::SeqCst), 0);
    assert_eq!(server.paid_hits.load(Ordering::SeqCst), 0);
}
