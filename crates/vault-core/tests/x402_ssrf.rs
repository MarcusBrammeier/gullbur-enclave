#![allow(unsafe_code)]
// Test-only binary: process-global env overrides for isolated integration runs.
//! `vault.x402_pay` SSRF egress policy.
//!
//! Loopback / private / link-local / multicast targets are refused by default;
//! `GULLBUR_X402_ALLOW_LOOPBACK=1` opens only loopback for tests; redirects
//! are never followed. Kept as a separate integration binary because it
//! mutates the process-global test env and must observe the unset default
//! before opting in.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use auth_core::AuthManager;
use axum::Router;
use axum::extract::State;
use axum::response::Redirect;
use axum::routing::get;
use serde_json::{Value, json};
use tokio::sync::RwLock;
use vault_core::approval::ApprovalQueue;
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers::VaultDispatcher;
use zeroize::Zeroizing;

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-x402-ssrf-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

struct Harness {
    dispatcher: VaultDispatcher,
    queue: Arc<RwLock<ApprovalQueue>>,
    token: String,
    _dir: PathBuf,
}

fn harness() -> Harness {
    let plugin_host = Arc::new(RwLock::new(PluginHost::new()));
    let seed: Arc<RwLock<Option<Zeroizing<Vec<u8>>>>> =
        Arc::new(RwLock::new(Some(Zeroizing::new(vec![7u8; 64]))));
    let mnemonic: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
    let initialized = Arc::new(AtomicBool::new(true));
    let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
    auth.try_biometric().expect("unlock auth manager");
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

async fn free_resource() -> &'static str {
    "free-ok"
}

async fn target_resource(State(hits): State<Arc<AtomicUsize>>) -> &'static str {
    hits.fetch_add(1, Ordering::SeqCst);
    "target-ok"
}

async fn redirect_to_target() -> Redirect {
    Redirect::to("/target")
}

async fn spawn_server() -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    let target_hits = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route("/free", get(free_resource))
        .route("/target", get(target_resource))
        .route("/redirect", get(redirect_to_target))
        .with_state(Arc::clone(&target_hits));
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), target_hits, task)
}

#[tokio::test]
async fn x402_ssrf_policy_blocks_internal_targets_by_default_allows_loopback_when_env_set_and_blocks_redirects()
 {
    // Start from the production default: the loopback override is unset.
    unsafe {
        std::env::remove_var("GULLBUR_X402_ALLOW_LOOPBACK");
    }
    let (base_url, target_hits, _task) = spawn_server().await;
    let h = harness();

    // Loopback is blocked by default — the local server is never contacted.
    let err = h
        .dispatcher
        .dispatch(
            "vault.x402_pay",
            json!({ "url": format!("{base_url}/free"), "__capability": h.token }),
        )
        .await
        .expect_err("loopback must be blocked by default");
    assert_eq!(err.code, -32602, "unexpected error: {err:?}");
    assert!(
        h.queue.read().await.list_pending().is_empty(),
        "blocked target must not queue an approval"
    );

    // Literal internal ranges and localhost are blocked without any network I/O.
    for url in [
        format!("{base_url}/free"),
        "http://localhost:9/paid".to_string(),
        "https://127.0.0.1/paid".to_string(),
        "https://10.0.0.5/paid".to_string(),
        "https://172.16.0.1/paid".to_string(),
        "https://192.168.1.1/paid".to_string(),
        "https://169.254.169.254/latest/meta-data".to_string(),
        "https://[::1]/paid".to_string(),
        "https://[fe80::1]/paid".to_string(),
        "https://[fc00::1]/paid".to_string(),
        "https://[::ffff:127.0.0.1]/paid".to_string(),
    ] {
        let err = h
            .dispatcher
            .dispatch(
                "vault.x402_pay",
                json!({ "url": url, "__capability": h.token }),
            )
            .await
            .expect_err("internal target must be blocked");
        assert_eq!(err.code, -32602, "url {url}: {err:?}");
    }

    // Env opt-in opens loopback only (used by the axum e2e tests).
    unsafe {
        std::env::set_var("GULLBUR_X402_ALLOW_LOOPBACK", "1");
    }
    let result: Value = h
        .dispatcher
        .dispatch(
            "vault.x402_pay",
            json!({ "url": format!("{base_url}/free"), "__capability": h.token }),
        )
        .await
        .expect("loopback allowed with env opt-in");
    assert_eq!(result["paid"], json!(false));
    assert_eq!(result["status"], json!(200));
    assert_eq!(result["body"], json!("free-ok"));

    // Private/link-local remain blocked even with the loopback override.
    for url in ["https://10.0.0.5/paid", "https://169.254.169.254/latest"] {
        let err = h
            .dispatcher
            .dispatch(
                "vault.x402_pay",
                json!({ "url": url, "__capability": h.token }),
            )
            .await
            .expect_err("private target must stay blocked");
        assert_eq!(err.code, -32602, "url {url}: {err:?}");
    }

    // Redirects are never followed: a 3xx is returned unpaid and the target
    // route is not hit.
    let result = h
        .dispatcher
        .dispatch(
            "vault.x402_pay",
            json!({ "url": format!("{base_url}/redirect"), "__capability": h.token }),
        )
        .await
        .expect("redirect response is returned without following");
    assert_eq!(result["paid"], json!(false));
    let status = result["status"].as_u64().expect("status number");
    assert!(
        (300..400).contains(&status),
        "expected 3xx status, got {status}: {result}"
    );
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be fetched"
    );

    // Cleanup: restore the production default.
    unsafe {
        std::env::remove_var("GULLBUR_X402_ALLOW_LOOPBACK");
    }
}
