//! SSRF egress policy + DNS pinning / no-redirect integration tests.
//!
//! Uses local loopback servers with the explicit `allow_loopback` test flag;
//! production callers leave it `false` and loopback is refused.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Redirect;
use axum::routing::get;
use x402::{
    ResolvedTarget, X402Error, build_pinned_client, resolve_and_validate_url, validate_proxied_url,
};

fn url(raw: &str) -> reqwest::Url {
    reqwest::Url::parse(raw).expect("test url")
}

#[tokio::test]
async fn ssrf_blocks_internal_ranges_including_nat64_and_compatible_forms() {
    let blocked = [
        "https://0.0.0.0/paid",
        "https://0.1.2.3/paid",
        "https://127.0.0.1/paid",
        "https://10.0.0.5/paid",
        "https://172.16.0.1/paid",
        "https://192.168.1.10/paid",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/paid",
        "https://224.0.0.1/paid",
        "https://255.255.255.255/paid",
        "https://[::1]/paid",
        "https://[::]/paid",
        "https://[::127.0.0.1]/paid",
        "https://[::ffff:127.0.0.1]/paid",
        "https://[::ffff:10.0.0.1]/paid",
        "https://[64:ff9b::7f00:1]/paid",
        "https://[64:ff9b::a00:1]/paid",
        "https://[fe80::1]/paid",
        "https://[fc00::1]/paid",
        "https://[ff02::1]/paid",
    ];
    for raw in blocked {
        let err = resolve_and_validate_url(&url(raw), false)
            .await
            .expect_err("forbidden target must be rejected");
        assert!(
            matches!(err, X402Error::ForbiddenTarget(_)),
            "{raw}: expected ForbiddenTarget, got {err:?}"
        );
    }

    // Public literal addresses pass the policy.
    assert!(
        resolve_and_validate_url(&url("https://8.8.8.8/paid"), false)
            .await
            .is_ok()
    );
    assert!(
        resolve_and_validate_url(&url("https://[2606:4700:4700::1111]/paid"), false)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn proxied_validation_blocks_literal_private_but_not_hostnames() {
    assert!(matches!(
        validate_proxied_url(&url("https://127.0.0.1/paid"), false),
        Err(X402Error::ForbiddenTarget(_))
    ));
    assert!(validate_proxied_url(&url("https://api.example.com/paid"), false).is_ok());
    assert!(matches!(
        validate_proxied_url(&url("http://api.example.com/paid"), false),
        Err(X402Error::ForbiddenTarget(_))
    ));
    assert!(validate_proxied_url(&url("https://[64:ff9b::a00:1]/paid"), false).is_err());
}

async fn echo_host(headers: HeaderMap) -> String {
    headers
        .get("host")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string()
}

#[tokio::test]
async fn pinned_client_connects_to_pinned_ip_and_keeps_host_header() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app = Router::new().route("/hello", get(echo_host));
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let target = ResolvedTarget {
        host: "pinned.example".to_string(),
        port: addr.port(),
        addrs: vec![addr],
        is_ip_literal: false,
    };
    let client = build_pinned_client(&target, Duration::from_secs(5)).expect("client");
    let body = client
        .get(format!("http://pinned.example:{}/hello", addr.port()))
        .send()
        .await
        .expect("request through pinned resolution")
        .text()
        .await
        .expect("body");
    assert_eq!(
        body,
        format!("pinned.example:{}", addr.port()),
        "request must connect to the pinned IP while keeping the original Host header"
    );
    task.abort();
}

async fn redirect_handler() -> Redirect {
    Redirect::to("/target")
}

async fn target_handler(State(hits): State<Arc<AtomicUsize>>) -> &'static str {
    hits.fetch_add(1, Ordering::SeqCst);
    "target-ok"
}

#[tokio::test]
async fn pinned_client_does_not_follow_redirects_to_another_host() {
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target");
    let target_addr = target_listener.local_addr().expect("target addr");
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_app = Router::new()
        .route("/target", get(target_handler))
        .with_state(Arc::clone(&target_hits));
    let target_task = tokio::spawn(async move {
        let _ = axum::serve(target_listener, target_app).await;
    });

    let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect");
    let redirect_addr = redirect_listener.local_addr().expect("redirect addr");
    let redirect_app = Router::new().route("/redirect", get(redirect_handler));
    let redirect_task = tokio::spawn(async move {
        let _ = axum::serve(redirect_listener, redirect_app).await;
    });

    let start_url = url(&format!("http://{redirect_addr}/redirect"));
    let target = resolve_and_validate_url(&start_url, true)
        .await
        .expect("loopback allowed with explicit flag");
    let client = build_pinned_client(&target, Duration::from_secs(5)).expect("client");
    let response = client
        .get(start_url)
        .send()
        .await
        .expect("redirect response is returned, not followed");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be requested"
    );
    let _ = target_addr;
    redirect_task.abort();
    target_task.abort();
}
