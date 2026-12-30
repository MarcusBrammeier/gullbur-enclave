//! E4: the approval window at the IPC boundary.
//!
//! - a request nobody answers must fail with the typed `approval_timeout` error once the
//!   queue's deadline passes, and the pending request must be withdrawn (a late approve must
//!   not land);
//! - a vault lock while the request is pending must cancel it with reason `cancelled`.
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use auth_core::AuthManager;
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::JsonRpcRequest;
use tokio::sync::RwLock;
use vault_core::approval::ApprovalQueue;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;

struct Harness {
    handler: MessageHandler,
    queue: Arc<RwLock<ApprovalQueue>>,
    auth: Arc<AuthManager>,
    capability: String,
}

async fn harness(timeout: Duration) -> Harness {
    let mut handler = MessageHandler::new();
    let plugin_host = Arc::new(RwLock::new(PluginHost::new()));
    let seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>> =
        Arc::new(RwLock::new(Some(zeroize::Zeroizing::new(vec![0x42u8; 64]))));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(false));
    let queue = Arc::new(RwLock::new(ApprovalQueue::with_timeout(timeout)));
    let auth = Arc::new(AuthManager::new());
    auth.try_biometric().expect("test invariant: unlock");
    let capabilities = ipc_handlers::register_vault_handlers(
        &mut handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        Arc::clone(&queue),
        Arc::clone(&auth),
    );
    // F8: the signing request below is a protected method; carry a valid capability.
    let capability = capabilities.issue(auth.status());
    Harness {
        handler,
        queue,
        auth,
        capability,
    }
}

/// An extension-originated signing request: it passes the auth gate (ambient unlock +
/// per-call capability), reaches the approval gate, and then blocks waiting for the UI.
fn sign_request(capability: &str) -> JsonRpcRequest {
    JsonRpcRequest::new(
        "vault.sign_transaction",
        Some(serde_json::json!({
            "network": "bitcoin-testnet",
            "tx_hex": "deadbeef",
            "key_id": "k",
            "origin": "https://dapp.example",
            "__capability": capability,
        })),
        1,
    )
}

fn unpack_error(error: &ipc_protocol::RpcError) -> (i32, Option<String>, Option<String>) {
    let data = error.data.as_ref();
    (
        error.code,
        data.and_then(|d| d.get("type"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        data.and_then(|d| d.get("reason"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
    )
}

#[tokio::test]
async fn unanswered_approval_returns_typed_timeout_and_withdraws_the_request() {
    let h = harness(Duration::from_millis(80)).await;

    let outcome = h.handler.dispatch(sign_request(&h.capability)).await;
    let error = match outcome {
        DispatchResult::Error(e) => e.error,
        DispatchResult::Success(v) => panic!("expected approval_timeout, got success: {v:?}"),
    };

    let (code, kind, reason) = unpack_error(&error);
    assert_eq!(
        code, -32003,
        "approval timeout must be the typed error code"
    );
    assert_eq!(kind.as_deref(), Some("approval_timeout"));
    assert_eq!(reason.as_deref(), Some("timeout"));
    assert!(
        h.queue.read().await.list_pending().is_empty(),
        "the pending request must be withdrawn when the window closes"
    );
    // A late approve from the UI must not find the request.
    assert!(!h.queue.write().await.respond("approval-1", true, None));
}

#[tokio::test]
async fn locking_the_vault_while_an_approval_is_pending_cancels_it() {
    let h = harness(Duration::from_secs(120)).await;

    let auth = Arc::clone(&h.auth);
    let locker = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        auth.lock();
    });

    let outcome = h.handler.dispatch(sign_request(&h.capability)).await;
    locker.await.expect("locker task");

    let error = match outcome {
        DispatchResult::Error(e) => e.error,
        DispatchResult::Success(v) => panic!("expected approval_timeout(cancelled), got: {v:?}"),
    };
    let (code, kind, reason) = unpack_error(&error);
    assert_eq!(code, -32003);
    assert_eq!(kind.as_deref(), Some("approval_timeout"));
    assert_eq!(
        reason.as_deref(),
        Some("cancelled"),
        "a lock must cancel, not time out"
    );
    assert!(
        h.queue.read().await.list_pending().is_empty(),
        "cancelled request must be withdrawn"
    );
}

#[tokio::test]
async fn pending_ipc_approval_carries_the_canonical_digest() {
    let h = harness(Duration::from_secs(120)).await;
    let queue = Arc::clone(&h.queue);
    let capability = h.capability.clone();
    let handler = h.handler;

    let params = serde_json::json!({
        "network": "bitcoin-testnet",
        "tx_hex": "deadbeef",
        "key_id": "k",
        "origin": "https://dapp.example",
        "__capability": capability,
    });
    let expected = vault_core::approval::approval_digest("vault.sign_transaction", &params);

    let handle = tokio::spawn(async move {
        let request = JsonRpcRequest::new("vault.sign_transaction", Some(params), 1);
        handler.dispatch(request).await
    });

    let mut pending = Vec::new();
    for _ in 0..200 {
        pending = queue.read().await.list_pending();
        if !pending.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(pending.len(), 1, "the request must be queued for approval");
    assert_eq!(pending[0].method, "vault.sign_transaction");
    assert_eq!(pending[0].origin, "https://dapp.example");
    assert_eq!(
        pending[0].digest, expected,
        "the pending approval must carry the canonical digest of method + params"
    );

    assert!(
        queue
            .write()
            .await
            .respond(&pending[0].id, false, Some("no".into()))
    );
    match handle.await.expect("dispatch task") {
        DispatchResult::Error(e) => {
            let (code, _, _) = unpack_error(&e.error);
            assert_eq!(code, -32001);
        }
        DispatchResult::Success(v) => panic!("expected denial, got success: {v:?}"),
    }
}
