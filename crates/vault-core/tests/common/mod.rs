//! Shared helpers for vault-core integration tests.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;
use vault_core::approval::{ApprovalQueue, ApprovalRequest};

/// Wait for the next pending approval request, approve it (bound to the
/// request digest) and return it. Use for tests that exercise an
/// approval-gated handler without testing the approval UI itself.
pub async fn approve_next(queue: &Arc<RwLock<ApprovalQueue>>) -> ApprovalRequest {
    for _ in 0..4000 {
        let pending = {
            let guard = queue.read().await;
            guard.list_pending()
        };
        if let Some(request) = pending.into_iter().next() {
            let responded = {
                let mut guard = queue.write().await;
                guard.respond_verified(&request.id, true, None, Some(&request.digest))
            };
            assert!(
                responded,
                "pending approval {} could not be approved with its own digest",
                request.id
            );
            return request;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("approval request was never queued");
}

/// Background auto-approver for fixtures where approval is not under test.
/// Every pending request is approved with its own digest, mirroring an
/// interactive user confirming each prompt.
pub fn spawn_auto_approver(queue: Arc<RwLock<ApprovalQueue>>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(2)).await;
            let pending = {
                let guard = queue.read().await;
                guard.list_pending()
            };
            for request in pending {
                let mut guard = queue.write().await;
                let _ = guard.respond_verified(&request.id, true, None, Some(&request.digest));
            }
        }
    });
}

/// Spawn a task that approves exactly the next pending request and returns it.
pub fn spawn_one_approver(
    queue: Arc<RwLock<ApprovalQueue>>,
) -> tokio::task::JoinHandle<ApprovalRequest> {
    tokio::spawn(async move { approve_next(&queue).await })
}
