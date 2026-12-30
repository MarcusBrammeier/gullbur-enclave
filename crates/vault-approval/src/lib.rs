//! Approval queue — user-consent gating for state-changing operations.
//!
//! When a dApp or extension requests a state-changing operation
//! (eth_sendTransaction, personal_sign, vault.send_transaction, etc.),
//! the operation is queued here. The Tauri/Svelte UI polls for pending
//! approvals and presents a non-bypassable modal. The operation is only
//! executed after the user explicitly approves.
//!
//! # Architecture
//!
//! ```text
//! dApp → Extension → Relay → vault-core IPC     Tauri App (Svelte)
//!                              │                      │
//!                              ▼                      │
//!                         ApprovalQueue ─── poll ──────┘
//!                              │             respond (approve/deny)
//!                              ▼
//!                         Execute operation
//! ```
//!
//! # Thread Safety
//!
//! The queue is designed to be shared via `Arc<RwLock<ApprovalQueue>>`.
//! Submitters get a `tokio::sync::oneshot::Receiver` that resolves
//! when the UI responds. The IPC handler blocks on the receiver,
//! effectively pausing the WebSocket request until the user acts.

use ipc_protocol::RpcError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{RwLock, oneshot};

/// Default approval window: 120 seconds. A request nobody answers inside this window is
/// withdrawn and the blocked handler returns the typed `approval_timeout` error.
pub const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum number of pending approval requests. When the queue is full new
/// requests are rejected instead of growing memory without bound.
pub const MAX_PENDING_APPROVALS: usize = 64;

/// Render a JSON value as canonical JSON: object keys sorted lexicographically at every
/// level, arrays preserving their order, strings escaped by `serde_json`, and scalars in
/// their normal form. Two semantically identical values always yield identical text.
pub fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => {
            serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
        }
        serde_json::Value::Array(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(*key).unwrap_or_else(|_| "\"\"".to_string()));
                out.push(':');
                out.push_str(&canonical_json(&map[*key]));
            }
            out.push('}');
            out
        }
    }
}

/// The single digest rule for an approval request: lowercase hex SHA-256 (64 chars) over the
/// canonical JSON of `{"method": method, "params": <params without transport-only top-level
/// keys `origin`, `__capability` and the server-set `__capability_authenticated`>}`.
pub fn approval_digest(method: &str, params: &serde_json::Value) -> String {
    let cleaned = match params {
        serde_json::Value::Object(map) => {
            let mut map = map.clone();
            map.remove("origin");
            map.remove("__capability");
            map.remove("__capability_authenticated");
            serde_json::Value::Object(map)
        }
        other => other.clone(),
    };
    let payload = serde_json::json!({
        "method": method,
        "params": cleaned,
    });
    let canonical = canonical_json(&payload);
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

/// How waiting for an approval ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    /// The user approved the request.
    Approved,
    /// The user denied it, with the UI's reason.
    Denied(String),
    /// The approval window closed before anyone answered; the request was withdrawn.
    Timeout,
    /// The request was withdrawn because the vault locked (or the queue was torn down).
    Cancelled,
}

/// A single pending approval request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// Unique request ID
    pub id: String,
    /// dApp origin URL (e.g., "https://app.uniswap.org")
    pub origin: String,
    /// The vault method being requested (e.g., "vault.sign_transaction")
    pub method: String,
    /// Digest of exactly what the user is approving (see [`approval_digest`]).
    pub digest: String,
    /// Human-readable description for the UI
    pub description: String,
    /// Key metadata fields from the params (truncated for UI)
    pub summary: HashMap<String, String>,
    /// Unix timestamp when the request was created
    pub created_at: u64,
}

/// Response from the UI to an approval request.
#[derive(Debug, Clone)]
pub enum ApprovalResponse {
    /// User approved — proceed with the operation
    Approved,
    /// User denied — return an error to the caller
    Denied(String),
}

/// The shared approval queue.
///
/// IPC handlers submit requests and block until the UI responds.
/// The Tauri commands list pending requests and respond to them.
pub struct ApprovalQueue {
    /// Pending requests: id → (request, response channel)
    pending: HashMap<String, (ApprovalRequest, oneshot::Sender<ApprovalResponse>)>,
    /// Monotonic ID counter
    next_id: u64,
    /// Hard deadline applied to every pending request.
    timeout: Duration,
    /// Maximum number of pending requests before new submissions are refused.
    max_pending: usize,
}

impl ApprovalQueue {
    pub fn new() -> Self {
        Self::with_timeout(DEFAULT_APPROVAL_TIMEOUT)
    }

    /// Create a queue whose approval requests expire after `timeout`.
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            pending: HashMap::new(),
            next_id: 1,
            timeout,
            max_pending: MAX_PENDING_APPROVALS,
        }
    }

    /// Override the maximum number of pending requests (default
    /// [`MAX_PENDING_APPROVALS`]). Primarily a test seam.
    #[must_use]
    pub fn with_max_pending(mut self, max_pending: usize) -> Self {
        self.max_pending = max_pending;
        self
    }

    /// The hard deadline applied to every pending request.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Maximum number of pending requests.
    pub fn max_pending(&self) -> usize {
        self.max_pending
    }

    /// Submit an approval request and get a receiver that resolves
    /// when the UI responds. The caller should `await` the receiver
    /// to block until the user acts.
    ///
    /// Returns (request_id, receiver) so the caller can log the id
    /// while waiting.
    ///
    /// If the queue is full (`max_pending` reached) the request is **not**
    /// inserted and the returned receiver is already closed (waiting on it
    /// resolves as `Cancelled`); use [`ApprovalQueue::try_submit`] to observe
    /// the refusal explicitly.
    pub fn submit(
        &mut self,
        origin: &str,
        method: &str,
        description: &str,
        summary: HashMap<String, String>,
        digest: String,
    ) -> (String, oneshot::Receiver<ApprovalResponse>) {
        match self.try_submit(origin, method, description, summary, digest) {
            Ok(pair) => pair,
            Err(_) => {
                let id = format!("approval-rejected-{}", self.next_id);
                self.next_id += 1;
                let (_tx, rx) = oneshot::channel();
                (id, rx)
            }
        }
    }

    /// Like [`ApprovalQueue::submit`], but returns an error when the queue is
    /// at capacity.
    pub fn try_submit(
        &mut self,
        origin: &str,
        method: &str,
        description: &str,
        summary: HashMap<String, String>,
        digest: String,
    ) -> Result<(String, oneshot::Receiver<ApprovalResponse>), RpcError> {
        if self.pending.len() >= self.max_pending {
            return Err(RpcError::new(
                -32000,
                format!(
                    "Approval queue is full ({} pending requests)",
                    self.max_pending
                ),
            ));
        }
        let id = format!("approval-{}", self.next_id);
        self.next_id += 1;

        let request = ApprovalRequest {
            id: id.clone(),
            origin: origin.to_string(),
            method: method.to_string(),
            digest,
            description: description.to_string(),
            summary,
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };

        let (tx, rx) = oneshot::channel();
        self.pending.insert(id.clone(), (request, tx));
        Ok((id, rx))
    }

    /// List all pending approval requests (for the UI to poll).
    pub fn list_pending(&self) -> Vec<ApprovalRequest> {
        self.pending.values().map(|(req, _)| req.clone()).collect()
    }

    /// Respond to a pending approval request.
    ///
    /// Returns `true` if the request was found and responded to,
    /// `false` if it was already handled or doesn't exist.
    pub fn respond(&mut self, id: &str, approved: bool, reason: Option<String>) -> bool {
        self.respond_verified(id, approved, reason, None)
    }

    /// Respond to a pending approval request, optionally binding the answer
    /// to the digest the UI displayed (`expected_digest`). When provided and
    /// it does not equal the queued request's digest, the response is refused
    /// (`false`) and the request stays pending — a stale UI can never approve
    /// different terms.
    pub fn respond_verified(
        &mut self,
        id: &str,
        approved: bool,
        reason: Option<String>,
        expected_digest: Option<&str>,
    ) -> bool {
        if let Some(expected) = expected_digest {
            match self.pending.get(id) {
                Some((request, _)) if request.digest.eq_ignore_ascii_case(expected) => {}
                _ => return false,
            }
        }
        if let Some((_, tx)) = self.pending.remove(id) {
            let response = if approved {
                ApprovalResponse::Approved
            } else {
                ApprovalResponse::Denied(reason.unwrap_or_else(|| "User denied the request".into()))
            };
            // oneshot send can fail if the receiver was dropped (timeout).
            // That's fine — it means the caller gave up waiting.
            let _ = tx.send(response);
            true
        } else {
            false
        }
    }

    /// Clean up stale requests (caller side dropped).
    /// Returns the number of cleaned requests.
    pub fn clean_stale(&mut self) -> usize {
        let before = self.pending.len();
        self.pending.retain(|_, (_, tx)| !tx.is_closed());
        before - self.pending.len()
    }

    /// Withdraw a pending request without answering it (timeout / caller gave up).
    pub fn remove(&mut self, id: &str) -> bool {
        self.pending.remove(id).is_some()
    }

    /// Withdraw every pending request. Called when the vault locks or auto-locks: a blocked
    /// handler must never outlive the unlocked window that asked for consent.
    pub fn cancel_all(&mut self) -> usize {
        let n = self.pending.len();
        self.pending.clear();
        n
    }
}

/// Wait for the UI's answer to approval `id` under the queue's hard deadline.
///
/// - deadline expires → the request is withdrawn from the queue and `Timeout` is returned, so a
///   late "approve" from the UI can never take effect after the caller already gave up;
/// - the vault becomes unauthenticated while waiting (lock or auto-lock) → the request is
///   withdrawn and `Cancelled` is returned.
pub async fn wait_for_approval(
    queue: &Arc<RwLock<ApprovalQueue>>,
    auth: &auth_core::AuthManager,
    id: &str,
    rx: oneshot::Receiver<ApprovalResponse>,
) -> ApprovalOutcome {
    let timeout = queue.read().await.timeout();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut rx = rx;
    loop {
        tokio::select! {
            res = &mut rx => {
                return match res {
                    Ok(ApprovalResponse::Approved) => {
                        // The UI's approval may race with a lock or the auto-lock
                        // deadline expiring while the response was in flight.
                        // Re-check auth before granting: an approval must never
                        // outlive the unlocked window that requested it.
                        if auth.check_and_lock() || !auth.status().can_sign() {
                            queue.write().await.remove(id);
                            ApprovalOutcome::Cancelled
                        } else {
                            ApprovalOutcome::Approved
                        }
                    }
                    Ok(ApprovalResponse::Denied(reason)) => ApprovalOutcome::Denied(reason),
                    Err(_) => ApprovalOutcome::Cancelled,
                };
            }
            _ = tokio::time::sleep_until(deadline) => {
                queue.write().await.remove(id);
                return ApprovalOutcome::Timeout;
            }
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                // Actively evaluate the auto-lock timer: `status()` alone
                // never transitions to Unauthenticated when the inactivity
                // window expires, so an approval could otherwise be granted
                // after the vault should have auto-locked.
                if auth.check_and_lock()
                    || auth.status() == auth_core::AuthStatus::Unauthenticated
                {
                    queue.write().await.remove(id);
                    return ApprovalOutcome::Cancelled;
                }
            }
        }
    }
}

/// The single approval path and single digest rule for every approval-gated operation
/// (send, typed data, messages, account access). New approval-gated methods call this
/// instead of touching the queue directly.
///
/// It computes the digest with [`approval_digest`] itself (callers cannot bypass the rule),
/// submits the request under the queue write lock, logs the request (id, method, origin,
/// digest), awaits [`wait_for_approval`], logs the outcome, and maps it: approved →
/// `Ok(approval_id)`; denied → `Err(-32001, "User denied: <reason>")`; timeout →
/// `Err(approval_timeout("timeout"))`; cancelled (vault locked) →
/// `Err(approval_timeout("cancelled"))`.
pub async fn request_and_wait(
    queue: &Arc<RwLock<ApprovalQueue>>,
    auth: &auth_core::AuthManager,
    origin: &str,
    method: &str,
    description: &str,
    summary: HashMap<String, String>,
    params: &serde_json::Value,
) -> Result<String, RpcError> {
    let digest = approval_digest(method, params);
    let (approval_id, rx) = {
        let mut q = queue.write().await;
        q.try_submit(origin, method, description, summary, digest.clone())?
    };
    tracing::info!(
        "Approval requested: {} for {} from {} (digest {})",
        approval_id,
        method,
        origin,
        digest
    );
    match wait_for_approval(queue, auth, &approval_id, rx).await {
        ApprovalOutcome::Approved => {
            tracing::info!("Approval granted: {}", approval_id);
            Ok(approval_id)
        }
        ApprovalOutcome::Denied(reason) => {
            tracing::info!("Approval denied: {} ({})", approval_id, reason);
            Err(RpcError::new(-32001, format!("User denied: {reason}")))
        }
        ApprovalOutcome::Timeout => {
            tracing::info!("Approval timed out: {}", approval_id);
            Err(RpcError::approval_timeout("timeout"))
        }
        ApprovalOutcome::Cancelled => {
            tracing::info!("Approval cancelled (vault locked): {}", approval_id);
            Err(RpcError::approval_timeout("cancelled"))
        }
    }
}

impl Default for ApprovalQueue {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_submit_and_list() {
        let mut queue = ApprovalQueue::new();
        let mut summary = HashMap::new();
        summary.insert("network".into(), "ethereum".into());
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let (id, _rx) = queue.submit(
            "https://app.uniswap.org",
            "vault.sign_transaction",
            "Confirm transaction",
            summary,
            digest.to_string(),
        );

        let pending = queue.list_pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, id);
        assert_eq!(pending[0].origin, "https://app.uniswap.org");
        assert_eq!(pending[0].method, "vault.sign_transaction");
        assert_eq!(pending[0].digest, digest);
        assert_eq!(pending[0].description, "Confirm transaction");
    }

    #[test]
    fn test_approve() {
        let mut queue = ApprovalQueue::new();
        let (id, rx) = queue.submit(
            "https://dapp.example",
            "vault.send_transaction",
            "Send transaction",
            HashMap::new(),
            "test-digest".into(),
        );

        // Approve
        assert!(queue.respond(&id, true, None));
        // Should resolve immediately
        match rx.blocking_recv() {
            Ok(ApprovalResponse::Approved) => {}
            other => panic!("Expected Approved, got {:?}", other),
        }

        // List should be empty now
        assert!(queue.list_pending().is_empty());
    }

    #[test]
    fn test_deny() {
        let mut queue = ApprovalQueue::new();
        let (id, rx) = queue.submit(
            "https://evil.com",
            "personal_sign",
            "Sign message",
            HashMap::new(),
            "test-digest".into(),
        );

        // Deny with reason
        assert!(queue.respond(&id, false, Some("Untrusted origin".into())));
        match rx.blocking_recv() {
            Ok(ApprovalResponse::Denied(msg)) => assert_eq!(msg, "Untrusted origin"),
            other => panic!("Expected Denied, got {:?}", other),
        }
    }

    #[test]
    fn test_respond_unknown_id() {
        let mut queue = ApprovalQueue::new();
        assert!(!queue.respond("approval-999", true, None));
    }

    #[test]
    fn test_dropped_receiver() {
        let mut queue = ApprovalQueue::new();
        let (id, rx) = queue.submit(
            "https://dapp.com",
            "eth_sendTransaction",
            "Send",
            HashMap::new(),
            "test-digest".into(),
        );
        drop(rx); // caller gives up

        // Clean should remove it
        assert_eq!(queue.clean_stale(), 1);
        assert!(queue.list_pending().is_empty());
        // Responding after clean is a no-op
        assert!(!queue.respond(&id, true, None));
    }

    #[test]
    fn test_multiple_pending() {
        let mut queue = ApprovalQueue::new();
        let (id1, _) = queue.submit("a", "m1", "d1", HashMap::new(), "d".into());
        let (id2, _) = queue.submit("b", "m2", "d2", HashMap::new(), "d".into());
        let (id3, _) = queue.submit("c", "m3", "d3", HashMap::new(), "d".into());

        assert_eq!(queue.list_pending().len(), 3);

        queue.respond(&id1, true, None);
        assert_eq!(queue.list_pending().len(), 2);

        queue.respond(&id3, false, None);
        assert_eq!(queue.list_pending().len(), 1);

        let pending = queue.list_pending();
        assert_eq!(pending[0].id, id2);
    }

    #[test]
    fn test_default_approval_window_is_120s() {
        assert_eq!(
            ApprovalQueue::new().timeout(),
            Duration::from_secs(120),
            "default approval timeout must be 120s"
        );
    }

    #[tokio::test]
    async fn test_wait_times_out_and_withdraws_the_request() {
        let queue = Arc::new(RwLock::new(ApprovalQueue::with_timeout(
            Duration::from_millis(40),
        )));
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("unlock");
        let (id, rx) = queue.write().await.submit(
            "https://dapp.example",
            "vault.sign_transaction",
            "Confirm",
            HashMap::new(),
            "test-digest".into(),
        );
        let outcome = wait_for_approval(&queue, &auth, &id, rx).await;
        assert_eq!(outcome, ApprovalOutcome::Timeout);
        // The request is withdrawn: a late approve from the UI must not take effect.
        assert!(queue.read().await.list_pending().is_empty());
        assert!(!queue.write().await.respond(&id, true, None));
    }

    #[tokio::test]
    async fn test_waiter_receives_the_users_answer() {
        let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("unlock");
        let (id, rx) =
            queue
                .write()
                .await
                .submit("dapp", "m", "d", HashMap::new(), "test-digest".into());
        assert!(queue.write().await.respond(&id, true, None));
        assert_eq!(
            wait_for_approval(&queue, &auth, &id, rx).await,
            ApprovalOutcome::Approved
        );
    }

    #[tokio::test]
    async fn test_cancel_all_wakes_the_waiter_as_cancelled() {
        let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("unlock");
        let (id, rx) =
            queue
                .write()
                .await
                .submit("dapp", "m", "d", HashMap::new(), "test-digest".into());
        assert_eq!(queue.write().await.cancel_all(), 1);
        assert_eq!(
            wait_for_approval(&queue, &auth, &id, rx).await,
            ApprovalOutcome::Cancelled
        );
        assert!(queue.read().await.list_pending().is_empty());
    }

    #[tokio::test]
    async fn test_approval_resolved_after_lock_is_cancelled() {
        let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("unlock");
        let (id, rx) = queue.write().await.submit(
            "dapp",
            "vault.sign_transaction",
            "Confirm",
            HashMap::new(),
            "test-digest".into(),
        );
        // The user clicks approve, but the vault locks before the waiter polls.
        assert!(queue.write().await.respond(&id, true, None));
        auth.lock();
        let outcome = wait_for_approval(&queue, &auth, &id, rx).await;
        assert_eq!(
            outcome,
            ApprovalOutcome::Cancelled,
            "an approval delivered after lock must not be granted"
        );
        assert!(queue.read().await.list_pending().is_empty());
    }

    #[tokio::test]
    async fn test_approval_resolved_after_auto_lock_expiry_is_cancelled() {
        let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("unlock");
        auth.set_auto_lock_duration(1);
        auth.touch();
        let (id, rx) = queue.write().await.submit(
            "dapp",
            "vault.export_seed",
            "Confirm",
            HashMap::new(),
            "test-digest".into(),
        );
        assert!(queue.write().await.respond(&id, true, None));
        tokio::time::sleep(Duration::from_millis(20)).await;
        let outcome = wait_for_approval(&queue, &auth, &id, rx).await;
        assert_eq!(
            outcome,
            ApprovalOutcome::Cancelled,
            "auto-lock expiry while the approval was in flight must cancel it"
        );
        assert_eq!(auth.status(), auth_core::AuthStatus::Unauthenticated);
    }

    #[tokio::test]
    async fn test_vault_lock_while_waiting_cancels_the_waiter() {
        let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
        let auth = Arc::new(auth_core::AuthManager::new());
        auth.try_biometric().expect("unlock");
        let (id, rx) =
            queue
                .write()
                .await
                .submit("dapp", "m", "d", HashMap::new(), "test-digest".into());
        let auth_for_lock = Arc::clone(&auth);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            auth_for_lock.lock();
        });
        let outcome = wait_for_approval(&queue, auth.as_ref(), &id, rx).await;
        assert_eq!(outcome, ApprovalOutcome::Cancelled);
        assert!(queue.read().await.list_pending().is_empty());
    }

    #[test]
    fn test_approval_digest_is_64_lowercase_hex() {
        let digest = approval_digest(
            "vault.send_transaction",
            &serde_json::json!({ "network": "ethereum" }),
        );
        assert_eq!(digest.len(), 64);
        assert!(
            digest
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "digest must be lowercase hex: {digest}"
        );
    }

    #[test]
    fn test_approval_digest_ignores_param_key_order() {
        let a = serde_json::json!({ "network": "ethereum", "to": "0xabc", "amount": "1" });
        let b = serde_json::json!({ "amount": "1", "to": "0xabc", "network": "ethereum" });
        assert_eq!(
            approval_digest("vault.send_transaction", &a),
            approval_digest("vault.send_transaction", &b)
        );
    }

    #[test]
    fn test_approval_digest_changes_with_amount_to_network() {
        let base = serde_json::json!({ "network": "ethereum", "to": "0xabc", "amount": "1" });
        let digest = approval_digest("vault.send_transaction", &base);
        for changed in [
            serde_json::json!({ "network": "ethereum", "to": "0xabc", "amount": "2" }),
            serde_json::json!({ "network": "ethereum", "to": "0xdef", "amount": "1" }),
            serde_json::json!({ "network": "bitcoin", "to": "0xabc", "amount": "1" }),
        ] {
            assert_ne!(
                digest,
                approval_digest("vault.send_transaction", &changed),
                "changing amount/to/network must change the digest"
            );
        }
        assert_ne!(
            digest,
            approval_digest("vault.sign_transaction", &base),
            "the method is part of the digest"
        );
    }

    #[test]
    fn test_approval_digest_ignores_origin_and_capability() {
        let plain = serde_json::json!({ "network": "ethereum", "to": "0xabc", "amount": "1" });
        let with_transport = serde_json::json!({
            "network": "ethereum",
            "to": "0xabc",
            "amount": "1",
            "origin": "https://dapp.example",
            "__capability": "token-123",
            "__capability_authenticated": true,
        });
        assert_eq!(
            approval_digest("vault.send_transaction", &plain),
            approval_digest("vault.send_transaction", &with_transport)
        );
        // Only top-level transport keys are stripped; nested "origin" is real data.
        let nested = serde_json::json!({
            "data": { "origin": "https://dapp.example" },
            "origin": "https://dapp.example",
        });
        let nested_clean = serde_json::json!({ "data": { "origin": "https://dapp.example" } });
        let nested_changed = serde_json::json!({ "data": { "origin": "https://other.example" } });
        assert_eq!(
            approval_digest("personal_sign", &nested),
            approval_digest("personal_sign", &nested_clean)
        );
        assert_ne!(
            approval_digest("personal_sign", &nested_clean),
            approval_digest("personal_sign", &nested_changed)
        );
    }

    #[test]
    fn test_approval_digest_canonicalises_nested_objects_but_keeps_array_order() {
        let a = serde_json::json!({ "data": { "b": 2, "a": 1 }, "list": [1, 2, 3] });
        let reordered = serde_json::json!({ "list": [1, 2, 3], "data": { "a": 1, "b": 2 } });
        assert_eq!(
            approval_digest("eth_signTypedData_v4", &a),
            approval_digest("eth_signTypedData_v4", &reordered)
        );
        let reversed_list = serde_json::json!({ "data": { "a": 1, "b": 2 }, "list": [3, 2, 1] });
        assert_ne!(
            approval_digest("eth_signTypedData_v4", &a),
            approval_digest("eth_signTypedData_v4", &reversed_list)
        );
    }

    #[test]
    fn test_canonical_json_sorts_keys_recursively() {
        let value = serde_json::json!({
            "z": 1,
            "a": { "y": [true, null, "x"], "b": 2 },
            "m": [{ "d": 4, "c": 3 }],
        });
        assert_eq!(
            canonical_json(&value),
            r#"{"a":{"b":2,"y":[true,null,"x"]},"m":[{"c":3,"d":4}],"z":1}"#
        );
    }

    async fn wait_for_one_pending(queue: &Arc<RwLock<ApprovalQueue>>) -> ApprovalRequest {
        for _ in 0..500 {
            let pending = queue.read().await.list_pending();
            if pending.len() == 1 {
                return pending.into_iter().next().expect("one pending");
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("approval request was never queued");
    }

    #[tokio::test]
    async fn test_request_and_wait_approved_returns_id() {
        let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
        let auth = Arc::new(auth_core::AuthManager::new());
        auth.try_biometric().expect("unlock");
        let params = serde_json::json!({
            "network": "ethereum",
            "tx_hex": "0xdeadbeef",
            "origin": "https://app.uniswap.org",
            "__capability": "token-123",
        });
        let q = Arc::clone(&queue);
        let a = Arc::clone(&auth);
        let p = params.clone();
        let handle = tokio::spawn(async move {
            let mut summary = HashMap::new();
            summary.insert("network".into(), "ethereum".into());
            request_and_wait(
                &q,
                a.as_ref(),
                "https://app.uniswap.org",
                "vault.sign_transaction",
                "Confirm transaction in Gullbúr Enclave",
                summary,
                &p,
            )
            .await
        });

        let pending = wait_for_one_pending(&queue).await;
        assert_eq!(pending.method, "vault.sign_transaction");
        assert_eq!(pending.origin, "https://app.uniswap.org");
        assert_eq!(
            pending.description,
            "Confirm transaction in Gullbúr Enclave"
        );
        assert_eq!(
            pending.digest,
            approval_digest("vault.sign_transaction", &params),
            "the queued request must carry the canonical digest"
        );

        assert!(queue.write().await.respond(&pending.id, true, None));
        let result = handle.await.expect("request task").expect("approved");
        assert_eq!(result, pending.id);
    }

    #[tokio::test]
    async fn test_request_and_wait_denied_returns_minus_32001() {
        let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
        let auth = Arc::new(auth_core::AuthManager::new());
        auth.try_biometric().expect("unlock");
        let params = serde_json::json!({ "network": "ethereum", "to": "0xabc" });
        let q = Arc::clone(&queue);
        let a = Arc::clone(&auth);
        let p = params.clone();
        let handle = tokio::spawn(async move {
            request_and_wait(
                &q,
                a.as_ref(),
                "https://evil.example",
                "vault.send_transaction",
                "Approve sending funds",
                HashMap::new(),
                &p,
            )
            .await
        });

        let pending = wait_for_one_pending(&queue).await;
        assert_eq!(
            pending.digest,
            approval_digest("vault.send_transaction", &params)
        );
        assert!(
            queue
                .write()
                .await
                .respond(&pending.id, false, Some("Looks like a scam".into()))
        );
        let err = handle
            .await
            .expect("request task")
            .expect_err("denied request must fail");
        assert_eq!(err.code, -32001);
        assert_eq!(err.message, "User denied: Looks like a scam");
    }

    #[tokio::test]
    async fn test_request_and_wait_timeout_returns_typed_error() {
        let queue = Arc::new(RwLock::new(ApprovalQueue::with_timeout(
            Duration::from_millis(40),
        )));
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("unlock");
        let err = request_and_wait(
            &queue,
            &auth,
            "https://dapp.example",
            "vault.send_transaction",
            "Approve sending funds",
            HashMap::new(),
            &serde_json::json!({ "network": "ethereum" }),
        )
        .await
        .expect_err("unanswered request must time out");
        assert_eq!(err.code, -32003);
        let data = err.data.expect("approval_timeout data");
        assert_eq!(data["type"], "approval_timeout");
        assert_eq!(data["reason"], "timeout");
        assert!(queue.read().await.list_pending().is_empty());
    }

    #[tokio::test]
    async fn test_wait_for_approval_checks_auto_lock_and_cancels() {
        let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("unlock");
        auth.set_auto_lock_duration(1);
        auth.touch();
        let (id, rx) = queue.write().await.submit(
            "dapp",
            "vault.sign_transaction",
            "Confirm",
            HashMap::new(),
            "test-digest".into(),
        );
        // Let the auto-lock window expire; `status()` alone would still read
        // BiometricUnlocked until someone calls check_and_lock().
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(auth.status(), auth_core::AuthStatus::BiometricUnlocked);
        let outcome = wait_for_approval(&queue, &auth, &id, rx).await;
        assert_eq!(outcome, ApprovalOutcome::Cancelled);
        assert_eq!(auth.status(), auth_core::AuthStatus::Unauthenticated);
        assert!(queue.read().await.list_pending().is_empty());
    }

    #[test]
    fn test_respond_verified_checks_expected_digest() {
        let mut queue = ApprovalQueue::new();
        let (id, _rx) = queue.submit(
            "dapp",
            "vault.send_transaction",
            "Send",
            HashMap::new(),
            "aaaa".repeat(16),
        );
        assert!(
            !queue.respond_verified(&id, true, None, Some(&"bbbb".repeat(16))),
            "mismatched digest must not answer the request"
        );
        assert!(!queue.respond_verified(
            &id,
            false,
            Some("stale".into()),
            Some(&"cccc".repeat(16))
        ));
        assert_eq!(
            queue.list_pending().len(),
            1,
            "mismatched response must leave the request pending"
        );
        assert!(queue.respond_verified(&id, true, None, Some(&"AAAA".repeat(16))));
        assert!(queue.list_pending().is_empty());
        assert!(!queue.respond_verified(&id, true, None, Some(&"aaaa".repeat(16))));
    }

    #[test]
    fn test_queue_cap_rejects_new_requests() {
        let mut queue = ApprovalQueue::new().with_max_pending(2);
        assert_eq!(queue.max_pending(), 2);
        for _ in 0..2 {
            let (_id, _rx) = queue
                .try_submit("dapp", "m", "d", HashMap::new(), "d".into())
                .expect("under cap");
        }
        let err = queue
            .try_submit("dapp", "m", "d", HashMap::new(), "d".into())
            .expect_err("over cap must be rejected");
        assert_eq!(err.code, -32000);
        assert!(err.message.contains("full"), "{}", err.message);
        assert_eq!(queue.list_pending().len(), 2);
        // Legacy `submit` never exceeds the cap either: rejected receiver closes.
        let (rejected_id, rx) = queue.submit("dapp", "m", "d", HashMap::new(), "d".into());
        assert!(rejected_id.starts_with("approval-rejected-"));
        assert_eq!(queue.list_pending().len(), 2);
        assert!(matches!(
            rx.blocking_recv(),
            Err(oneshot::error::RecvError { .. })
        ));

        // A pending request answered frees a slot.
        let first = queue.list_pending()[0].id.clone();
        assert!(queue.respond(&first, false, None));
        assert!(
            queue
                .try_submit("dapp", "m", "d", HashMap::new(), "d".into())
                .is_ok()
        );
    }
}
