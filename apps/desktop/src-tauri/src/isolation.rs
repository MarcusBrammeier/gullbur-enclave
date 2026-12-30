/// Gullbúr Enclave — Desktop Isolation Pattern State
///
/// Manages the per-session AES-256-GCM key lifecycle for the Tauri v2
/// Isolation Pattern. The actual encrypt/decrypt logic lives in
/// `crypto-core::isolation` — this module owns the state management
/// (key generation, key_sent flag, IV counter) and the Tauri-specific
/// helper functions (maybe_decrypt_args, maybe_encrypt_response).
///
/// The one-time key-exchange command is NOT registered on the main-window
/// Tauri command surface (audit H24); the per-session key stays in Rust memory
/// only and is never logged or exposed to the webview.
use crypto_core::isolation;
pub use crypto_core::isolation::EncryptedPayload;
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct IsolationState {
    key_bytes: [u8; 32],
    pub key_sent: Arc<AtomicBool>,
}

impl IsolationState {
    /// Generate a fresh per-session AES-256-GCM key.
    pub fn new() -> Self {
        let key = isolation::generate_key();
        Self {
            key_bytes: key,
            key_sent: Arc::new(AtomicBool::new(false)),
        }
    }

    pub async fn decrypt(&self, payload: &EncryptedPayload) -> Result<Value, String> {
        isolation::decrypt(&self.key_bytes, payload)
    }

    pub async fn encrypt(&self, value: &Value) -> Result<EncryptedPayload, String> {
        isolation::encrypt(&self.key_bytes, value)
    }
}

/// Encrypt a response for the isolation iframe.
///
/// Fail closed: once a session key has been sent to the isolation iframe
/// (`key_sent == true`, i.e. the Isolation Pattern is active), an encryption
/// failure returns `Err` rather than leaking the plaintext response. When no
/// key was ever sent (isolation disabled by config / brownfield shell), the
/// response is returned as-is — the plaintext path is gated strictly on the
/// key-sent flag, never on an encryption error.
pub async fn maybe_encrypt_response(
    isolation: &IsolationState,
    response: &Value,
) -> Result<Value, String> {
    if !isolation.key_sent.load(Ordering::Acquire) {
        return Ok(response.clone());
    }
    match isolation.encrypt(response).await {
        Ok(encrypted) => Ok(serde_json::json!({
            "__encrypted__": true,
            "__payload__": encrypted,
        })),
        Err(e) => {
            tracing::error!("[isolation] Response encrypt failed: {e}");
            Err(format!("Isolation response encryption failed: {e}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_key_generation() {
        let state = IsolationState::new();
        assert_eq!(hex::encode(state.key_bytes).len(), 64);
    }

    #[tokio::test]
    async fn test_encrypt_decrypt_roundtrip() {
        let state = IsolationState::new();
        let original = serde_json::json!({"method": "test", "params": {"value": 42}});
        let encrypted = state.encrypt(&original).await.expect("test invariant");
        let decrypted = state.decrypt(&encrypted).await.expect("test invariant");
        assert_eq!(original, decrypted);
    }

    #[tokio::test]
    async fn test_tampered_data_fails() {
        let state = IsolationState::new();
        let original = serde_json::json!({"test": "value"});
        let mut encrypted = state.encrypt(&original).await.expect("test invariant");
        let mut bytes = isolation::decode_base64(&encrypted.data_b64).expect("test invariant");
        if let Some(b) = bytes.last_mut() {
            *b ^= 0x01;
        }
        encrypted.data_b64 = isolation::encode_base64(&bytes);
        assert!(state.decrypt(&encrypted).await.is_err());
    }

    #[tokio::test]
    async fn test_plaintext_response_only_when_no_key_was_sent() {
        let state = IsolationState::new();
        let original = serde_json::json!({"ok": true});
        let out = maybe_encrypt_response(&state, &original)
            .await
            .expect("no key sent path returns plaintext per config");
        assert_eq!(out, original);
    }

    #[tokio::test]
    async fn test_key_sent_response_is_encrypted() {
        let state = IsolationState::new();
        state.key_sent.store(true, Ordering::Release);
        let original = serde_json::json!({"ok": true});
        let out = maybe_encrypt_response(&state, &original)
            .await
            .expect("encrypt succeeds");
        assert_eq!(out["__encrypted__"], serde_json::json!(true));
        assert!(out["__payload__"].is_object());
    }
}
