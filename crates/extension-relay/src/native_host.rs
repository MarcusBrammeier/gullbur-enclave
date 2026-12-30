//! Chrome/Firefox Native Messaging host.
//!
//! Implements the stdio-based JSON protocol: 4-byte LE length prefix
//! followed by UTF-8 JSON message bytes. Validates extension origins.

use std::collections::{HashMap, VecDeque};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// A native message received from the browser extension.
#[derive(Debug, Deserialize)]
pub struct NativeMessage {
    /// Optional dApp origin stamped by the extension. Untrusted metadata: the
    /// relay attributes every message to the browser-provided argv origin.
    #[serde(default)]
    pub origin: String,
    /// The JSON-RPC method from the dApp
    pub method: String,
    /// Optional method parameters
    #[serde(default)]
    pub params: Option<Value>,
    /// Optional caller correlation id echoed back in the response. The
    /// extension uses float/string ids; relay-internal vault ids are numeric
    /// and mapped back to this value.
    #[serde(default)]
    pub id: Option<Value>,
}

/// A native message sent back to the browser extension.
#[derive(Debug, Serialize)]
pub struct NativeResponse {
    /// Caller-provided correlation id (or relay-assigned numeric fallback).
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<NativeError>,
}

#[derive(Debug, Serialize)]
pub struct NativeError {
    pub code: i32,
    pub message: String,
}

/// Security: validates an extension origin.
/// Accepts chrome-extension://<id> and moz-extension://<id>.
pub fn validate_origin(origin: &str, allowed_ids: &[String]) -> bool {
    if origin.is_empty() {
        return false;
    }
    for id in allowed_ids {
        let chrome = format!("chrome-extension://{id}");
        let moz = format!("moz-extension://{id}");
        if origin == chrome || origin == moz {
            return true;
        }
    }
    false
}

/// Origin policy: explicit allowlist unless the operator opted into
/// `--allow-all-origins`. Empty origins are always rejected.
pub fn origin_allowed(origin: &str, allowed_ids: &[String], allow_all: bool) -> bool {
    if origin.trim().is_empty() {
        return false;
    }
    allow_all || validate_origin(origin, allowed_ids)
}

/// Extract the browser-provided extension origin from the native-host argv
/// (trailing positional arguments). Chrome passes `chrome-extension://<id>`;
/// Firefox may pass the extension id separately. Never trusts the JSON
/// `origin` field a page/extension can self-assert.
pub fn extract_browser_origin(args: &[String], allowed_ids: &[String]) -> Option<String> {
    for arg in args {
        let trimmed = arg.trim();
        if (trimmed.starts_with("chrome-extension://") || trimmed.starts_with("moz-extension://"))
            && !trimmed.chars().any(char::is_whitespace)
        {
            return Some(trimmed.to_string());
        }
    }
    // Firefox native-messaging host argv carries the extension id (without a
    // scheme) as one of its arguments; map an allowlisted bare id to the
    // moz-extension origin so it validates against the same allowlist.
    for arg in args {
        let trimmed = arg.trim();
        if allowed_ids.iter().any(|id| id == trimmed) {
            return Some(format!("moz-extension://{trimmed}"));
        }
    }
    None
}

/// Read a 4-byte length prefix + JSON message from stdin.
/// Returns None on EOF.
pub async fn read_message() -> Option<NativeMessage> {
    let mut stdin = tokio::io::stdin();
    let mut len_buf = [0u8; 4];
    match stdin.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return None,
        Err(e) => {
            tracing::error!("Failed to read length prefix: {e}");
            return None;
        }
    }

    let msg_len = u32::from_le_bytes(len_buf) as usize;
    // Reject unreasonably large messages (>16MB)
    if msg_len > 16 * 1024 * 1024 {
        tracing::error!("Native message too large: {msg_len} bytes");
        return None;
    }

    let mut msg_buf = vec![0u8; msg_len];
    if let Err(e) = stdin.read_exact(&mut msg_buf).await {
        tracing::error!("Failed to read message body: {e}");
        return None;
    }

    match serde_json::from_slice(&msg_buf) {
        Ok(msg) => Some(msg),
        Err(e) => {
            tracing::error!("Failed to parse native message: {e}");
            None
        }
    }
}

/// Serialise and send one length-prefixed response to a single writer.
pub async fn write_response_to<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    response: &NativeResponse,
) -> Result<(), String> {
    let json = serde_json::to_vec(response).map_err(|e| format!("serialize response: {e}"))?;
    let len = (json.len() as u32).to_le_bytes();
    writer
        .write_all(&len)
        .await
        .map_err(|e| format!("write length prefix: {e}"))?;
    writer
        .write_all(&json)
        .await
        .map_err(|e| format!("write response body: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("flush response: {e}"))?;
    Ok(())
}

/// Mutex-serialised stdout writer shared by the request loop and the
/// WebSocket→stdout task. Holding the lock across the length prefix AND body
/// prevents two tasks from interleaving and corrupting Native Messaging
/// framing.
pub struct ResponseWriter {
    inner: tokio::sync::Mutex<Box<dyn AsyncWrite + Unpin + Send>>,
}

impl ResponseWriter {
    pub fn new<W: AsyncWrite + Unpin + Send + 'static>(writer: W) -> Self {
        Self {
            inner: tokio::sync::Mutex::new(Box::new(writer)),
        }
    }

    pub fn stdout() -> Self {
        Self::new(tokio::io::stdout())
    }

    pub async fn write(&self, response: &NativeResponse) {
        let mut writer = self.inner.lock().await;
        if let Err(error) = write_response_to(&mut **writer, response).await {
            tracing::error!("Failed to write native response: {error}");
        }
    }
}

static STDOUT_WRITER: OnceLock<ResponseWriter> = OnceLock::new();

/// Write a 4-byte length prefix + JSON response to stdout (serialised across
/// all tasks via the shared stdout writer).
pub async fn write_response(response: &NativeResponse) {
    let writer = STDOUT_WRITER.get_or_init(ResponseWriter::stdout);
    writer.write(response).await;
}

/// One in-flight request: caller-facing id + original dApp method (for
/// response shape mapping).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEntry {
    pub client_id: Value,
    pub method: String,
}

/// Bounded map of relay-internal numeric IPC ids to caller-facing ids.
pub struct PendingRequests {
    entries: HashMap<u64, PendingEntry>,
    order: VecDeque<u64>,
    max: usize,
}

impl PendingRequests {
    pub fn new(max: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max: max.max(1),
        }
    }

    pub fn insert(
        &mut self,
        internal_id: u64,
        client_id: Value,
        method: impl Into<String>,
    ) -> Result<(), String> {
        if self.entries.len() >= self.max {
            return Err(format!("too many pending requests (max {})", self.max));
        }
        self.entries.insert(
            internal_id,
            PendingEntry {
                client_id,
                method: method.into(),
            },
        );
        self.order.push_back(internal_id);
        Ok(())
    }

    pub fn take(&mut self, internal_id: u64) -> Option<PendingEntry> {
        let entry = self.entries.remove(&internal_id)?;
        self.order.retain(|id| *id != internal_id);
        Some(entry)
    }

    /// Remove and return the oldest pending `(internal_id, entry)`.
    pub fn pop_oldest(&mut self) -> Option<(u64, PendingEntry)> {
        while let Some(internal_id) = self.order.pop_front() {
            if let Some(entry) = self.entries.remove(&internal_id) {
                return Some((internal_id, entry));
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for PendingRequests {
    fn default() -> Self {
        Self::new(1024)
    }
}

/// True for the vault's AES-GCM wrapper frame
/// `{"__encrypted__": true, "__payload__": ...}`.
pub fn is_encrypted_frame(value: &Value) -> bool {
    value.get("__encrypted__").and_then(Value::as_bool) == Some(true)
}

/// Parse the vault IPC handshake frame `{"type":"session_key","key":"<64 hex>"}`.
/// Returns the 32-byte AES-256-GCM session key.
pub fn parse_session_key_frame(value: &Value) -> Option<[u8; 32]> {
    if value.get("type").and_then(Value::as_str) != Some("session_key") {
        return None;
    }
    let key_hex = value.get("key").and_then(Value::as_str)?;
    let bytes = hex::decode(key_hex.trim()).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Some(key)
}

/// Encrypt a JSON-RPC request frame for an encrypted vault IPC connection,
/// matching the server's `crypto_core::isolation` AES-256-GCM wrapper.
pub fn encrypt_request_frame(request: &Value, key: &[u8; 32]) -> Result<Value, String> {
    let payload = crypto_core::isolation::encrypt(key, request)?;
    let payload_value = serde_json::to_value(&payload).map_err(|e| e.to_string())?;
    Ok(json!({
        "__encrypted__": true,
        "__payload__": payload_value,
    }))
}

/// Map a vault response shape to the EIP-1193 shape where the relay has a
/// defined translation (`eth_accounts` / `eth_requestAccounts`).
pub fn map_result_for_method(method: &str, result: Option<Value>) -> Option<Value> {
    match method {
        "eth_accounts" => match result {
            Some(Value::Object(obj)) => match obj.get("accounts") {
                Some(Value::Array(accounts)) => {
                    let addresses = accounts
                        .iter()
                        .filter_map(|account| {
                            account
                                .get("address")
                                .and_then(Value::as_str)
                                .map(|address| Value::String(address.to_string()))
                        })
                        .collect();
                    Some(Value::Array(addresses))
                }
                _ => Some(Value::Object(obj)),
            },
            other => other,
        },
        "eth_requestAccounts" => match result {
            Some(Value::Object(obj)) => match obj.get("address").and_then(Value::as_str) {
                Some(address) => Some(json!([address])),
                None => Some(Value::Object(obj)),
            },
            other => other,
        },
        _ => result,
    }
}

/// Translate one vault IPC text frame into a native response.
///
/// * `__encrypted__` frames are decrypted with `session_key` when available;
///   if no key material has been received (or decryption fails) a structured
///   JSON-RPC error is returned for a pending request (or id 0 when none is
///   pending);
/// * control frames without a numeric `id` (e.g. `session_key`) are skipped;
/// * the vault's numeric id is mapped back to the caller's original id.
pub fn translate_ipc_response_with_key(
    value: &Value,
    pending: &mut PendingRequests,
    session_key: Option<&[u8; 32]>,
) -> Option<NativeResponse> {
    if is_encrypted_frame(value) {
        if let Some(key) = session_key {
            let decrypted = crypto_core::isolation::extract_encrypted(value)
                .and_then(|payload| crypto_core::isolation::decrypt(key, &payload));
            match decrypted {
                Ok(plain) => return translate_ipc_response(&plain, pending),
                Err(error) => {
                    let id = pending
                        .pop_oldest()
                        .map(|(_, entry)| entry.client_id)
                        .unwrap_or_else(|| json!(0));
                    return Some(NativeResponse {
                        id,
                        result: None,
                        error: Some(NativeError {
                            code: -32000,
                            message: format!(
                                "encrypted IPC frame could not be decrypted with the session key: {error}"
                            ),
                        }),
                    });
                }
            }
        }
        let id = pending
            .pop_oldest()
            .map(|(_, entry)| entry.client_id)
            .unwrap_or_else(|| json!(0));
        return Some(NativeResponse {
            id,
            result: None,
            error: Some(NativeError {
                code: -32000,
                message:
                    "encrypted IPC frame received but no session_key was negotiated with the vault; configure the relay endpoint without response encryption"
                        .into(),
            }),
        });
    }
    let internal_id = value.get("id").and_then(Value::as_u64)?;
    let pending_entry = pending.take(internal_id);
    let client_id = pending_entry
        .as_ref()
        .map(|entry| entry.client_id.clone())
        .unwrap_or_else(|| json!(internal_id));
    let method = pending_entry
        .as_ref()
        .map(|entry| entry.method.as_str())
        .unwrap_or("");
    let error = value.get("error").map(|e| NativeError {
        code: e.get("code").and_then(|c| c.as_i64()).unwrap_or(-32000) as i32,
        message: e
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("Unknown")
            .to_string(),
    });
    let result = if error.is_none() {
        map_result_for_method(method, value.get("result").cloned())
    } else {
        None
    };
    Some(NativeResponse {
        id: client_id,
        result,
        error,
    })
}

/// Translate one vault IPC text frame without a session key (plaintext IPC).
pub fn translate_ipc_response(
    value: &Value,
    pending: &mut PendingRequests,
) -> Option<NativeResponse> {
    translate_ipc_response_with_key(value, pending, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};

    #[test]
    fn test_validate_empty_origin() {
        assert!(!validate_origin("", &["abc".into()]));
    }

    #[test]
    fn test_validate_chrome_origin() {
        let ids = vec!["abcdefghijklmnop".into()];
        assert!(validate_origin("chrome-extension://abcdefghijklmnop", &ids));
    }

    #[test]
    fn test_validate_moz_origin() {
        let ids = vec!["myext".into()];
        assert!(validate_origin("moz-extension://myext", &ids));
    }

    #[test]
    fn test_reject_unknown_origin() {
        let ids = vec!["trusted".into()];
        assert!(!validate_origin("chrome-extension://evil", &ids));
    }

    #[test]
    fn test_reject_http_origin() {
        let ids = vec!["trusted".into()];
        assert!(!validate_origin("https://evil.com", &ids));
    }

    #[test]
    fn browser_origin_is_taken_from_argv_not_json_field() {
        let ids = vec!["testid".into()];
        let args: Vec<String> = vec!["chrome-extension://testid".into()];
        assert_eq!(
            extract_browser_origin(&args, &ids).as_deref(),
            Some("chrome-extension://testid")
        );
        assert!(origin_allowed("chrome-extension://testid", &ids, false));
        assert!(!origin_allowed("https://dapp.example", &ids, false));
        assert!(origin_allowed("https://dapp.example", &ids, true));
        assert!(!origin_allowed("", &ids, true));

        // Firefox may pass the bare extension id.
        let ff_args: Vec<String> = vec!["/path/manifest.json".into(), "testid".into()];
        assert_eq!(
            extract_browser_origin(&ff_args, &ids).as_deref(),
            Some("moz-extension://testid")
        );
        assert!(extract_browser_origin(&["https://evil".into()], &ids).is_none());
    }

    #[test]
    fn pending_ids_map_back_to_float_and_string_client_ids() {
        let mut pending = PendingRequests::new(8);
        pending
            .insert(1, json!(1751234567890.5), "eth_getBalance")
            .expect("insert");
        pending
            .insert(2, json!("request-abc"), "eth_accounts")
            .expect("insert");
        assert_eq!(pending.len(), 2);

        let first = translate_ipc_response(
            &json!({"jsonrpc": "2.0", "id": 1, "result": {"balance": "1"}}),
            &mut pending,
        )
        .expect("response");
        assert_eq!(first.id, json!(1751234567890.5));
        assert_eq!(first.result, Some(json!({"balance": "1"})));

        let second = translate_ipc_response(
            &json!({"jsonrpc": "2.0", "id": 2, "result": {"accounts": [{"address": "0xabc"}, {"address": "0xdef"}]}}),
            &mut pending,
        )
        .expect("response");
        assert_eq!(second.id, json!("request-abc"));
        assert_eq!(second.result, Some(json!(["0xabc", "0xdef"])));
        assert!(pending.is_empty());
    }

    #[test]
    fn pending_map_is_bounded() {
        let mut pending = PendingRequests::new(2);
        pending.insert(1, json!(1), "m").expect("first");
        pending.insert(2, json!(2), "m").expect("second");
        let err = pending
            .insert(3, json!(3), "m")
            .expect_err("third exceeds cap");
        assert!(err.contains("too many pending requests"));
        assert_eq!(pending.len(), 2);
        pending.take(1);
        pending.insert(3, json!(3), "m").expect("space freed");
    }

    #[test]
    fn control_frames_without_numeric_id_are_skipped() {
        let mut pending = PendingRequests::default();
        assert!(
            translate_ipc_response(&json!({"type": "session_key", "key": "aa"}), &mut pending)
                .is_none()
        );
    }

    #[test]
    fn session_key_frame_is_parsed_and_used_to_roundtrip_encrypted_frames() {
        let key = [0x5Au8; 32];
        let key_hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            parse_session_key_frame(&json!({"type": "session_key", "key": key_hex})),
            Some(key)
        );
        assert_eq!(
            parse_session_key_frame(&json!({"type": "session_key", "key": "deadbeef"})),
            None
        );
        assert_eq!(
            parse_session_key_frame(&json!({"type": "session_key", "key": "zz"})),
            None
        );
        assert_eq!(
            parse_session_key_frame(&json!({"type": "other", "key": key_hex})),
            None
        );

        let request = json!({"jsonrpc": "2.0", "method": "vault.status", "params": {}, "id": 9});
        let encrypted_frame = encrypt_request_frame(&request, &key).expect("encrypt request");
        assert_eq!(encrypted_frame["__encrypted__"], json!(true));

        // Server-side shape: decrypt request, encrypt response with same key.
        let payload = crypto_core::isolation::extract_encrypted(&encrypted_frame)
            .expect("extract request payload");
        let decrypted_request =
            crypto_core::isolation::decrypt(&key, &payload).expect("decrypt request");
        assert_eq!(decrypted_request, request);

        let response =
            json!({"jsonrpc": "2.0", "id": 9, "result": {"accounts": [{"address": "0xabc"}]}});
        let response_payload =
            crypto_core::isolation::encrypt(&key, &response).expect("encrypt response");
        let wrapped = json!({
            "__encrypted__": true,
            "__payload__": serde_json::to_value(&response_payload).expect("payload json"),
        });

        let mut pending = PendingRequests::default();
        pending
            .insert(9, json!("caller-1"), "eth_accounts")
            .expect("insert");
        let translated =
            translate_ipc_response_with_key(&wrapped, &mut pending, Some(&key)).expect("response");
        assert_eq!(translated.id, json!("caller-1"));
        assert!(translated.error.is_none());
        assert_eq!(translated.result, Some(json!(["0xabc"])));

        // Wrong session key yields a structured error, not a silent drop.
        let mut pending = PendingRequests::default();
        pending
            .insert(9, json!(77.5), "eth_accounts")
            .expect("insert");
        let wrong_key = [0xA5u8; 32];
        let failed = translate_ipc_response_with_key(&wrapped, &mut pending, Some(&wrong_key))
            .expect("error response");
        assert_eq!(failed.id, json!(77.5));
        let error = failed.error.expect("error");
        assert_eq!(error.code, -32000);
        assert!(error.message.contains("could not be decrypted"));
    }

    #[test]
    fn encrypted_frame_returns_structured_error_for_pending_request() {
        let mut pending = PendingRequests::default();
        pending
            .insert(7, json!(42.25), "eth_accounts")
            .expect("insert");
        let response = translate_ipc_response(
            &json!({"__encrypted__": true, "__payload__": "deadbeef"}),
            &mut pending,
        )
        .expect("structured error response");
        assert_eq!(response.id, json!(42.25));
        assert!(response.result.is_none());
        let error = response.error.expect("error");
        assert_eq!(error.code, -32000);
        assert!(error.message.contains("encrypted IPC frame"));
        assert!(pending.is_empty());
    }

    #[test]
    fn eth_request_accounts_result_is_mapped_to_address_array() {
        assert_eq!(
            map_result_for_method(
                "eth_requestAccounts",
                Some(json!({"address": "0x123", "network": "ethereum"}))
            ),
            Some(json!(["0x123"]))
        );
        assert_eq!(
            map_result_for_method("eth_getBalance", Some(json!({"balance": "1"}))),
            Some(json!({"balance": "1"}))
        );
    }

    #[tokio::test]
    async fn response_writer_serializes_concurrent_frames() {
        let (mut reader, server) = duplex(64 * 1024);
        let writer = std::sync::Arc::new(ResponseWriter::new(server));
        let mut tasks = Vec::new();
        for task_index in 0..2u64 {
            let writer = std::sync::Arc::clone(&writer);
            tasks.push(tokio::spawn(async move {
                for index in 0..50u64 {
                    let id = task_index * 1000 + index;
                    let response = NativeResponse {
                        id: json!(id),
                        result: Some(json!({"payload": "x".repeat(64), "id": id})),
                        error: None,
                    };
                    writer.write(&response).await;
                }
            }));
        }

        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..100 {
            let mut len_buf = [0u8; 4];
            reader
                .read_exact(&mut len_buf)
                .await
                .expect("length prefix intact");
            let len = u32::from_le_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).await.expect("body intact");
            let value: Value = serde_json::from_slice(&body).expect("valid JSON frame");
            let id = value["id"].as_u64().expect("numeric id");
            assert_eq!(value["result"]["id"], json!(id));
            assert!(seen.insert(id), "duplicate response id {id}");
        }
        for task in tasks {
            task.await.expect("writer task");
        }
        assert_eq!(seen.len(), 100);
    }
}
