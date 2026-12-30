//! Headless integration test: Tauri IPC isolation routing via encrypted WebSocket.
//!
//! Proves the full encrypted JSON-RPC round-trip through the isolation pattern:
//!   1. Start IPC server with encryption enabled
//!   2. Hello handshake → receive session key
//!   3. Encrypt JSON-RPC requests with AES-256-GCM using the session key
//!   4. Send encrypted requests → receive encrypted responses
//!   5. Decrypt responses and verify correctness
//!
//! Tests multiple methods, error routing, and tamper detection —
//! all fully local, no GUI, no network.
//!
//! Run: cargo test -p vault-core --test e2e_isolation_routing -- --test-threads=1

use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

use auth_core::AuthManager;
use crypto_core::isolation;
use vault_core::approval::ApprovalQueue;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;

/// Register the vault handlers against an isolated temp persistence dir so
/// `vault.status` never reflects the developer's real `~/.gullbur` keystore.
fn register_isolated(
    handler: &mut ipc_core::handler::MessageHandler,
    ph: Arc<RwLock<PluginHost>>,
    sd: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    mn: Arc<RwLock<Option<String>>>,
    init: Arc<AtomicBool>,
    aq: Arc<RwLock<ApprovalQueue>>,
    am: Arc<AuthManager>,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("gullbur-isolation-{}-{seq}", std::process::id()));
    ipc_handlers::register_vault_handlers_with_persistence(
        handler,
        ph,
        sd,
        mn,
        init,
        aq,
        am,
        Arc::new(vault_core::capability::CapabilityAuthority::new()),
        Arc::new(vault_core::beta_gate::BetaGate::new(&dir)),
        vault_core::SeedPersistence::for_data_dir(&dir),
    );
}

/// Helper: connect to IPC server, do hello handshake, return (write, read, key_bytes).
async fn connect_encrypted(
    port: u16,
    auth_token: &str,
) -> (
    futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
    [u8; 32],
) {
    let (ws, _) = connect_async(format!("ws://127.0.0.1:{port}"))
        .await
        .expect("WebSocket connect");
    let (mut write, mut read) = ws.split();

    // Hello handshake (with one-time token, H2) → session key
    write
        .send(Message::Text(
            format!(r#"{{"type":"hello","token":"{auth_token}"}}"#).into(),
        ))
        .await
        .expect("send hello");

    let session_msg = tokio::time::timeout(Duration::from_secs(5), read.next())
        .await
        .expect("timeout on hello handshake")
        .expect("stream ended")
        .expect("ws error");
    let session_text = match &session_msg {
        Message::Text(t) => t.to_string(),
        o => panic!("expected Text, got: {o:?}"),
    };
    let session_val: serde_json::Value =
        serde_json::from_str(&session_text).expect("valid JSON in session response");
    assert_eq!(session_val["type"], "session_key");
    let key_hex = session_val["key"]
        .as_str()
        .expect("session_key.key")
        .to_string();
    let key_bytes: [u8; 32] = hex::decode(&key_hex)
        .expect("valid hex key")
        .try_into()
        .expect("32-byte key");
    (write, read, key_bytes)
}

/// Helper: encrypt a JSON-RPC request and send it over WebSocket.
/// Uses a concrete Sink type to avoid Debug bound issues with impl Trait.
async fn send_encrypted(
    write: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    key: &[u8; 32],
    method: &str,
    params: serde_json::Value,
    id: u64,
) {
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": id,
    });
    let payload = isolation::encrypt(key, &request).expect("encrypt request");
    let wrapped = serde_json::json!({
        "__encrypted__": true,
        "__payload__": payload,
    });
    write
        .send(Message::Text(wrapped.to_string().into()))
        .await
        .unwrap_or_else(|e| panic!("send encrypted message: {e}"));
}

/// Helper: receive a response and decrypt it, returning the inner JSON.
async fn recv_decrypted(
    read: &mut (
             impl futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
             + Unpin
         ),
    key: &[u8; 32],
) -> serde_json::Value {
    let msg = tokio::time::timeout(Duration::from_secs(5), read.next())
        .await
        .expect("timeout on response")
        .expect("stream ended")
        .expect("ws error");
    let text = match &msg {
        Message::Text(t) => t.to_string(),
        o => panic!("expected Text, got: {o:?}"),
    };
    let val: serde_json::Value = serde_json::from_str(&text).expect("valid JSON response");
    // Must be encrypted wrapper
    assert!(
        val.get("__encrypted__").and_then(|v| v.as_bool()) == Some(true),
        "response must be encrypted: {text}"
    );
    let ep = isolation::extract_encrypted(&val).expect("extract encrypted payload");
    isolation::decrypt(key, &ep).expect("decrypt response")
}

// ── Tests ──────────────────────────────────────────────────────────────────────

const ISOLATION_PORT: u16 = 20005;

/// Test 1: Encrypted round-trip for `get_vault_status` (no network, simple state query).
#[tokio::test]
async fn e2e_isolation_vault_status() {
    let server = ipc_core::server::IpcServer::with_encryption(ISOLATION_PORT, true)
        .expect("create IPC server");
    let token_path = server.auth_token_path().to_path_buf();
    let auth_tok = std::fs::read_to_string(&token_path).expect("read auth token");
    {
        let mut handler = server.handler().await;
        let ph = Arc::new(RwLock::new(PluginHost::new()));
        let sd = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
        let init = Arc::new(AtomicBool::new(false));
        let aq = Arc::new(RwLock::new(ApprovalQueue::new()));
        let am = Arc::new(AuthManager::new());
        let mn = Arc::new(RwLock::new(None));
        register_isolated(&mut handler, ph, sd, mn, init, aq, am);
    }
    let (_handle, _ready) = server.run();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (mut write, mut read, key) = connect_encrypted(ISOLATION_PORT, &auth_tok).await;

    // Send encrypted request for vault.status
    send_encrypted(&mut write, &key, "vault.status", serde_json::json!({}), 1).await;

    let decrypted = recv_decrypted(&mut read, &key).await;
    assert_eq!(decrypted["id"], 1, "response id matches");
    // vault.status while locked exposes only minimal metadata (no accounts).
    assert_eq!(
        decrypted["result"]["initialized"], false,
        "uninitialized vault"
    );
    assert_eq!(
        decrypted["result"]["locked"], true,
        "locked status should report locked"
    );
    assert!(decrypted["result"].get("accounts").is_none());
    assert!(decrypted["result"].get("networks").is_none());

    _handle.abort();
    let _ = std::fs::remove_file(&token_path);
}

/// Test 2: Encrypted round-trip for `vault.stage_mnemonic` (verifies the
/// staged-mnemonic path works through encryption — same pattern as
/// the existing e2e_ipc_encrypted test but with explicit assertions).
#[tokio::test]
async fn e2e_isolation_stage_mnemonic() {
    let port = ISOLATION_PORT + 1;
    let server =
        ipc_core::server::IpcServer::with_encryption(port, true).expect("create IPC server");
    let token_path = server.auth_token_path().to_path_buf();
    let auth_tok = std::fs::read_to_string(&token_path).expect("read auth token");
    {
        let mut handler = server.handler().await;
        let ph = Arc::new(RwLock::new(PluginHost::new()));
        let sd = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
        let init = Arc::new(AtomicBool::new(false));
        let aq = Arc::new(RwLock::new(ApprovalQueue::new()));
        let am = Arc::new(AuthManager::new());
        let mn = Arc::new(RwLock::new(None));
        register_isolated(&mut handler, ph, sd, mn, init, aq, am);
    }
    let (_handle, _ready) = server.run();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (mut write, mut read, key) = connect_encrypted(port, &auth_tok).await;

    send_encrypted(
        &mut write,
        &key,
        "vault.stage_mnemonic",
        serde_json::json!({}),
        42,
    )
    .await;

    let decrypted = recv_decrypted(&mut read, &key).await;
    assert_eq!(decrypted["id"], 42, "response id matches");
    let mnemonic = decrypted["result"]["mnemonic"]
        .as_str()
        .expect("mnemonic string");
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    assert_eq!(words.len(), 24, "24-word mnemonic");

    _handle.abort();
    let _ = std::fs::remove_file(&token_path);
}

/// Test 3: Encrypted round-trip with an unknown method — proves that
/// error responses are ALSO encrypted through the isolation pattern.
#[tokio::test]
async fn e2e_isolation_method_not_found() {
    let port = ISOLATION_PORT + 2;
    let server =
        ipc_core::server::IpcServer::with_encryption(port, true).expect("create IPC server");
    let token_path = server.auth_token_path().to_path_buf();
    let auth_tok = std::fs::read_to_string(&token_path).expect("read auth token");
    {
        let mut handler = server.handler().await;
        let ph = Arc::new(RwLock::new(PluginHost::new()));
        let sd = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
        let init = Arc::new(AtomicBool::new(false));
        let aq = Arc::new(RwLock::new(ApprovalQueue::new()));
        let am = Arc::new(AuthManager::new());
        let mn = Arc::new(RwLock::new(None));
        register_isolated(&mut handler, ph, sd, mn, init, aq, am);
    }
    let (_handle, _ready) = server.run();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (mut write, mut read, key) = connect_encrypted(port, &auth_tok).await;

    send_encrypted(
        &mut write,
        &key,
        "nonexistent_method_xyz",
        serde_json::json!({}),
        99,
    )
    .await;

    let decrypted = recv_decrypted(&mut read, &key).await;
    assert_eq!(decrypted["id"], 99, "error response id matches");
    assert!(
        decrypted.get("error").is_some(),
        "method-not-found must return an error: {decrypted}"
    );
    assert_eq!(
        decrypted["error"]["code"], -32601,
        "method not found error code"
    );

    _handle.abort();
    let _ = std::fs::remove_file(&token_path);
}

/// Test 4: Tampered encrypted payload must be rejected — proves AES-GCM
/// authentication catches any corruption in the isolation path.
#[tokio::test]
async fn e2e_isolation_tampered_payload_rejected() {
    let port = ISOLATION_PORT + 3;
    let server =
        ipc_core::server::IpcServer::with_encryption(port, true).expect("create IPC server");
    let token_path = server.auth_token_path().to_path_buf();
    let auth_tok = std::fs::read_to_string(&token_path).expect("read auth token");
    {
        let mut handler = server.handler().await;
        let ph = Arc::new(RwLock::new(PluginHost::new()));
        let sd = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
        let init = Arc::new(AtomicBool::new(false));
        let aq = Arc::new(RwLock::new(ApprovalQueue::new()));
        let am = Arc::new(AuthManager::new());
        let mn = Arc::new(RwLock::new(None));
        register_isolated(&mut handler, ph, sd, mn, init, aq, am);
    }
    let (_handle, _ready) = server.run();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (mut write, mut read, key) = connect_encrypted(port, &auth_tok).await;

    // Build an encrypted payload, then corrupt it.
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "vault.stage_mnemonic",
        "params": {},
        "id": 7,
    });
    let mut payload = isolation::encrypt(&key, &request).expect("encrypt");
    // Flip a bit in the ciphertext base64 data to corrupt the AES-GCM tag/data.
    let mut bytes = isolation::decode_base64(&payload.data_b64).expect("decode b64");
    if let Some(b) = bytes.last_mut() {
        *b ^= 0xab; // flip bits
    }
    payload.data_b64 = isolation::encode_base64(&bytes);

    let wrapped = serde_json::json!({
        "__encrypted__": true,
        "__payload__": payload,
    });
    write
        .send(Message::Text(wrapped.to_string().into()))
        .await
        .expect("send tampered message");

    // The server should close the connection or drop the message silently
    // (the ipc-core server logs a warning and continues without sending a response
    // when decryption fails — so the next message on the read stream should
    // either be the connection close or a timeout).
    let timeout_result = tokio::time::timeout(Duration::from_millis(1500), read.next()).await;
    match timeout_result {
        Ok(Some(Ok(msg))) => {
            // If we got a message, it should NOT be a successful response to id 7
            if let Message::Text(t) = &msg {
                let val: serde_json::Value =
                    serde_json::from_str(t).unwrap_or(serde_json::Value::Null);
                // The response could be an error or close — but should NOT have result with mnemonic
                assert!(
                    val.get("result").is_none()
                        || val.get("id").and_then(|v| v.as_u64()) != Some(7),
                    "tampered payload must not produce a successful response: {t}"
                );
            }
        }
        Ok(Some(Err(e))) => {
            // Connection error is acceptable — server may drop the connection
            eprintln!("Connection dropped after tampered payload (expected): {e}");
        }
        Ok(None) => {
            // Stream ended — connection closed by server, acceptable
            eprintln!("Stream ended after tampered payload (expected)");
        }
        Err(_elapsed) => {
            // Timeout — server dropped the message silently, which is the expected behavior
            eprintln!("Server silently dropped tampered payload (expected)");
        }
    }

    _handle.abort();
    let _ = std::fs::remove_file(&token_path);
}

/// Test 5: Plaintext (non-encrypted) request on an ENCRYPTED server is
/// REJECTED (fail-closed, H3). The previous lenient path — where the server
/// mirrored plaintext requests with plaintext responses — was removed (a
/// loopback caller could bypass the AES-GCM session). Now the server must refuse
/// the plaintext request with an "encrypted IPC required" error, or close the
/// connection.
#[tokio::test]
async fn e2e_isolation_plaintext_requests_are_refused() {
    let port = ISOLATION_PORT + 4;
    let server =
        ipc_core::server::IpcServer::with_encryption(port, true).expect("create IPC server");
    let token_path = server.auth_token_path().to_path_buf();
    let auth_tok = std::fs::read_to_string(&token_path).expect("read auth token");
    {
        let mut handler = server.handler().await;
        let ph = Arc::new(RwLock::new(PluginHost::new()));
        let sd = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
        let init = Arc::new(AtomicBool::new(false));
        let aq = Arc::new(RwLock::new(ApprovalQueue::new()));
        let am = Arc::new(AuthManager::new());
        let mn = Arc::new(RwLock::new(None));
        register_isolated(&mut handler, ph, sd, mn, init, aq, am);
    }
    let (handle, _ready) = server.run();
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Authenticate, but send a PLAINTEXT JSON-RPC (not wrapped in __encrypted__).
    let (mut write, mut read, _key) = connect_encrypted(port, &auth_tok).await;

    let rpc = r#"{"jsonrpc":"2.0","method":"vault.stage_mnemonic","params":{},"id":10}"#;
    write
        .send(Message::Text(rpc.into()))
        .await
        .expect("send plaintext rpc");

    // The server must refuse: either a fail-closed error response, or a close.
    let resp_msg = tokio::time::timeout(Duration::from_secs(3), read.next())
        .await
        .expect("timeout waiting for fail-closed response");

    match resp_msg {
        Some(Ok(Message::Text(t))) => {
            let resp_val: serde_json::Value =
                serde_json::from_str(&t).expect("valid JSON response");
            // Fail-closed: the server must NOT process the plaintext request as success.
            assert!(
                resp_val.get("result").is_none(),
                "plaintext request on encrypted server must NOT succeed: {t}"
            );
            let err_msg = resp_val["error"]["message"].as_str().unwrap_or("");
            assert!(
                err_msg.contains("encrypted IPC required") || err_msg.contains("plaintext"),
                "expected encrypted-IPC-required error, got: {t}"
            );
        }
        Some(Ok(Message::Close(_))) => {
            // Server closed with a Close frame — acceptable fail-closed.
            eprintln!("Server closed connection on plaintext request (fail-closed OK)");
        }
        Some(Ok(o)) => {
            panic!("expected Text or Close, got: {o:?}");
        }
        Some(Err(e)) => {
            // Connection reset — acceptable fail-closed.
            eprintln!("Connection reset on plaintext request (fail-closed OK): {e}");
        }
        None => {
            // Stream ended — server closed, acceptable fail-closed.
            eprintln!("Stream ended on plaintext request (fail-closed OK)");
        }
    }

    handle.abort();
    let _ = std::fs::remove_file(&token_path);
}

/// Test 6: Sequential encrypted calls with different methods on the same connection —
/// proves the session key persists across multiple isolation requests (stateful routing).
#[tokio::test]
async fn e2e_isolation_sequential_calls_same_session() {
    let port = ISOLATION_PORT + 5;
    let server =
        ipc_core::server::IpcServer::with_encryption(port, true).expect("create IPC server");
    let token_path = server.auth_token_path().to_path_buf();
    let auth_tok = std::fs::read_to_string(&token_path).expect("read auth token");
    {
        let mut handler = server.handler().await;
        let ph = Arc::new(RwLock::new(PluginHost::new()));
        let sd = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
        let init = Arc::new(AtomicBool::new(false));
        let aq = Arc::new(RwLock::new(ApprovalQueue::new()));
        let am = Arc::new(AuthManager::new());
        let mn = Arc::new(RwLock::new(None));
        register_isolated(&mut handler, ph, sd, mn, init, aq, am);
    }
    let (_handle, _ready) = server.run();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (mut write, mut read, key) = connect_encrypted(port, &auth_tok).await;

    // Call 1: vault.status
    send_encrypted(&mut write, &key, "vault.status", serde_json::json!({}), 1).await;
    let resp1 = recv_decrypted(&mut read, &key).await;
    assert_eq!(resp1["id"], 1);
    assert_eq!(resp1["result"]["initialized"], false);
    assert_eq!(resp1["result"]["locked"], true);
    assert!(resp1["result"].get("networks").is_none());

    // Call 2: stage_mnemonic
    send_encrypted(
        &mut write,
        &key,
        "vault.stage_mnemonic",
        serde_json::json!({}),
        2,
    )
    .await;
    let resp2 = recv_decrypted(&mut read, &key).await;
    assert_eq!(resp2["id"], 2);
    let words: Vec<&str> = resp2["result"]["mnemonic"]
        .as_str()
        .expect("mnemonic")
        .split_whitespace()
        .collect();
    assert_eq!(words.len(), 24);

    // Call 3: unknown method (error response must also be encrypted)
    send_encrypted(
        &mut write,
        &key,
        "vault.unknown_method_99",
        serde_json::json!({}),
        3,
    )
    .await;
    let resp3 = recv_decrypted(&mut read, &key).await;
    assert_eq!(resp3["id"], 3);
    assert!(resp3.get("error").is_some(), "error expected: {resp3}");
    assert_eq!(resp3["error"]["code"], -32601);

    _handle.abort();
    let _ = std::fs::remove_file(&token_path);
}
