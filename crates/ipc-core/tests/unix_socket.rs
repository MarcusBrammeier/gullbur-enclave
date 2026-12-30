//! Unix-socket IPC transport tests (E4 part 3a).
//!
//! Covers the additive unix transport: 0700 directory / 0600 socket rules,
//! SO_PEERCRED uid predicate, stale-socket handling, and the shared
//! WebSocket + token handshake.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::client_async;
use tokio_tungstenite::tungstenite::Message;

use ipc_core::server::IpcServer;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos();
        // Keep the path short: unix socket paths must fit in sockaddr_un
        // (SUN_LEN ~108 bytes) and TMPDIR may point at a deep scratch dir.
        let path =
            PathBuf::from("/tmp").join(format!("gb-ipc-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp base dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[tokio::test]
async fn test_unix_roundtrip_plaintext() {
    let tmp = TempDir::new("roundtrip");
    let sock = tmp.path().join("gullbur-ipc").join("ipc.sock");

    // Plaintext path for the roundtrip test: attach the unix listener to an
    // unencrypted server (the production constructor encrypts by default).
    let server = IpcServer::with_encryption(0, false)
        .expect("create IpcServer")
        .with_unix_socket(&sock);
    {
        let mut handler = server.handler().await;
        handler.register("echo", |params| async move { Ok(params) });
    }

    let (handle, ready) = server.run();
    ready
        .await
        .expect("readiness channel closed")
        .expect("unix listener binds");

    let stream = tokio::net::UnixStream::connect(&sock)
        .await
        .expect("connect to unix socket");
    let (ws, _resp) = client_async("ws://localhost/", stream)
        .await
        .expect("websocket handshake over unix");
    let (mut write, mut read) = ws.split();

    write
        .send(Message::Text(r#"{"type":"hello"}"#.into()))
        .await
        .expect("send hello");

    // Server always sends the session key first.
    let session_msg = tokio::time::timeout(Duration::from_secs(5), read.next())
        .await
        .expect("session key timeout")
        .expect("stream ended")
        .expect("ws error");
    let session_text = session_msg.to_text().expect("session key is text");
    let session_val: serde_json::Value =
        serde_json::from_str(session_text).expect("session key json");
    assert_eq!(session_val["type"], "session_key");

    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "echo",
        "params": {"transport": "unix", "n": 7},
        "id": 42,
    });
    write
        .send(Message::Text(request.to_string().into()))
        .await
        .expect("send rpc request");

    let response = loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), read.next())
            .await
            .expect("response timeout")
            .expect("stream closed")
            .expect("ws error");
        match msg {
            Message::Text(text) => {
                let value: serde_json::Value = serde_json::from_str(&text).expect("response json");
                if value.get("id").and_then(|id| id.as_u64()) == Some(42) {
                    break value;
                }
            }
            other => panic!("unexpected frame while waiting for response: {other:?}"),
        }
    };

    assert_eq!(
        response["result"],
        serde_json::json!({"transport": "unix", "n": 7})
    );
    assert!(
        response.get("error").is_none(),
        "unexpected rpc error: {response}"
    );

    handle.abort();
}

#[tokio::test]
async fn test_unix_token_handshake_is_enforced() {
    let tmp = TempDir::new("token");
    let sock = tmp.path().join("gullbur-ipc").join("ipc.sock");

    // IpcServer::unix is encrypted + token-authenticated by default.
    let server = IpcServer::unix(&sock).expect("create encrypted unix server");
    let called = Arc::new(AtomicBool::new(false));
    {
        let mut handler = server.handler().await;
        let called = Arc::clone(&called);
        handler.register("should_not_run", move |_params| {
            let called = Arc::clone(&called);
            async move {
                called.store(true, Ordering::SeqCst);
                Ok(serde_json::json!({"ran": true}))
            }
        });
    }

    let (handle, ready) = server.run();
    ready
        .await
        .expect("readiness channel closed")
        .expect("unix socket binds");

    let stream = tokio::net::UnixStream::connect(&sock)
        .await
        .expect("connect to unix socket");
    let (ws, _resp) = client_async("ws://localhost/", stream)
        .await
        .expect("websocket handshake over unix");
    let (mut write, mut read) = ws.split();

    write
        .send(Message::Text("wrong-token".into()))
        .await
        .expect("send wrong token");

    let reply = tokio::time::timeout(Duration::from_secs(5), read.next())
        .await
        .expect("auth reply timeout");
    match reply {
        Some(Ok(Message::Text(text))) => assert_eq!(text.to_string(), "auth-failed"),
        other => panic!("expected auth-failed text frame, got: {other:?}"),
    }

    // Give the server task a moment to drop the connection; the handler must
    // never have been invoked.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !called.load(Ordering::SeqCst),
        "handler ran despite a bad token over the unix socket"
    );

    handle.abort();
}

#[tokio::test]
async fn test_unix_refuses_group_readable_directory() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("dir0755");
    let sock_dir = tmp.path().join("bad-dir");
    std::fs::create_dir_all(&sock_dir).expect("create socket dir");
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o755))
        .expect("chmod 0755");
    let sock = sock_dir.join("ipc.sock");

    let server = IpcServer::unix(&sock).expect("construct unix server");
    let (_handle, ready) = server.run();
    let err = ready
        .await
        .expect("readiness channel closed")
        .expect_err("0755 socket directory must be refused");
    assert!(
        err.contains("unsafe mode") && err.contains("0700"),
        "unexpected error: {err}"
    );
    assert!(
        !sock.exists(),
        "socket must not be bound inside an unsafe directory"
    );
    let mode = std::fs::metadata(&sock_dir)
        .expect("stat existing dir")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o755,
        "existing unsafe directory must not be silently chmodded"
    );
}

#[tokio::test]
async fn test_unix_socket_and_directory_permissions() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let tmp = TempDir::new("modes");
    let sock_dir = tmp.path().join("gullbur-ipc");
    let sock = sock_dir.join("ipc.sock");

    let server = IpcServer::unix(&sock).expect("construct unix server");
    let (handle, ready) = server.run();
    ready
        .await
        .expect("readiness channel closed")
        .expect("unix socket binds");

    let dir_mode = std::fs::metadata(&sock_dir)
        .expect("stat socket dir")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "created socket directory must be 0700");

    let meta = std::fs::metadata(&sock).expect("stat socket");
    assert!(
        meta.file_type().is_socket(),
        "socket path must be a unix socket"
    );
    let sock_mode = meta.permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600, "socket inode must be 0600");

    // Dropping (aborting) the server task must remove the socket file.
    handle.abort();
    for _ in 0..100 {
        if !sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !sock.exists(),
        "socket file should be removed when the server task is dropped"
    );
}

#[tokio::test]
async fn test_unix_refuses_plain_file_at_socket_path() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("plainfile");
    let sock_dir = tmp.path().join("sockdir");
    std::fs::create_dir_all(&sock_dir).expect("create socket dir");
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700");
    let sock = sock_dir.join("ipc.sock");
    std::fs::write(&sock, b"not a socket").expect("write plain file");

    let server = IpcServer::unix(&sock).expect("construct unix server");
    let (_handle, ready) = server.run();
    let err = ready
        .await
        .expect("readiness channel closed")
        .expect_err("plain file at socket path must be refused");
    assert!(err.contains("not a unix socket"), "unexpected error: {err}");
    assert_eq!(
        std::fs::read(&sock).expect("plain file must be left intact"),
        b"not a socket"
    );
}

#[tokio::test]
async fn test_unix_replaces_stale_socket_and_refuses_live_one() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("stale");
    let sock_dir = tmp.path().join("ipc");
    std::fs::create_dir_all(&sock_dir).expect("create socket dir");
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700");
    let sock = sock_dir.join("ipc.sock");

    // Bind then drop a std listener to leave a stale socket inode behind.
    {
        let _stale = std::os::unix::net::UnixListener::bind(&sock).expect("bind stale socket");
    }
    assert!(sock.exists(), "stale socket inode should remain on disk");

    let server = IpcServer::unix(&sock).expect("construct unix server");
    let (handle, ready) = server.run();
    ready
        .await
        .expect("readiness channel closed")
        .expect("stale socket must be replaced");

    // A second server on the same path must refuse to start: first is live.
    let second = IpcServer::unix(&sock).expect("construct second unix server");
    let (_handle2, ready2) = second.run();
    let err = ready2
        .await
        .expect("readiness channel closed")
        .expect_err("live socket must be refused");
    assert!(err.contains("already listening"), "unexpected error: {err}");

    handle.abort();
}

// ── WebSocket upgrade hardening: Origin allowlist, connection cap, msg cap ──

use tokio::io::AsyncReadExt;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

fn request_with_origin(origin: Option<&str>) -> tokio_tungstenite::tungstenite::http::Request<()> {
    let mut request = "ws://localhost/"
        .into_client_request()
        .expect("client request");
    if let Some(origin) = origin {
        request.headers_mut().insert(
            "origin",
            HeaderValue::from_str(origin).expect("origin header value"),
        );
    }
    request
}

#[tokio::test]
async fn test_ws_origin_allowlist_rejects_browsers_and_allows_tauri_and_native() {
    let tmp = TempDir::new("origin");
    let sock = tmp.path().join("gullbur-ipc").join("ipc.sock");
    let server = IpcServer::with_encryption(0, false)
        .expect("create IpcServer")
        .with_unix_socket(&sock);
    let (handle, ready) = server.run();
    ready
        .await
        .expect("readiness channel closed")
        .expect("unix listener binds");

    // Any Origin outside the Tauri allowlist must be rejected at the WS
    // handshake (CSWSH defence).
    for origin in [
        "https://evil.example",
        "http://localhost:5173",
        "null",
        "file://",
        "https://tauri.localhost.evil.example",
    ] {
        let stream = tokio::net::UnixStream::connect(&sock)
            .await
            .expect("connect");
        let result = client_async(request_with_origin(Some(origin)), stream).await;
        assert!(
            result.is_err(),
            "origin {origin:?} must be rejected during the handshake"
        );
    }

    // Allowed Tauri Origins and native clients (no Origin header) succeed.
    for origin in [
        None,
        Some("tauri://localhost"),
        Some("http://tauri.localhost"),
        Some("https://tauri.localhost"),
    ] {
        let stream = tokio::net::UnixStream::connect(&sock)
            .await
            .expect("connect");
        let (ws, _) = client_async(request_with_origin(origin), stream)
            .await
            .unwrap_or_else(|e| panic!("origin {origin:?} must be accepted: {e}"));
        let (mut write, mut read) = ws.split();
        write
            .send(Message::Text(r#"{"type":"hello"}"#.into()))
            .await
            .expect("send hello");
        let msg = tokio::time::timeout(Duration::from_secs(5), read.next())
            .await
            .expect("session key timeout")
            .expect("stream ended")
            .expect("ws error");
        let text = msg.to_text().expect("session key text");
        let value: serde_json::Value = serde_json::from_str(text).expect("json");
        assert_eq!(value["type"], "session_key");
        let _ = write.send(Message::Close(None)).await;
    }

    handle.abort();
}

#[tokio::test]
async fn test_connection_cap_rejects_excess_connections() {
    let tmp = TempDir::new("conncap");
    let sock = tmp.path().join("gullbur-ipc").join("ipc.sock");
    let server = IpcServer::with_encryption(0, false)
        .expect("create IpcServer")
        .with_unix_socket(&sock)
        .with_max_connections(2);
    let (handle, ready) = server.run();
    ready
        .await
        .expect("readiness channel closed")
        .expect("unix listener binds");

    // Hold two raw connections open (each accepted connection holds a permit
    // while it waits for the WS handshake).
    let first = tokio::net::UnixStream::connect(&sock)
        .await
        .expect("first connection");
    let second = tokio::net::UnixStream::connect(&sock)
        .await
        .expect("second connection");
    tokio::time::sleep(Duration::from_millis(150)).await;

    // The third connection is accepted and immediately dropped by the cap.
    let mut third = tokio::net::UnixStream::connect(&sock)
        .await
        .expect("third connection reachable in backlog");
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_millis(800), third.read(&mut buf)).await;
    match read {
        Ok(Ok(0)) => {}
        Ok(Err(_)) => {}
        other => panic!("excess connection should be closed by the server, got {other:?}"),
    }

    drop(first);
    drop(second);
    handle.abort();
}

#[tokio::test]
async fn test_message_size_cap_rejects_oversized_frame() {
    let tmp = TempDir::new("msgcap");
    let sock = tmp.path().join("gullbur-ipc").join("ipc.sock");
    let server = IpcServer::with_encryption(0, false)
        .expect("create IpcServer")
        .with_unix_socket(&sock)
        .with_max_message_bytes(256);
    let called = Arc::new(AtomicBool::new(false));
    {
        let mut handler = server.handler().await;
        let called = Arc::clone(&called);
        handler.register("should_not_run", move |_params| {
            let called = Arc::clone(&called);
            async move {
                called.store(true, Ordering::SeqCst);
                Ok(serde_json::json!({"ran": true}))
            }
        });
    }
    let (handle, ready) = server.run();
    ready
        .await
        .expect("readiness channel closed")
        .expect("unix listener binds");

    let stream = tokio::net::UnixStream::connect(&sock)
        .await
        .expect("connect");
    let (ws, _) = client_async("ws://localhost/", stream)
        .await
        .expect("websocket handshake");
    let (mut write, mut read) = ws.split();
    write
        .send(Message::Text(r#"{"type":"hello"}"#.into()))
        .await
        .expect("send hello");
    let session_msg = tokio::time::timeout(Duration::from_secs(5), read.next())
        .await
        .expect("session key timeout")
        .expect("stream ended")
        .expect("ws error");
    assert!(session_msg.to_text().expect("text").contains("session_key"));

    // Oversized text frame (> 256 bytes) must be rejected/closed, and the
    // handler must never be invoked.
    let oversized = "x".repeat(2048);
    let _ = write.send(Message::Text(oversized.into())).await;
    let next = tokio::time::timeout(Duration::from_secs(2), read.next()).await;
    match next {
        Ok(Some(Ok(Message::Close(_)))) => {}
        Ok(Some(Err(_))) => {}
        Ok(None) => {}
        other => panic!("oversized frame should close/error the connection, got {other:?}"),
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !called.load(Ordering::SeqCst),
        "handler must not run after an oversized message"
    );
    handle.abort();
}
