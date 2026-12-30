//! Extension-relay native-messaging E2E test.
//!
//! Spawns the REAL `gullbur-relay` binary and drives it over its stdio
//! native-messaging protocol (4-byte LE length prefix + JSON). Verifies the
//! end-to-end framing + security gates that don't require a live vault-core
//! connection:
//!   - unknown method  → -32601 Method not found
//!   - approval-gated  → blocked (must never reach the vault unapproved)
//!   - allowed origin  → framed request reaches the routing/forwarding stage
//!
//! Run: cargo test --test relay_e2e -p extension-relay

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// 4-byte LE length prefix + JSON payload (Chrome/Firefox native messaging).
fn frame(json: &str) -> Vec<u8> {
    let mut out = (json.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(json.as_bytes());
    out
}

/// Read one length-prefixed JSON message from the relay's stdout.
fn read_frame(stdout: &mut ChildStdout) -> Option<String> {
    let mut len_buf = [0u8; 4];
    // Poll with a timeout: use non-blocking-ish loop over a small sleep.
    let mut got = 0;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while got < 4 {
        if std::time::Instant::now() > deadline {
            return None;
        }
        match stdout.read(&mut len_buf[got..]) {
            Ok(0) => return None,
            Ok(n) => {
                got += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    }
    let msg_len = u32::from_le_bytes(len_buf) as usize;
    if msg_len > 16 * 1024 * 1024 {
        return None;
    }
    let mut body = vec![0u8; msg_len];
    let mut got = 0;
    while got < msg_len {
        match stdout.read(&mut body[got..]) {
            Ok(0) => return None,
            Ok(n) => got += n,
            Err(_) => return None,
        }
    }
    Some(String::from_utf8_lossy(&body).to_string())
}

/// Shared slot for the IPC auth token so spawn_relay can pass it to the relay.
static AUTH_TOKEN_SLOT: std::sync::OnceLock<std::sync::Mutex<Option<String>>> =
    std::sync::OnceLock::new();
fn auth_token_slot() -> &'static std::sync::Mutex<Option<String>> {
    AUTH_TOKEN_SLOT.get_or_init(|| std::sync::Mutex::new(None))
}

/// Spawn a real IPC WebSocket server on the given port, so the relay's
/// connect/retry loop succeeds and it reaches its stdio message loop.
/// Runs on its own thread with its own tokio runtime.
fn spawn_ws_server(port: u16) {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("test runtime");
        rt.block_on(async {
            let server = ipc_core::server::IpcServer::with_encryption(port, false)
                .expect("create IPC server");
            // Record the token so spawn_relay can pass it to the relay binary.
            *auth_token_slot().lock().unwrap() = std::fs::read_to_string(server.auth_token_path())
                .ok()
                .map(|s| s.trim().to_string());
            let (handle, _ready) = server.run();
            // Keep the runtime alive for the duration of the test.
            tokio::time::sleep(Duration::from_secs(30)).await;
            handle.abort();
        });
    });
    std::thread::sleep(Duration::from_millis(400));
}

/// Real encrypted IPC server (production default): sends a session_key and
/// expects encrypted requests, replying with encrypted responses. Returns the
/// server's one-time auth token directly (bypassing the shared test slot so
/// parallel tests cannot race on it).
fn spawn_encrypted_ws_server(port: u16) -> String {
    let (token_tx, token_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("test runtime");
        rt.block_on(async {
            let server =
                ipc_core::server::IpcServer::new(port).expect("create encrypted IPC server");
            let token = std::fs::read_to_string(server.auth_token_path())
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let _ = token_tx.send(token);
            {
                let mut handler = server.handler().await;
                handler.register("vault.status", |_params| async move {
                    Ok(serde_json::json!({
                        "initialized": true,
                        "accounts": [{"address": "0xencrypted"}],
                    }))
                });
            }
            let (handle, ready) = server.run();
            let _ = ready.await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            handle.abort();
        });
    });
    token_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("encrypted server token")
}

/// Minimal WebSocket server that authenticates (ignores the token hello) and
/// answers each JSON-RPC request with a fixed result, echoing the request id.
fn spawn_echo_ws_server(port: u16, result: serde_json::Value) {
    use futures_util::{SinkExt, StreamExt};
    *auth_token_slot().lock().unwrap() = Some("test-token".into());
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("echo test runtime");
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await
                .expect("bind echo ws");
            let (stream, _peer) = listener.accept().await.expect("accept relay");
            let mut ws = tokio_tungstenite::accept_async(stream)
                .await
                .expect("accept ws");
            // First text frame is the IPC auth token hello; ignore it.
            let _hello = ws.next().await;
            while let Some(Ok(tokio_tungstenite::tungstenite::Message::Text(text))) =
                ws.next().await
            {
                let Ok(request) = serde_json::from_str::<serde_json::Value>(&text) else {
                    continue;
                };
                let Some(id) = request.get("id") else {
                    continue;
                };
                let response = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result,
                });
                let _ = ws
                    .send(tokio_tungstenite::tungstenite::Message::Text(
                        response.to_string().into(),
                    ))
                    .await;
            }
        });
    });
    std::thread::sleep(Duration::from_millis(200));
}

/// Spawn the real relay binary with an explicit auth token.
fn spawn_relay_with_token(port: u16, token: &str) -> (Child, ChildStdin, ChildStdout) {
    static TOKEN_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let bin = env!("CARGO_BIN_EXE_gullbur-relay");
    let token_path = std::env::temp_dir().join(format!(
        "gullbur-relay-e2e-token-{}-{}.token",
        std::process::id(),
        TOKEN_FILE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    if !token.is_empty() {
        std::fs::write(&token_path, token).expect("write relay test token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod relay test token");
        }
    }
    let mut cmd = Command::new(bin);
    cmd.arg("--ipc-port").arg(port.to_string());
    cmd.arg("--allowed-ids").arg("testid");
    if !token.is_empty() {
        cmd.arg("--auth-token-file").arg(&token_path);
    }
    // Browser-passed positional argv origin (trusted; JSON origin ignored).
    cmd.arg("chrome-extension://testid");
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn gullbur-relay");
    let stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    (child, stdin, stdout)
}

/// Spawn the real relay binary with stdin/stdout as native-messaging pipes.
/// The IPC token is passed through a 0600 file (never argv) and the caller
/// origin is the browser-style positional argument.
fn spawn_relay(port: u16) -> (Child, ChildStdin, ChildStdout) {
    let token = auth_token_slot()
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_default();
    spawn_relay_with_token(port, &token)
}

#[test]
fn e2e_unknown_method_returns_error_over_native_pipe() {
    let port = 20981;
    spawn_ws_server(port);
    let (mut child, mut stdin, mut stdout) = spawn_relay(port);
    // Give the relay a moment to start its WS connect loop (fails harmlessly).
    std::thread::sleep(Duration::from_millis(500));

    let msg = serde_json::json!({
        "origin": "chrome-extension://testid",
        "method": "eth_unknownMethod",
        "params": {}
    });
    stdin
        .write_all(&frame(&msg.to_string()))
        .expect("write frame");
    stdin.flush().expect("flush");

    let resp = read_frame(&mut stdout).expect("relay should respond");
    let v: serde_json::Value = serde_json::from_str(&resp).expect("json response");
    let code = v["error"]["code"].as_i64().unwrap_or(-1);
    assert_eq!(code, -32601, "unknown method → METHOD_NOT_FOUND: {resp}");
    child.kill().ok();
}

#[test]
fn e2e_approval_gated_method_blocked() {
    let port = 20982;
    spawn_ws_server(port);
    let (mut child, mut stdin, mut stdout) = spawn_relay(port);
    std::thread::sleep(Duration::from_millis(500));

    // eth_sendTransaction REQUIRES user approval. In relay-only mode it must
    // be blocked BEFORE reaching the vault — never auto-executed.
    let msg = serde_json::json!({
        "origin": "chrome-extension://testid",
        "method": "eth_sendTransaction",
        "params": {"from": "0xabc"}
    });
    stdin
        .write_all(&frame(&msg.to_string()))
        .expect("write frame");
    stdin.flush().expect("flush");

    let resp = read_frame(&mut stdout).expect("relay should respond");
    assert!(
        resp.contains("requires user approval"),
        "sendTransaction must be approval-blocked: {resp}"
    );
    child.kill().ok();
}

#[test]
fn e2e_unrouted_method_not_found() {
    let port = 20983;
    spawn_ws_server(port);
    let (mut child, mut stdin, mut stdout) = spawn_relay(port);
    std::thread::sleep(Duration::from_millis(500));

    let msg = serde_json::json!({
        "origin": "",
        "method": "totally_unknown",
        "params": null
    });
    stdin
        .write_all(&frame(&msg.to_string()))
        .expect("write frame");
    stdin.flush().expect("flush");

    let resp = read_frame(&mut stdout).expect("relay should respond");
    let v: serde_json::Value = serde_json::from_str(&resp).expect("json response");
    assert_eq!(
        v["error"]["code"].as_i64().unwrap_or(-1),
        -32601,
        "unsupported → METHOD_NOT_FOUND: {resp}"
    );
    child.kill().ok();
}

#[test]
fn e2e_float_request_id_is_echoed_back() {
    let port = 20984;
    *auth_token_slot().lock().unwrap() = Some("test-token".into());
    spawn_echo_ws_server(
        port,
        serde_json::json!({
            "initialized": true,
            "accounts": [{"address": "0xabc"}, {"address": "0xdef"}]
        }),
    );
    let (mut child, mut stdin, mut stdout) = spawn_relay(port);
    std::thread::sleep(Duration::from_millis(500));

    // dApp provider ids are floats (Date.now() + Math.random()).
    let msg = serde_json::json!({
        "origin": "https://dapp.example",
        "id": 1751234567890.5,
        "method": "eth_accounts",
        "params": []
    });
    stdin
        .write_all(&frame(&msg.to_string()))
        .expect("write frame");
    stdin.flush().expect("flush");

    let resp = read_frame(&mut stdout).expect("relay should respond");
    let v: serde_json::Value = serde_json::from_str(&resp).expect("json response");
    assert_eq!(
        v["id"].as_f64(),
        Some(1751234567890.5),
        "caller id must be mapped back: {resp}"
    );
    assert!(
        v.get("error").is_none(),
        "eth_accounts through vault.status should succeed: {resp}"
    );
    assert_eq!(v["result"], serde_json::json!(["0xabc", "0xdef"]));
    child.kill().ok();
}

#[test]
fn e2e_encrypted_ipc_frames_are_encrypted_and_decrypted() {
    let port = 20988;
    let token = spawn_encrypted_ws_server(port);
    let (mut child, mut stdin, mut stdout) = spawn_relay_with_token(port, &token);
    std::thread::sleep(Duration::from_millis(600));

    let msg = serde_json::json!({
        "origin": "https://dapp.example",
        "id": 123.5,
        "method": "eth_accounts",
        "params": []
    });
    stdin
        .write_all(&frame(&msg.to_string()))
        .expect("write frame");
    stdin.flush().expect("flush");

    let resp = read_frame(&mut stdout).expect("relay should respond");
    let v: serde_json::Value = serde_json::from_str(&resp).expect("json response");
    assert_eq!(v["id"].as_f64(), Some(123.5), "caller id mapped: {resp}");
    assert!(
        v.get("error").is_none(),
        "encrypted roundtrip failed: {resp}"
    );
    assert_eq!(v["result"], serde_json::json!(["0xencrypted"]));
    child.kill().ok();
}

#[test]
fn e2e_empty_allowed_ids_refuses_to_start() {
    let bin = env!("CARGO_BIN_EXE_gullbur-relay");
    let status = Command::new(bin)
        .args(["--ipc-port", "20985"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("relay exits");
    assert_eq!(
        status.code(),
        Some(2),
        "empty allowlist must refuse to start"
    );
}

#[test]
fn e2e_auth_token_on_argv_is_refused() {
    let bin = env!("CARGO_BIN_EXE_gullbur-relay");
    let status = Command::new(bin)
        .args([
            "--ipc-port",
            "20986",
            "--allowed-ids",
            "testid",
            "--auth-token",
            "secret-in-ps",
            "chrome-extension://testid",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("relay exits");
    assert_eq!(status.code(), Some(2), "--auth-token must be refused");
}

#[test]
fn e2e_origin_not_in_allowlist_refuses_to_start() {
    let bin = env!("CARGO_BIN_EXE_gullbur-relay");
    let status = Command::new(bin)
        .args([
            "--ipc-port",
            "20987",
            "--allowed-ids",
            "some-other-extension",
            "chrome-extension://testid",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("relay exits");
    assert_eq!(
        status.code(),
        Some(2),
        "disallowed argv origin must refuse to start"
    );
}
