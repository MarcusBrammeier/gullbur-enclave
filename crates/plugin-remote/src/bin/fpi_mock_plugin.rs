//! Minimal mock external plugin speaking `fpi-jsonrpc-1` over stdio.
//!
//! Used by `plugin-remote`'s integration tests (copied into a temp plugin
//! directory with its sha256 pinned in `plugin.toml`). Reads one JSON-RPC
//! request per line from stdin and answers one JSON object per line on stdout.
//!
//! Two test-only methods exercise the reverse host-call channel:
//! `test_host_call` sends one plugin → vault `host.*` request and returns the
//! vault's raw response object, and `test_host_flood` sends twelve sequential
//! `host.ping` requests (exiting quietly if the vault drops the connection).

use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

const METHOD_NOT_FOUND: i64 = -32601;
const PARSE_ERROR: i64 = -32700;
const MOCK_IO_ERROR: i64 = -32000;
const HOST_CALL_ID: &str = "host-1";
const FLOOD_CALLS: u32 = 12;

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut input = stdin.lock();
    let mut out = stdout.lock();
    while let Some(line) = read_line(&mut input) {
        if line.trim().is_empty() {
            continue;
        }
        let response = handle_line(&line, &mut input, &mut out);
        if write_message(&mut out, &response).is_err() {
            break;
        }
    }
}

fn read_line(input: &mut impl BufRead) -> Option<String> {
    let mut line = String::new();
    match input.read_line(&mut line) {
        Ok(0) => None,
        Ok(_) => Some(line),
        Err(_) => None,
    }
}

fn write_message(out: &mut impl Write, message: &Value) -> io::Result<()> {
    writeln!(out, "{message}")?;
    out.flush()
}

fn handle_line(line: &str, input: &mut impl BufRead, out: &mut impl Write) -> Value {
    let request: Value = match serde_json::from_str(line) {
        Ok(request) => request,
        Err(e) => {
            return json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": PARSE_ERROR, "message": format!("parse error: {e}") }
            });
        }
    };
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    match dispatch(method, &params, input, out) {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err((code, message)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }),
    }
}

fn dispatch(
    method: &str,
    params: &Value,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<Value, (i64, String)> {
    match method {
        "get_balance" => Ok(json!({ "confirmed": "42", "unconfirmed": "0", "unit": "MOCK" })),
        "get_transaction_history" => Ok(json!([])),
        "estimate_fee" => Ok(json!({
            "fast": "3",
            "medium": "2",
            "slow": "1",
            "unit": "sat/vB"
        })),
        "validate_address" => {
            let address = params.get("address").and_then(Value::as_str).unwrap_or("");
            Ok(json!(address == "valid"))
        }
        "broadcast_transaction" => Ok(json!("ab".repeat(32))),
        "test_host_call" => host_call(params, input, out),
        "test_host_flood" => host_flood(input, out),
        "test_env" => {
            let mut keys: Vec<String> = std::env::vars().map(|(key, _)| key).collect();
            keys.sort();
            Ok(json!(keys))
        }
        other => Err((METHOD_NOT_FOUND, format!("method not found: {other}"))),
    }
}

/// Send one plugin → vault `host.*` request and return the vault's raw JSON-RPC
/// response object as this method's result.
fn host_call(
    params: &Value,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<Value, (i64, String)> {
    let method = params
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            (
                MOCK_IO_ERROR,
                "test_host_call requires a string 'method'".to_string(),
            )
        })?;
    let host_params = params.get("params").cloned().unwrap_or(Value::Null);
    let request = json!({
        "jsonrpc": "2.0",
        "id": HOST_CALL_ID,
        "method": method,
        "params": host_params,
    });
    write_message(out, &request)
        .map_err(|e| (MOCK_IO_ERROR, format!("failed to write host request: {e}")))?;
    loop {
        let line = read_line(input).ok_or_else(|| {
            (
                MOCK_IO_ERROR,
                "stdin closed while waiting for host response".to_string(),
            )
        })?;
        let Ok(response) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if response.get("id").and_then(Value::as_str) == Some(HOST_CALL_ID) {
            return Ok(response);
        }
    }
}

/// Issue `FLOOD_CALLS` sequential `host.ping` requests. If the vault drops the
/// connection at its host-call limit, exit quietly instead of panicking.
fn host_flood(input: &mut impl BufRead, out: &mut impl Write) -> Result<Value, (i64, String)> {
    for index in 1..=FLOOD_CALLS {
        let id = format!("flood-{index}");
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "host.ping",
            "params": Value::Null,
        });
        if write_message(out, &request).is_err() {
            std::process::exit(0);
        }
        loop {
            let Some(line) = read_line(input) else {
                std::process::exit(0);
            };
            let Ok(response) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if response.get("id").and_then(Value::as_str) == Some(id.as_str()) {
                break;
            }
        }
    }
    Ok(json!("done"))
}
