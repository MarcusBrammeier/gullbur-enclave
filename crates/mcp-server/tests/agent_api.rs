#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Agent API tests: `vault_call` gating, curated tool mappings, approval
//! reporting, origin/capability injection, schema validation and size/rate caps.

use mcp_server::{
    DEFAULT_AGENT_ALLOWLIST, DevManager, KNOWN_METHODS, McpServer, Mode, TOOL_SCHEMA_VERSION,
    VaultClient, handle_line, is_protected, method_allowed, read_capability_grant,
};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct MockVault {
    calls: RecordedCalls,
}

impl MockVault {
    fn new() -> (Self, RecordedCalls) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                calls: Arc::clone(&calls),
            },
            calls,
        )
    }
}

#[allow(async_fn_in_trait)]
impl VaultClient for MockVault {
    async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.calls
            .lock()
            .unwrap()
            .push((method.to_string(), params.clone()));
        match method {
            "vault.status" => Ok(json!({
                "initialized": true,
                "accounts": [{"network": "bitcoin", "address": "bc1qexample"}],
                "networks": ["bitcoin", "ethereum"],
                "plugins": ["btc", "evm"]
            })),
            "vault.unlock" => Ok(json!({"unlocked": true, "capability": "cap-secret-token-123"})),
            "vault.get_balance" => Ok(json!({"balance": "42"})),
            "vault.send_transaction" => Ok(json!({"txid": "deadbeef", "network": "bitcoin"})),
            "vault.x402_pay" => Ok(json!({"status": 200, "paid": false})),
            other => Ok(json!({"ok": true, "method": other})),
        }
    }
}

type RecordedCalls = Arc<Mutex<Vec<(String, Value)>>>;

type TestServer = (McpServer<MockVault>, RecordedCalls);

fn server(mode: Mode) -> TestServer {
    let (mock, calls) = MockVault::new();
    let server =
        McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests")).with_mode(mode);
    (server, calls)
}

fn allow(methods: &[&str]) -> Option<Vec<String>> {
    Some(methods.iter().map(|m| (*m).to_string()).collect())
}

async fn send<C: VaultClient>(server: &mut McpServer<C>, request: Value) -> Option<Value> {
    let line = handle_line(server, &request.to_string()).await?;
    Some(serde_json::from_str(&line).expect("response must be JSON"))
}

async fn call_tool<C: VaultClient>(
    server: &mut McpServer<C>,
    name: &str,
    arguments: Value,
) -> Value {
    let response = send(
        server,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }),
    )
    .await
    .expect("tools/call always responds");
    assert!(
        response.get("error").is_none(),
        "unexpected JSON-RPC error: {response}"
    );
    response["result"].clone()
}

fn text_of(result: &Value) -> String {
    result["content"][0]["text"]
        .as_str()
        .expect("content[0].text string")
        .to_string()
}

fn parsed(result: &Value) -> Value {
    serde_json::from_str(&text_of(result)).expect("tool result text must be JSON")
}

fn called(calls: &RecordedCalls) -> Vec<(String, Value)> {
    calls.lock().unwrap().clone()
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "gullbur-mcp-agent-api-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write_file(&self, name: &str, contents: &str, mode: u32) -> PathBuf {
        let path = self.path.join(name);
        std::fs::write(&path, contents).expect("write temp capability file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("set temp file permissions");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[tokio::test]
async fn initialize_echoes_tool_schema_version_and_approval_instructions() {
    let (mut server, _) = server(Mode::Agent);
    let resp = send(
        &mut server,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    )
    .await
    .unwrap();
    assert_eq!(
        resp["result"]["serverInfo"]["toolSchemaVersion"],
        TOOL_SCHEMA_VERSION
    );
    let instructions = resp["result"]["instructions"].as_str().unwrap();
    assert!(instructions.contains("never auto-approves"));
    assert!(instructions.contains("desktop"));
}

#[test]
fn method_allowlist_rules_are_pure() {
    assert_eq!(KNOWN_METHODS.len(), 43);
    assert!(is_protected("vault.get_balance"));
    assert!(is_protected("vault.send_token"));
    assert!(is_protected("vault.ledger_import_evm_account"));
    assert!(is_protected("vault.set_account_label"));
    assert!(is_protected("vault.address_book_add"));
    assert!(is_protected("vault.address_book_remove"));
    assert!(is_protected("vault.address_book_list"));
    assert!(is_protected("vault.list_labels"));
    assert!(is_protected("vault.list_pending_transactions"));
    assert!(is_protected("vault.remove_pending_transaction"));
    assert!(is_protected("vault.set_tor_enabled"));
    assert!(is_protected("vault.set_fiat_enabled"));
    assert!(!is_protected("vault.ledger_status"));
    assert!(!is_protected("vault.status"));
    assert!(!is_protected("vault.get_tor_status"));
    assert!(!is_protected("vault.get_fiat_settings"));
    assert!(!is_protected("vault.get_fiat_prices"));

    // Dev: every known method except export_seed.
    assert!(method_allowed(Mode::Dev, None, "vault.status").is_ok());
    assert!(method_allowed(Mode::Dev, None, "vault.send_transaction").is_ok());
    assert!(method_allowed(Mode::Dev, None, "vault.add_watch_only_account").is_ok());
    assert!(method_allowed(Mode::Dev, None, "vault.export_seed").is_err());
    assert!(
        method_allowed(
            Mode::Dev,
            allow(&["vault.export_seed"]).as_deref(),
            "vault.export_seed"
        )
        .is_err(),
        "export_seed must stay blocked even when listed"
    );
    assert!(method_allowed(Mode::Dev, None, "vault.not_a_method").is_err());

    // Agent: safe default read-only set unless a file allowlist is supplied.
    assert!(method_allowed(Mode::Agent, None, "vault.status").is_ok());
    assert!(method_allowed(Mode::Dev, None, "vault.get_tor_status").is_ok());
    assert!(method_allowed(Mode::Dev, None, "vault.set_tor_enabled").is_ok());
    assert!(method_allowed(Mode::Agent, None, "vault.get_balance").is_ok());
    for denied_by_default in [
        "vault.send_transaction",
        "vault.sign_transaction",
        "vault.broadcast_transaction",
        "vault.create_account",
        "vault.send_token",
        "vault.set_tor_enabled",
        "vault.x402_pay",
        "vault.unlock",
        "vault.stage_mnemonic",
        "vault.initialize",
        "vault.export_seed",
    ] {
        assert!(
            method_allowed(Mode::Agent, None, denied_by_default).is_err(),
            "{denied_by_default} must not be in the safe default allowlist"
        );
    }
    assert_eq!(DEFAULT_AGENT_ALLOWLIST.len(), 10);
    for method in DEFAULT_AGENT_ALLOWLIST {
        assert!(method_allowed(Mode::Agent, None, method).is_ok());
    }

    let explicit = allow(&["vault.send_transaction", "vault.status"]);
    assert!(method_allowed(Mode::Agent, explicit.as_deref(), "vault.send_transaction").is_ok());
    assert!(method_allowed(Mode::Agent, explicit.as_deref(), "vault.get_balance").is_err());
    let empty: Vec<String> = Vec::new();
    assert!(method_allowed(Mode::Agent, Some(&empty), "vault.status").is_err());
}

#[tokio::test]
async fn curated_tools_map_1to1_to_ipc_methods() {
    let (server, calls) = server(Mode::Dev);
    let mut server = server.with_capability(Some("cap-xyz".to_string()));

    let calls_spec: Vec<(&str, Value)> = vec![
        ("list_accounts", json!({})),
        ("list_networks", json!({})),
        (
            "get_balance",
            json!({"network": "bitcoin", "address": "bc1qexample"}),
        ),
        (
            "get_history",
            json!({"network": "bitcoin", "address": "bc1qexample", "limit": 5}),
        ),
        ("estimate_fee", json!({"network": "bitcoin"})),
        ("create_account", json!({"network": "bitcoin", "index": 2})),
        (
            "send_transaction",
            json!({
                "network": "bitcoin",
                "from": "bc1qfrom",
                "to": "bc1qto",
                "amount": "1000"
            }),
        ),
        (
            "sign_transaction",
            json!({"network": "bitcoin", "tx_hex": "00ff", "key_id": "bip44-eth-0"}),
        ),
        (
            "broadcast_transaction",
            json!({"network": "bitcoin", "signed_tx_hex": "00ff"}),
        ),
        ("list_plugins", json!({})),
        ("beta_gate_get", json!({})),
        ("beta_gate_set", json!({"acknowledged": true})),
        (
            "x402_pay",
            json!({
                "url": "https://example.test/paid",
                "method": "POST",
                "body": "{}",
                "headers": {"x-demo": "1"},
                "network": "base-sepolia"
            }),
        ),
        (
            "token_metadata",
            json!({"network": "ethereum", "token": "0x1"}),
        ),
        (
            "token_balance",
            json!({"network": "ethereum", "token": "0x1", "owner": "0x2"}),
        ),
        (
            "send_token",
            json!({
                "network": "ethereum",
                "token": "0x1",
                "from": "0x2",
                "to": "0x3",
                "amount": "5"
            }),
        ),
        (
            "eth_call",
            json!({"network": "ethereum", "to": "0x4", "data": "0x"}),
        ),
    ];

    for (tool, args) in &calls_spec {
        let result = call_tool(&mut server, tool, args.clone()).await;
        assert!(
            result.get("isError").is_none(),
            "{tool} returned error: {}",
            text_of(&result)
        );
    }

    let calls = called(&calls);
    let methods: Vec<&str> = calls.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(
        methods,
        vec![
            "vault.status",
            "vault.status",
            "vault.get_balance",
            "vault.get_transaction_history",
            "vault.estimate_fee",
            "vault.create_account",
            "vault.send_transaction",
            "vault.sign_transaction",
            "vault.broadcast_transaction",
            "vault.list_plugins",
            "vault.get_beta_gate",
            "vault.set_beta_gate",
            "vault.x402_pay",
            "vault.token_metadata",
            "vault.token_balance",
            "vault.send_token",
            "vault.eth_call",
        ]
    );

    // list_accounts / list_networks call vault.status with no params.
    assert_eq!(calls[0].1, json!({}));
    assert_eq!(calls[1].1, json!({}));
    // get_balance: protected -> capability injected, no origin.
    assert_eq!(
        calls[2].1,
        json!({
            "network": "bitcoin",
            "address": "bc1qexample",
            "__capability": "cap-xyz"
        })
    );
    assert_eq!(
        calls[3].1,
        json!({
            "network": "bitcoin",
            "address": "bc1qexample",
            "limit": 5,
            "__capability": "cap-xyz"
        })
    );
    // estimate_fee is Open: no capability, no origin.
    assert_eq!(calls[4].1, json!({"network": "bitcoin"}));
    // create_account: origin forced + capability injected.
    assert_eq!(
        calls[5].1,
        json!({
            "network": "bitcoin",
            "index": 2,
            "origin": "mcp:dev",
            "__capability": "cap-xyz"
        })
    );
    assert_eq!(
        calls[6].1,
        json!({
            "network": "bitcoin",
            "from": "bc1qfrom",
            "to": "bc1qto",
            "amount": "1000",
            "origin": "mcp:dev",
            "__capability": "cap-xyz"
        })
    );
    assert_eq!(
        calls[7].1,
        json!({
            "network": "bitcoin",
            "tx_hex": "00ff",
            "key_id": "bip44-eth-0",
            "origin": "mcp:dev",
            "__capability": "cap-xyz"
        })
    );
    // broadcast_transaction is approval-gated, so MCP forces its origin too.
    assert_eq!(
        calls[8].1,
        json!({
            "network": "bitcoin",
            "signed_tx_hex": "00ff",
            "origin": "mcp:dev",
            "__capability": "cap-xyz"
        })
    );
    assert_eq!(calls[9].1, json!({}));
    assert_eq!(calls[10].1, json!({}));
    assert_eq!(
        calls[11].1,
        json!({"acknowledged": true, "origin": "mcp:dev", "__capability": "cap-xyz"})
    );
    assert_eq!(
        calls[12].1,
        json!({
            "url": "https://example.test/paid",
            "method": "POST",
            "body": "{}",
            "headers": {"x-demo": "1"},
            "network": "base-sepolia",
            "origin": "mcp:dev",
            "__capability": "cap-xyz"
        })
    );
    // token_metadata / eth_call are Open reads.
    assert_eq!(calls[13].1, json!({"network": "ethereum", "token": "0x1"}));
    assert_eq!(
        calls[14].1,
        json!({
            "network": "ethereum",
            "token": "0x1",
            "owner": "0x2",
            "__capability": "cap-xyz"
        })
    );
    assert_eq!(
        calls[15].1,
        json!({
            "network": "ethereum",
            "token": "0x1",
            "from": "0x2",
            "to": "0x3",
            "amount": "5",
            "origin": "mcp:dev",
            "__capability": "cap-xyz"
        })
    );
    assert_eq!(
        calls[16].1,
        json!({"network": "ethereum", "to": "0x4", "data": "0x"})
    );
}

#[tokio::test]
async fn vault_call_forwards_allowed_method_with_capability_and_forced_origin() {
    let (mock, calls) = MockVault::new();
    let mut server = McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests"))
        .with_mode(Mode::Agent)
        .with_capability(Some("cap-secret-token-123".to_string()))
        .with_method_allowlist(allow(&[
            "vault.status",
            "vault.get_balance",
            "vault.send_transaction",
        ]));

    let result = call_tool(
        &mut server,
        "vault_call",
        json!({
            "method": "vault.send_transaction",
            "params": {
                "network": "bitcoin",
                "from": "bc1qfrom",
                "to": "bc1qto",
                "amount": "1000",
                "origin": "spoofed-origin",
                "__capability": "attacker-supplied"
            }
        }),
    )
    .await;
    assert!(result.get("isError").is_none(), "{}", text_of(&result));

    let open = call_tool(
        &mut server,
        "vault_call",
        json!({"method": "vault.status", "params": {"__capability": "attacker-supplied"}}),
    )
    .await;
    assert!(open.get("isError").is_none(), "{}", text_of(&open));

    let calls = called(&calls);
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "vault.send_transaction");
    assert_eq!(
        calls[0].1,
        json!({
            "network": "bitcoin",
            "from": "bc1qfrom",
            "to": "bc1qto",
            "amount": "1000",
            "origin": "mcp:agent",
            "__capability": "cap-secret-token-123"
        }),
        "vault_call must force origin and replace attacker __capability"
    );
    assert_eq!(calls[1].0, "vault.status");
    assert_eq!(
        calls[1].1,
        json!({}),
        "reserved __capability must be stripped from open methods"
    );
}

#[tokio::test]
async fn agent_default_allowlist_rejects_mutations_without_ipc_call() {
    let (mock, calls) = MockVault::new();
    let mut server = McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests"))
        .with_mode(Mode::Agent)
        .with_capability(Some("ab".repeat(32)));

    let via_generic = call_tool(
        &mut server,
        "vault_call",
        json!({
            "method": "vault.send_transaction",
            "params": {
                "network": "bitcoin",
                "from": "bc1qfrom",
                "to": "bc1qto",
                "amount": "1"
            }
        }),
    )
    .await;
    assert_eq!(via_generic["isError"], true);
    assert!(
        text_of(&via_generic).contains("not allowed for this agent session"),
        "got: {}",
        text_of(&via_generic)
    );

    let via_curated = call_tool(
        &mut server,
        "send_transaction",
        json!({"network": "bitcoin", "from": "bc1qfrom", "to": "bc1qto", "amount": "1"}),
    )
    .await;
    assert_eq!(via_curated["isError"], true);
    assert!(text_of(&via_curated).contains("not allowed for this agent session"));

    let unlock = call_tool(
        &mut server,
        "vault_call",
        json!({"method": "vault.unlock", "params": {"passphrase": "pw"}}),
    )
    .await;
    assert_eq!(unlock["isError"], true);
    assert!(text_of(&unlock).contains("not allowed for this agent session"));

    assert!(
        called(&calls).is_empty(),
        "disallowed methods must never reach the vault IPC"
    );

    let ok = call_tool(&mut server, "vault_call", json!({"method": "vault.status"})).await;
    assert!(ok.get("isError").is_none());
    assert_eq!(called(&calls).len(), 1);
}

#[tokio::test]
async fn vault_call_rejects_methods_outside_explicit_allowlist() {
    let (mock, calls) = MockVault::new();
    let mut server = McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests"))
        .with_mode(Mode::Agent)
        .with_capability(Some("cd".repeat(32)))
        .with_method_allowlist(allow(&["vault.status"]));

    let result = call_tool(
        &mut server,
        "vault_call",
        json!({
            "method": "vault.get_balance",
            "params": {"network": "bitcoin", "address": "bc1qexample"}
        }),
    )
    .await;
    assert_eq!(result["isError"], true);
    assert!(text_of(&result).contains("not allowed for this agent session"));
    assert!(called(&calls).is_empty());
}

#[tokio::test]
async fn vault_call_blocks_export_seed_in_every_mode_even_when_listed() {
    let (mut dev_server, dev_calls) = server(Mode::Dev);
    let result = call_tool(
        &mut dev_server,
        "vault_call",
        json!({"method": "vault.export_seed", "params": {}}),
    )
    .await;
    assert_eq!(result["isError"], true);
    let text = text_of(&result);
    assert!(text.contains("blocked"), "got: {text}");
    assert!(text.contains("seed export"), "got: {text}");
    assert!(called(&dev_calls).is_empty());

    let (mock, agent_calls) = MockVault::new();
    let mut agent_server =
        McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests"))
            .with_mode(Mode::Agent)
            .with_capability(Some("ef".repeat(32)))
            .with_method_allowlist(allow(&["vault.export_seed", "vault.status"]));
    let result = call_tool(
        &mut agent_server,
        "vault_call",
        json!({"method": "vault.export_seed", "params": {}}),
    )
    .await;
    assert_eq!(result["isError"], true);
    assert!(text_of(&result).contains("seed export is never available through MCP"));
    assert!(
        called(&agent_calls).is_empty(),
        "export_seed must be blocked before any IPC call, even if allowlisted"
    );

    // And as a curated tool it does not exist.
    let unknown = call_tool(&mut agent_server, "vault_export_seed", json!({})).await;
    assert_eq!(unknown["isError"], true);
    assert!(text_of(&unknown).contains("Unknown tool"));
    assert!(called(&agent_calls).is_empty());
}

#[tokio::test]
async fn vault_call_rejects_unknown_method_without_ipc_call() {
    let (mut server, calls) = server(Mode::Dev);
    for method in ["vault.unlisted", "vault.not_a_method", "status"] {
        let result = call_tool(&mut server, "vault_call", json!({"method": method})).await;
        assert_eq!(result["isError"], true, "method {method}");
        let text = text_of(&result);
        assert!(
            text.contains("unknown vault method"),
            "method {method}: got {text}"
        );
    }
    assert!(called(&calls).is_empty());
}

#[tokio::test]
async fn vault_call_validates_arguments_without_ipc_call() {
    let (mut server, calls) = server(Mode::Dev);
    let cases = [
        (json!({}), "missing required argument 'method'"),
        (json!({"method": ""}), "missing required argument 'method'"),
        (json!({"method": 42}), "missing required argument 'method'"),
        (
            json!({"method": "vault.status", "params": "oops"}),
            "'params' must be an object",
        ),
        (
            json!({"method": "vault.status", "extra": true}),
            "unknown argument 'extra'",
        ),
    ];
    for (args, needle) in cases {
        let result = call_tool(&mut server, "vault_call", args).await;
        assert_eq!(result["isError"], true, "expected error for {needle}");
        let text = text_of(&result);
        assert!(text.contains(needle), "expected '{needle}' in {text}");
    }
    assert!(called(&calls).is_empty());
}

#[tokio::test]
async fn vault_call_params_and_tool_arguments_have_size_caps() {
    let (mut server, calls) = server(Mode::Dev);

    let big_params = json!({
        "method": "vault.status",
        "params": {"data": "x".repeat(128 * 1024 + 1)}
    });
    let result = call_tool(&mut server, "vault_call", big_params).await;
    assert_eq!(result["isError"], true);
    assert!(
        text_of(&result).contains("params exceed the 128 KiB size cap"),
        "got: {}",
        text_of(&result)
    );

    let huge_args = json!({
        "method": "vault.status",
        "params": {"data": "x".repeat(300 * 1024)}
    });
    let result = call_tool(&mut server, "vault_call", huge_args).await;
    assert_eq!(result["isError"], true);
    assert!(
        text_of(&result).contains("arguments exceed the 256 KiB size cap"),
        "got: {}",
        text_of(&result)
    );
    assert!(called(&calls).is_empty());
}

#[tokio::test]
async fn rate_limit_caps_tool_calls() {
    let (mock, calls) = MockVault::new();
    let mut server = McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests"))
        .with_mode(Mode::Dev)
        .with_rate_limit(2, Duration::from_secs(60));

    for _ in 0..2 {
        let result = call_tool(&mut server, "vault_status", json!({})).await;
        assert!(result.get("isError").is_none());
    }
    let limited = call_tool(&mut server, "vault_status", json!({})).await;
    assert_eq!(limited["isError"], true);
    let text = text_of(&limited);
    assert!(text.contains("rate limit exceeded"), "got: {text}");
    assert_eq!(called(&calls).len(), 2);
}

#[tokio::test]
async fn list_pending_approvals_reports_desktop_ui_flow_without_ipc_call() {
    let (mut server, calls) = server(Mode::Agent);
    let result = call_tool(&mut server, "list_pending_approvals", json!({})).await;
    assert!(result.get("isError").is_none(), "{}", text_of(&result));
    let value = parsed(&result);
    assert_eq!(value["supported"], false);
    assert!(value["pending"].is_null());
    assert_eq!(value["source"], "desktop-ui");
    let reason = value["reason"].as_str().unwrap();
    assert!(reason.contains("no approval-queue read method"), "{reason}");
    let message = value["message"].as_str().unwrap();
    assert!(message.contains("never auto-approves"), "{message}");
    assert!(message.contains("desktop"), "{message}");
    assert!(message.contains("-32003"), "{message}");
    assert!(
        called(&calls).is_empty(),
        "list_pending_approvals must not invent or call an IPC method"
    );
}

#[tokio::test]
async fn agent_legacy_bare_token_gets_safe_default_allowlist() {
    let dir = TempDir::new("bare");
    let token = "ab".repeat(32);
    let path = dir.write_file("agent.cap", &format!("{token}\n"), 0o600);
    let grant = read_capability_grant(&path).expect("grant loads");
    assert_eq!(grant.methods, None);

    let (mock, calls) = MockVault::new();
    let mut server = McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests"))
        .with_mode(Mode::Agent)
        .with_capability(Some(grant.token.clone()))
        .with_method_allowlist(grant.methods.clone());

    let balance = call_tool(
        &mut server,
        "get_balance",
        json!({"network": "bitcoin", "address": "bc1qexample"}),
    )
    .await;
    assert!(balance.get("isError").is_none(), "{}", text_of(&balance));
    let before = called(&calls);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].0, "vault.get_balance");
    assert_eq!(before[0].1["__capability"], token.as_str());

    let send = call_tool(
        &mut server,
        "send_transaction",
        json!({"network": "bitcoin", "from": "a", "to": "b", "amount": "1"}),
    )
    .await;
    assert_eq!(send["isError"], true);
    assert!(text_of(&send).contains("not allowed for this agent session"));
    assert_eq!(called(&calls).len(), 1);
}

#[tokio::test]
async fn capability_file_json_allowlist_grants_mutating_methods() {
    let dir = TempDir::new("json");
    let token = "cd".repeat(32);
    let path = dir.write_file(
        "agent.cap",
        &format!(
            "{{\"token\":\"{token}\",\"methods\":[\"vault.status\",\"vault.send_transaction\"]}}\n"
        ),
        0o600,
    );
    let grant = read_capability_grant(&path).expect("grant loads");
    assert_eq!(
        grant.methods,
        Some(vec![
            "vault.status".to_string(),
            "vault.send_transaction".to_string()
        ])
    );

    let (mock, calls) = MockVault::new();
    let mut server = McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests"))
        .with_mode(Mode::Agent)
        .with_capability(Some(grant.token))
        .with_method_allowlist(grant.methods);

    let send = call_tool(
        &mut server,
        "send_transaction",
        json!({"network": "bitcoin", "from": "bc1qfrom", "to": "bc1qto", "amount": "1000"}),
    )
    .await;
    assert!(send.get("isError").is_none(), "{}", text_of(&send));
    // Same allowlisted method via vault_call works too.
    let generic = call_tool(
        &mut server,
        "vault_call",
        json!({
            "method": "vault.send_transaction",
            "params": {
                "network": "bitcoin",
                "from": "bc1qfrom",
                "to": "bc1qto",
                "amount": "2000"
            }
        }),
    )
    .await;
    assert!(generic.get("isError").is_none(), "{}", text_of(&generic));

    let balance = call_tool(
        &mut server,
        "get_balance",
        json!({"network": "bitcoin", "address": "bc1qexample"}),
    )
    .await;
    assert_eq!(balance["isError"], true);
    assert!(text_of(&balance).contains("not allowed for this agent session"));

    let calls = called(&calls);
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "vault.send_transaction");
    assert_eq!(calls[0].1["origin"], "mcp:agent");
    assert_eq!(calls[0].1["__capability"], token.as_str());
    assert_eq!(calls[1].1["origin"], "mcp:agent");
    assert_eq!(calls[1].1["amount"], "2000");
}

#[tokio::test]
async fn vault_call_unlock_updates_and_redacts_capability() {
    let (mock, calls) = MockVault::new();
    let mut server = McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests"))
        .with_mode(Mode::Agent)
        .with_capability(Some("old-cap".to_string()))
        .with_method_allowlist(allow(&[
            "vault.unlock",
            "vault.status",
            "vault.get_balance",
        ]));

    let unlock = call_tool(
        &mut server,
        "vault_call",
        json!({"method": "vault.unlock", "params": {"passphrase": "pw"}}),
    )
    .await;
    assert!(unlock.get("isError").is_none(), "{}", text_of(&unlock));
    let text = text_of(&unlock);
    assert!(!text.contains("cap-secret-token-123"), "leaked: {text}");
    assert!(text.contains("[REDACTED]"), "got: {text}");

    let balance = call_tool(
        &mut server,
        "vault_call",
        json!({
            "method": "vault.get_balance",
            "params": {"network": "bitcoin", "address": "bc1qexample"}
        }),
    )
    .await;
    assert!(balance.get("isError").is_none(), "{}", text_of(&balance));

    let calls = called(&calls);
    assert_eq!(calls[0].0, "vault.unlock");
    assert_eq!(calls[0].1, json!({"passphrase": "pw"}));
    assert_eq!(calls[1].0, "vault.get_balance");
    assert_eq!(calls[1].1["__capability"], "cap-secret-token-123");
}

#[tokio::test]
async fn curated_tool_schema_validation_rejects_bad_arguments_without_ipc_call() {
    let (mut server, calls) = server(Mode::Dev);
    let cases = [
        ("get_balance", json!({"network": "bitcoin"}), "address"),
        (
            "get_history",
            json!({"network": "bitcoin", "address": "bc1q", "limit": 0}),
            ">= 1",
        ),
        (
            "get_history",
            json!({"network": "bitcoin", "address": "bc1q", "limit": 1001}),
            "<= 1000",
        ),
        ("estimate_fee", json!({}), "network"),
        ("create_account", json!({}), "network"),
        (
            "send_transaction",
            json!({"network": "bitcoin", "from": "a", "to": "b"}),
            "amount",
        ),
        (
            "send_transaction",
            json!({"network": "bitcoin", "from": "a", "to": "b", "amount": 1000}),
            "must be of type string",
        ),
        (
            "sign_transaction",
            json!({"network": "bitcoin", "tx_hex": "00"}),
            "key_id",
        ),
        (
            "broadcast_transaction",
            json!({"network": "bitcoin"}),
            "signed_tx_hex",
        ),
        ("beta_gate_set", json!({}), "acknowledged"),
        (
            "beta_gate_set",
            json!({"acknowledged": "yes"}),
            "must be of type boolean",
        ),
        ("x402_pay", json!({}), "url"),
        (
            "x402_pay",
            json!({"url": "https://example.test/x", "method": "DELETE"}),
            "allowed values",
        ),
        ("token_metadata", json!({"network": "ethereum"}), "token"),
        (
            "token_balance",
            json!({"network": "ethereum", "token": "0x1"}),
            "owner",
        ),
        (
            "send_token",
            json!({"network": "ethereum", "token": "0x1", "from": "a", "to": "b"}),
            "amount",
        ),
        ("eth_call", json!({"network": "ethereum"}), "to"),
    ];
    for (tool, args, needle) in cases {
        let result = call_tool(&mut server, tool, args).await;
        assert_eq!(result["isError"], true, "{tool} should reject bad args");
        let text = text_of(&result);
        assert!(
            text.contains(needle),
            "{tool}: expected '{needle}' in error, got: {text}"
        );
    }
    assert!(
        called(&calls).is_empty(),
        "schema-invalid calls must not reach the vault IPC"
    );
}
