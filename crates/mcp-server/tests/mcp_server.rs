#![allow(clippy::unwrap_used, clippy::expect_used)]

use mcp_server::{
    DevManager, McpServer, Mode, VaultClient, dev_mcp_enabled, format_vault_error, handle_line,
    read_capability_file, server_mode,
};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

type RecordedCalls = Arc<Mutex<Vec<(String, Value)>>>;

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
            "vault.status" => Ok(json!({"initialized": false, "status": "Connected"})),
            "vault.unlock" => Ok(json!({"unlocked": true, "capability": "cap-secret-token-123"})),
            "vault.get_balance" => {
                if params.get("__capability").and_then(Value::as_str)
                    == Some("cap-secret-token-123")
                {
                    Ok(json!({"balance": "42"}))
                } else {
                    Err("vault error -32002: Capability token required: biometric_unlocked (data: {\"capability\":\"missing\"})".to_string())
                }
            }
            "vault.get_transaction_history" => Ok(json!({
                "echo_cap": params.get("__capability").cloned(),
                "transactions": []
            })),
            "vault.stage_mnemonic" => Ok(json!({"mnemonic": "test test test"})),
            "vault.send_transaction" => Ok(json!({"txid": "deadbeef"})),
            other => Ok(json!({"method": other})),
        }
    }
}

fn test_server() -> (McpServer<MockVault>, RecordedCalls) {
    let (mock, calls) = MockVault::new();
    let server = McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests"));
    (server, calls)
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

#[tokio::test]
async fn initialize_echoes_protocol_version_and_reports_server_info() {
    let (mut server, _) = test_server();
    let resp = send(
        &mut server,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1" }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(resp["jsonrpc"], "2.0");
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(resp["result"]["serverInfo"]["name"], "gullbur-dev-mcp");
    assert_eq!(
        resp["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert!(resp["result"]["capabilities"]["tools"].is_object());
    assert!(resp.get("error").is_none());
}

#[tokio::test]
async fn initialize_defaults_protocol_version_when_client_omits_it() {
    let (mut server, _) = test_server();
    let resp = send(
        &mut server,
        json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}}),
    )
    .await
    .unwrap();
    assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
}

#[tokio::test]
async fn notifications_produce_no_output() {
    let (mut server, _) = test_server();
    assert!(
        handle_line(
            &mut server,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .await
        .is_none()
    );
    assert!(
        handle_line(
            &mut server,
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#
        )
        .await
        .is_none()
    );
    assert!(
        handle_line(
            &mut server,
            r#"{"jsonrpc":"2.0","method":"some/unknown/notification"}"#
        )
        .await
        .is_none()
    );
    assert!(handle_line(&mut server, "   ").await.is_none());
}

#[tokio::test]
async fn ping_returns_empty_result() {
    let (mut server, _) = test_server();
    let resp = send(
        &mut server,
        json!({"jsonrpc": "2.0", "id": 9, "method": "ping"}),
    )
    .await
    .unwrap();
    assert_eq!(resp["id"], 9);
    assert_eq!(resp["result"], json!({}));
}

#[tokio::test]
async fn tools_list_contains_all_tools_with_object_schemas() {
    let (mut server, _) = test_server();
    let resp = send(
        &mut server,
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
    )
    .await
    .unwrap();
    let tools = resp["result"]["tools"].as_array().expect("tools array");
    let expected = [
        "vault_status",
        "vault_stage_mnemonic",
        "vault_clear_staged",
        "vault_initialize",
        "vault_unlock",
        "vault_create_account",
        "vault_get_balance",
        "vault_estimate_fee",
        "vault_validate_address",
        "vault_sign_transaction",
        "vault_broadcast_transaction",
        "vault_send_transaction",
        "vault_get_transaction_history",
        "vault_call",
        "list_accounts",
        "list_networks",
        "get_balance",
        "get_history",
        "estimate_fee",
        "create_account",
        "send_transaction",
        "sign_transaction",
        "broadcast_transaction",
        "list_plugins",
        "beta_gate_get",
        "beta_gate_set",
        "x402_pay",
        "token_metadata",
        "token_balance",
        "send_token",
        "eth_call",
        "list_pending_approvals",
        "dev_launch",
        "dev_stop",
        "dev_logs",
    ];
    let mut names: Vec<String> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("name string").to_string())
        .collect();
    names.sort();
    let mut expected_sorted: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
    expected_sorted.sort();
    assert_eq!(names, expected_sorted);
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(
            tool["description"].as_str().is_some_and(|d| !d.is_empty()),
            "{name} missing description"
        );
        let schema = &tool["inputSchema"];
        assert_eq!(schema["type"], "object", "{name} schema not object");
        assert!(schema["properties"].is_object(), "{name} properties");
        assert!(schema["required"].is_array(), "{name} required");
    }
    let required_of = |tool_name: &str| -> Vec<String> {
        let tool = tools.iter().find(|t| t["name"] == tool_name).unwrap();
        tool["inputSchema"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(required_of("vault_unlock"), vec!["passphrase"]);
    assert_eq!(required_of("vault_initialize"), vec!["passphrase"]);
    assert_eq!(required_of("vault_get_balance"), vec!["address", "network"]);
    assert_eq!(
        required_of("vault_send_transaction"),
        vec!["from", "to", "amount", "network", "fee_level"]
    );
    assert_eq!(required_of("vault_create_account"), vec!["network"]);
    assert_eq!(required_of("vault_call"), vec!["method"]);
    assert_eq!(required_of("get_balance"), vec!["network", "address"]);
    assert_eq!(required_of("get_history"), vec!["network", "address"]);
    assert_eq!(required_of("estimate_fee"), vec!["network"]);
    assert_eq!(required_of("create_account"), vec!["network"]);
    assert_eq!(
        required_of("send_transaction"),
        vec!["network", "from", "to", "amount"]
    );
    assert_eq!(
        required_of("sign_transaction"),
        vec!["network", "tx_hex", "key_id"]
    );
    assert_eq!(
        required_of("broadcast_transaction"),
        vec!["network", "signed_tx_hex"]
    );
    assert_eq!(required_of("beta_gate_set"), vec!["acknowledged"]);
    assert_eq!(required_of("x402_pay"), vec!["url"]);
    assert_eq!(required_of("token_metadata"), vec!["network", "token"]);
    assert_eq!(
        required_of("token_balance"),
        vec!["network", "token", "owner"]
    );
    assert_eq!(
        required_of("send_token"),
        vec!["network", "token", "from", "to", "amount"]
    );
    assert_eq!(required_of("eth_call"), vec!["network", "to"]);
    assert_eq!(required_of("list_pending_approvals"), Vec::<String>::new());
    assert!(
        !names.iter().any(|n| n.contains("export_seed")),
        "export_seed must never be exposed as a tool: {names:?}"
    );
}

#[tokio::test]
async fn tools_call_maps_vault_status_arguments() {
    let (mut server, calls) = test_server();
    let result = call_tool(&mut server, "vault_status", json!({})).await;
    assert!(result.get("isError").is_none());
    assert_eq!(result["content"][0]["type"], "text");
    let parsed: Value = serde_json::from_str(&text_of(&result)).unwrap();
    assert_eq!(parsed["status"], "Connected");
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "vault.status");
    assert_eq!(calls[0].1, json!({}));
}

#[tokio::test]
async fn tools_call_get_balance_before_unlock_has_no_capability() {
    let (mut server, calls) = test_server();
    let result = call_tool(
        &mut server,
        "vault_get_balance",
        json!({"address": "bc1qexample", "network": "bitcoin", "__capability": "attacker-supplied"}),
    )
    .await;
    // Mock rejects missing capability -> tool result is an error.
    assert_eq!(result["isError"], true);
    assert!(text_of(&result).contains("-32002"));
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "vault.get_balance");
    assert_eq!(
        calls[0].1,
        json!({"address": "bc1qexample", "network": "bitcoin"})
    );
    assert!(calls[0].1.get("__capability").is_none());
}

#[tokio::test]
async fn unlock_stores_capability_redacts_it_and_injects_it_afterwards() {
    let (mut server, calls) = test_server();

    let unlock = call_tool(
        &mut server,
        "vault_unlock",
        json!({"passphrase": "hunter2"}),
    )
    .await;
    assert!(unlock.get("isError").is_none());
    let unlock_text = text_of(&unlock);
    assert!(!unlock_text.contains("cap-secret-token-123"));
    assert!(unlock_text.contains("[REDACTED]"));
    let parsed: Value = serde_json::from_str(&unlock_text).unwrap();
    assert_eq!(parsed["unlocked"], true);
    assert_eq!(parsed["capability"], "[REDACTED]");

    {
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "vault.unlock");
        assert_eq!(calls[0].1, json!({"passphrase": "hunter2"}));
    }

    let balance = call_tool(
        &mut server,
        "vault_get_balance",
        json!({"address": "bc1qexample", "network": "bitcoin"}),
    )
    .await;
    assert!(balance.get("isError").is_none());
    let parsed_balance: Value = serde_json::from_str(&text_of(&balance)).unwrap();
    assert_eq!(parsed_balance["balance"], "42");
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].0, "vault.get_balance");
    assert_eq!(calls[1].1["__capability"], "cap-secret-token-123");
    assert_eq!(calls[1].1["address"], "bc1qexample");
    assert_eq!(calls[1].1["network"], "bitcoin");
}

#[tokio::test]
async fn capability_is_redacted_from_any_tool_output() {
    let (mut server, _) = test_server();
    let _ = call_tool(&mut server, "vault_unlock", json!({"passphrase": "pw"})).await;
    let history = call_tool(
        &mut server,
        "vault_get_transaction_history",
        json!({"address": "bc1qexample", "network": "bitcoin"}),
    )
    .await;
    assert!(history.get("isError").is_none());
    let text = text_of(&history);
    assert!(!text.contains("cap-secret-token-123"));
    assert!(text.contains("[REDACTED]"));
}

#[tokio::test]
async fn open_methods_do_not_receive_capability_even_after_unlock() {
    let (mut server, calls) = test_server();
    let _ = call_tool(&mut server, "vault_unlock", json!({"passphrase": "pw"})).await;
    let _ = call_tool(&mut server, "vault_status", json!({})).await;
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].0, "vault.status");
    assert!(calls[1].1.get("__capability").is_none());
}

#[tokio::test]
async fn tools_call_maps_arguments_to_vault_method_and_params() {
    let (mut server, calls) = test_server();
    let _ = call_tool(
        &mut server,
        "vault_initialize",
        json!({"passphrase": "pw", "seed_phrase": "alpha beta gamma"}),
    )
    .await;
    let _ = call_tool(
        &mut server,
        "vault_create_account",
        json!({"network": "bitcoin", "name": "Main"}),
    )
    .await;
    let _ = call_tool(
        &mut server,
        "vault_send_transaction",
        json!({
            "from": "bc1qfrom",
            "to": "bc1qto",
            "amount": "1000",
            "network": "bitcoin",
            "fee_level": "medium"
        }),
    )
    .await;
    let _ = call_tool(
        &mut server,
        "vault_sign_transaction",
        json!({"network": "bitcoin", "tx_hex": "00ff", "key_id": "bip44-eth-0"}),
    )
    .await;
    let _ = call_tool(
        &mut server,
        "vault_broadcast_transaction",
        json!({"network": "bitcoin", "signed_tx_hex": "00ff"}),
    )
    .await;
    let _ = call_tool(
        &mut server,
        "vault_estimate_fee",
        json!({"network": "bitcoin", "recipient": "bc1qto", "amount": "1000"}),
    )
    .await;
    let _ = call_tool(
        &mut server,
        "vault_validate_address",
        json!({"address": "bc1qto", "network": "bitcoin"}),
    )
    .await;

    let calls = calls.lock().unwrap();
    let methods: Vec<&str> = calls.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(
        methods,
        vec![
            "vault.initialize",
            "vault.create_account",
            "vault.send_transaction",
            "vault.sign_transaction",
            "vault.broadcast_transaction",
            "vault.estimate_fee",
            "vault.validate_address"
        ]
    );
    assert_eq!(
        calls[0].1,
        json!({"passphrase": "pw", "seed_phrase": "alpha beta gamma"})
    );
    assert_eq!(
        calls[1].1,
        json!({"network": "bitcoin", "name": "Main", "index": 0, "origin": "mcp:dev"})
    );
    assert_eq!(
        calls[2].1,
        json!({
            "from": "bc1qfrom",
            "to": "bc1qto",
            "amount": "1000",
            "network": "bitcoin",
            "fee_level": "medium",
            "origin": "mcp:dev"
        })
    );
    assert_eq!(
        calls[3].1,
        json!({"network": "bitcoin", "tx_hex": "00ff", "key_id": "bip44-eth-0", "origin": "mcp:dev"})
    );
    assert_eq!(
        calls[4].1,
        json!({"network": "bitcoin", "signed_tx_hex": "00ff", "origin": "mcp:dev"})
    );
    assert_eq!(
        calls[5].1,
        json!({"network": "bitcoin", "recipient": "bc1qto", "amount": "1000"})
    );
    assert_eq!(
        calls[6].1,
        json!({"address": "bc1qto", "network": "bitcoin"})
    );
}

#[tokio::test]
async fn unknown_tool_returns_is_error_result() {
    let (mut server, _) = test_server();
    let result = call_tool(&mut server, "definitely_not_a_tool", json!({})).await;
    assert_eq!(result["isError"], true);
    assert!(text_of(&result).contains("Unknown tool"));
}

#[tokio::test]
async fn unknown_method_returns_32601() {
    let (mut server, _) = test_server();
    let resp = send(
        &mut server,
        json!({"jsonrpc": "2.0", "id": 4, "method": "does/not/exist", "params": {}}),
    )
    .await
    .unwrap();
    assert_eq!(resp["error"]["code"], -32601);
    assert_eq!(resp["id"], 4);
}

#[tokio::test]
async fn parse_error_returns_32700() {
    let (mut server, _) = test_server();
    let line = handle_line(&mut server, "{not valid json").await.unwrap();
    let resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["error"]["code"], -32700);
    assert!(resp["id"].is_null());
}

#[tokio::test]
async fn invalid_params_returns_32602() {
    let (mut server, _) = test_server();
    for bad in [
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": "oops"}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "vault_status", "arguments": []}}),
    ] {
        let resp = send(&mut server, bad).await.unwrap();
        assert_eq!(resp["error"]["code"], -32602, "response: {resp}");
        assert_eq!(resp["id"], 5);
    }
}

#[tokio::test]
async fn missing_required_tool_argument_returns_is_error_result() {
    let (mut server, _) = test_server();
    let result = call_tool(
        &mut server,
        "vault_get_balance",
        json!({"network": "bitcoin"}),
    )
    .await;
    assert_eq!(result["isError"], true);
    assert!(text_of(&result).contains("missing required argument 'address'"));
}

#[tokio::test]
async fn dev_gating_env_check_is_pure() {
    assert!(!dev_mcp_enabled(None));
    assert!(!dev_mcp_enabled(Some("")));
    assert!(!dev_mcp_enabled(Some("0")));
    assert!(!dev_mcp_enabled(Some("true")));
    assert!(!dev_mcp_enabled(Some("yes")));
    assert!(dev_mcp_enabled(Some("1")));
}

#[tokio::test]
async fn dev_launch_arg_validation_rejects_bad_args_without_spawning() {
    let (mut server, calls) = test_server();
    let cases = [
        (json!({"port": 0}), "port"),
        (json!({"port": 70000}), "port"),
        (json!({"port": "19876"}), "port"),
        (json!({"data_dir": 42}), "data_dir"),
        (json!({"data_dir": ""}), "data_dir"),
        (
            json!({"data_dir": "/tmp/outside-mcp-dev"}),
            "dedicated MCP dev directory",
        ),
        (
            json!({"data_dir": "../../escape"}),
            "dedicated MCP dev directory",
        ),
        (json!({"port": 19876, "command": "sh"}), "unknown argument"),
        (
            json!({"port": 19876, "data_dir": "/tmp/x", "args": ["-c", "id"]}),
            "unknown argument",
        ),
    ];
    for (args, needle) in cases {
        let result = call_tool(&mut server, "dev_launch", args).await;
        assert_eq!(result["isError"], true, "expected isError for {needle}");
        let text = text_of(&result);
        assert!(
            text.contains(needle),
            "expected '{needle}' in error text, got: {text}"
        );
        assert!(!text.contains("cap-secret-token-123"));
    }
    assert!(!server.dev_manager().is_running());
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dev_stop_with_no_child_is_a_clean_error() {
    let (mut server, _) = test_server();
    let result = call_tool(&mut server, "dev_stop", json!({})).await;
    assert_eq!(result["isError"], true);
    assert!(text_of(&result).contains("no dev vault process is running"));
}

#[tokio::test]
async fn dev_logs_works_before_launch_and_validates_lines() {
    let (mut server, _) = test_server();
    let result = call_tool(&mut server, "dev_logs", json!({})).await;
    assert!(result.get("isError").is_none());
    let parsed: Value = serde_json::from_str(&text_of(&result)).unwrap();
    assert_eq!(parsed["logs"], "");

    let bad = call_tool(&mut server, "dev_logs", json!({"lines": 0})).await;
    assert_eq!(bad["isError"], true);
    assert!(text_of(&bad).contains("lines"));

    let bad_unknown = call_tool(&mut server, "dev_logs", json!({"tail": 5})).await;
    assert_eq!(bad_unknown["isError"], true);
    assert!(text_of(&bad_unknown).contains("unknown argument"));
}

fn test_server_with_mode(mode: Mode) -> (McpServer<MockVault>, RecordedCalls) {
    let (mock, calls) = MockVault::new();
    let server =
        McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests")).with_mode(mode);
    (server, calls)
}

#[test]
fn server_mode_gate_is_pure_and_prefers_dev() {
    assert_eq!(server_mode(None, None), None);
    assert_eq!(server_mode(Some(""), None), None);
    assert_eq!(server_mode(Some("0"), Some("0")), None);
    assert_eq!(server_mode(Some("true"), Some("yes")), None);
    assert_eq!(server_mode(Some("1"), None), Some(Mode::Dev));
    assert_eq!(server_mode(None, Some("1")), Some(Mode::Agent));
    assert_eq!(server_mode(Some("1"), Some("1")), Some(Mode::Dev));
}

#[tokio::test]
async fn agent_mode_lists_only_vault_tools_and_rejects_dev_tools() {
    let (mut server, calls) = test_server_with_mode(Mode::Agent);
    assert_eq!(server.mode(), Mode::Agent);
    let resp = send(
        &mut server,
        json!({"jsonrpc": "2.0", "id": 20, "method": "tools/list"}),
    )
    .await
    .unwrap();
    let tools = resp["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 32, "agent mode lists the 32 vault tools only");
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("name string"))
        .collect();
    assert!(
        names.iter().all(|name| !name.starts_with("dev_")),
        "dev tool leaked into agent mode: {names:?}"
    );
    for expected in ["vault_call", "list_pending_approvals", "get_balance"] {
        assert!(
            names.contains(&expected),
            "{expected} missing in agent mode"
        );
    }
    for dev in ["dev_launch", "dev_stop", "dev_logs"] {
        assert!(!names.contains(&dev), "{dev} must be hidden in agent mode");
        let result = call_tool(&mut server, dev, json!({})).await;
        assert_eq!(result["isError"], true, "{dev} must be rejected");
        let text = text_of(&result);
        assert!(
            text.contains("Unknown tool"),
            "{dev} error must say Unknown tool, got: {text}"
        );
    }
    assert!(!server.dev_manager().is_running());
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dev_mode_lists_all_tools_including_dev_tools() {
    let (mut server, _) = test_server_with_mode(Mode::Dev);
    assert_eq!(server.mode(), Mode::Dev);
    let resp = send(
        &mut server,
        json!({"jsonrpc": "2.0", "id": 21, "method": "tools/list"}),
    )
    .await
    .unwrap();
    let tools = resp["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 35);
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("name string"))
        .collect();
    for dev in ["dev_launch", "dev_stop", "dev_logs"] {
        assert!(names.contains(&dev), "{dev} must be listed in dev mode");
    }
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
            "gullbur-mcp-test-{tag}-{}-{nanos}",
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

#[test]
fn capability_file_loads_0600_hex_token_and_trims_whitespace() {
    let dir = TempDir::new("cap-ok");
    let token = "0123456789abcdef".repeat(4);
    assert_eq!(token.len(), 64);
    let path = dir.write_file("agent.cap", &format!("  {token}\n"), 0o600);
    let loaded = read_capability_file(&path).expect("0600 hex file must load");
    assert_eq!(loaded, token);
}

#[test]
fn capability_file_with_wrong_mode_is_refused() {
    let dir = TempDir::new("cap-mode");
    let token = "a".repeat(64);
    let path = dir.write_file("agent.cap", &token, 0o644);
    let err = read_capability_file(&path).expect_err("0644 file must be refused");
    assert!(err.contains("0600"), "error must mention 0600: {err}");
    assert!(
        !err.contains(&token),
        "error must not leak the token: {err}"
    );
}

#[test]
fn capability_file_missing_is_an_error() {
    let dir = TempDir::new("cap-missing");
    let path = dir.path.join("does-not-exist.cap");
    let err = read_capability_file(&path).expect_err("missing file must error");
    assert!(err.contains("capability file"), "error: {err}");
    assert!(err.contains("does-not-exist.cap"), "error: {err}");
}

#[test]
fn capability_file_rejects_non_hex_content() {
    let dir = TempDir::new("cap-nonhex");
    let path = dir.write_file("agent.cap", "not a capability token!\n", 0o600);
    let err = read_capability_file(&path).expect_err("non-hex file must be refused");
    assert!(err.contains("hex"), "error: {err}");
    assert!(!err.contains("not a capability token"), "error: {err}");
}

#[tokio::test]
async fn capability_file_token_is_injected_into_protected_calls() {
    let dir = TempDir::new("cap-inject");
    let token = "ab".repeat(32);
    let path = dir.write_file("agent.cap", &format!("{token}\n"), 0o600);
    let loaded = read_capability_file(&path).expect("capability file must load");

    let (mock, calls) = MockVault::new();
    let mut server = McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests"))
        .with_mode(Mode::Agent)
        .with_capability(Some(loaded));
    let result = call_tool(
        &mut server,
        "vault_get_transaction_history",
        json!({"address": "bc1qexample", "network": "bitcoin"}),
    )
    .await;
    assert!(result.get("isError").is_none());
    let text = text_of(&result);
    assert!(
        !text.contains(&token),
        "capability leaked into output: {text}"
    );
    assert!(text.contains("[REDACTED]"));
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "vault.get_transaction_history");
    assert_eq!(calls[0].1["__capability"], token.as_str());
    assert_eq!(calls[0].1["address"], "bc1qexample");
    assert_eq!(calls[0].1["network"], "bitcoin");
}

#[tokio::test]
async fn vault_unlock_overrides_capability_loaded_from_file() {
    let file_cap = "cd".repeat(32);
    let (mock, calls) = MockVault::new();
    let mut server = McpServer::new(mock, DevManager::new("/nonexistent/vault-cli-for-tests"))
        .with_mode(Mode::Agent)
        .with_capability(Some(file_cap.clone()))
        .with_method_allowlist(Some(vec![
            "vault.unlock".to_string(),
            "vault.get_balance".to_string(),
        ]));

    let unlock = call_tool(
        &mut server,
        "vault_unlock",
        json!({"passphrase": "hunter2"}),
    )
    .await;
    assert!(unlock.get("isError").is_none());
    let unlock_text = text_of(&unlock);
    assert!(!unlock_text.contains("cap-secret-token-123"));
    assert!(!unlock_text.contains(&file_cap));
    assert!(unlock_text.contains("[REDACTED]"));

    let balance = call_tool(
        &mut server,
        "vault_get_balance",
        json!({"address": "bc1qexample", "network": "bitcoin"}),
    )
    .await;
    assert!(balance.get("isError").is_none());
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "vault.unlock");
    assert_eq!(calls[1].0, "vault.get_balance");
    assert_eq!(calls[1].1["__capability"], "cap-secret-token-123");
}

struct ErrorVault {
    code: i64,
    message: &'static str,
    data: Value,
}

#[allow(async_fn_in_trait)]
impl VaultClient for ErrorVault {
    async fn call(&mut self, _method: &str, _params: Value) -> Result<Value, String> {
        Err(format_vault_error(self.code, self.message, &self.data))
    }
}

fn error_server(code: i64, message: &'static str, data: Value) -> McpServer<ErrorVault> {
    let all_methods: Vec<String> = mcp_server::KNOWN_METHODS
        .iter()
        .map(|m| (*m).to_string())
        .collect();
    McpServer::new(
        ErrorVault {
            code,
            message,
            data,
        },
        DevManager::new("/nonexistent/vault-cli-for-tests"),
    )
    .with_mode(Mode::Agent)
    .with_method_allowlist(Some(all_methods))
}

#[tokio::test]
async fn vault_error_32002_maps_to_locked_wallet_capability_message() {
    let mut server = error_server(
        -32002,
        "Capability token required: biometric_unlocked",
        json!({"required_level": "biometric_unlocked", "capability": "invalid"}),
    );
    let result = call_tool(
        &mut server,
        "vault_get_balance",
        json!({"address": "bc1qexample", "network": "bitcoin"}),
    )
    .await;
    assert_eq!(result["isError"], true);
    let text = text_of(&result);
    assert!(
        text.contains("wallet is locked or the capability is invalid"),
        "got: {text}"
    );
    assert!(
        text.contains("unlock in the desktop app and grant a capability"),
        "got: {text}"
    );
    assert!(text.contains("capability: invalid"), "got: {text}");
}

#[tokio::test]
async fn vault_error_32003_maps_to_approval_message() {
    let mut server = error_server(
        -32003,
        "Approval request timed out",
        json!({"type": "approval_timeout", "reason": "timeout"}),
    );
    let result = call_tool(
        &mut server,
        "vault_send_transaction",
        json!({
            "from": "bc1qfrom",
            "to": "bc1qto",
            "amount": "1000",
            "network": "bitcoin",
            "fee_level": "medium"
        }),
    )
    .await;
    assert_eq!(result["isError"], true);
    let text = text_of(&result);
    assert!(
        text.contains("approval timed out or was denied by the user"),
        "got: {text}"
    );
    assert!(text.contains("type: approval_timeout"), "got: {text}");
    assert!(text.contains("reason: timeout"), "got: {text}");
}

#[tokio::test]
async fn vault_error_32601_maps_to_method_not_available() {
    let mut server = error_server(-32601, "Method not found", Value::Null);
    let result = call_tool(&mut server, "vault_status", json!({})).await;
    assert_eq!(result["isError"], true);
    let text = text_of(&result);
    assert!(text.contains("method not available"), "got: {text}");
}

#[tokio::test]
async fn vault_error_other_code_keeps_vault_message() {
    let mut server = error_server(-32001, "User denied: Looks like a scam", Value::Null);
    let result = call_tool(
        &mut server,
        "vault_get_balance",
        json!({"address": "bc1qexample", "network": "bitcoin"}),
    )
    .await;
    assert_eq!(result["isError"], true);
    assert!(
        text_of(&result).contains("User denied: Looks like a scam"),
        "got: {}",
        text_of(&result)
    );
}
