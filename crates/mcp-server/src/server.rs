//! MCP JSON-RPC 2.0 server logic.
//!
//! `handle_line` is deliberately pure with respect to I/O: feed it one JSON
//! line and it returns `Some(response_line)` or `None` (for notifications).
//! `main` wires stdin/stdout and stderr separately.

use crate::Mode;
use crate::client::VaultClient;
use crate::dev::DevManager;
use crate::tools::{
    APPROVAL_FLOW_HELP, ORIGIN_METHODS, TOOL_SCHEMA_VERSION, is_protected, method_allowed,
    tool_definition, vault_method_for_tool,
};
use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Maximum serialized size of any `tools/call` arguments object (256 KiB).
const MAX_TOOL_ARGS_BYTES: usize = 256 * 1024;
/// Maximum serialized size of `vault_call.params` (128 KiB).
const MAX_VAULT_CALL_PARAMS_BYTES: usize = 128 * 1024;
/// Default call-rate cap: 120 tool calls per 60-second rolling window.
const DEFAULT_RATE_LIMIT_CALLS: usize = 120;
const DEFAULT_RATE_WINDOW: Duration = Duration::from_secs(60);

/// MCP server state: vault client, in-memory capability token, dev process
/// manager, run mode, capability-file method allowlist and a call-rate limiter.
pub struct McpServer<C: VaultClient> {
    client: C,
    capability: Option<String>,
    dev: DevManager,
    mode: Mode,
    method_allowlist: Option<Vec<String>>,
    rate_limit_calls: usize,
    rate_window: Duration,
    call_times: VecDeque<Instant>,
}

impl<C: VaultClient> McpServer<C> {
    /// Create a server over `client` and `dev` in [`Mode::Dev`] with no
    /// initial capability and the default rate limit.
    pub fn new(client: C, dev: DevManager) -> Self {
        Self {
            client,
            capability: None,
            dev,
            mode: Mode::Dev,
            method_allowlist: None,
            rate_limit_calls: DEFAULT_RATE_LIMIT_CALLS,
            rate_window: DEFAULT_RATE_WINDOW,
            call_times: VecDeque::new(),
        }
    }

    /// Select the run mode (dev exposes the `dev_*` tools; agent hides them).
    pub fn with_mode(mut self, mode: Mode) -> Self {
        self.mode = mode;
        self
    }

    /// Set the initial capability token, e.g. loaded from `--capability-file`
    /// by `main`. `vault_unlock` replaces it with a freshly minted token.
    pub fn with_capability(mut self, capability: Option<String>) -> Self {
        self.capability = capability;
        self
    }

    /// Set the explicit method allowlist from the capability file (agent mode).
    /// `None` selects the safe default read-only allowlist in agent mode.
    pub fn with_method_allowlist(mut self, methods: Option<Vec<String>>) -> Self {
        self.method_allowlist = methods;
        self
    }

    /// Override the tool-call rate limit (primarily for tests and embedding).
    pub fn with_rate_limit(mut self, max_calls: usize, window: Duration) -> Self {
        self.rate_limit_calls = max_calls;
        self.rate_window = window;
        self
    }

    /// Current run mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Access the dev-process manager (status introspection for callers/tests).
    pub fn dev_manager(&self) -> &DevManager {
        &self.dev
    }

    /// Drive one newline-delimited JSON-RPC message. Returns the response line
    /// to write to stdout, or `None` for notifications/empty lines.
    pub async fn handle_line(&mut self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let message: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                return Some(error_response(
                    Value::Null,
                    -32700,
                    &format!("Parse error: {e}"),
                ));
            }
        };
        let Some(obj) = message.as_object() else {
            return Some(error_response(
                Value::Null,
                -32600,
                "Invalid Request: expected a JSON object",
            ));
        };
        // JSON-RPC notifications (no "id" member) never get a response.
        if !obj.contains_key("id") {
            return None;
        }
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(error_response(
                id,
                -32600,
                "Invalid Request: missing method",
            ));
        };
        let params = obj.get("params").cloned().unwrap_or(Value::Null);
        match self.dispatch(method, params).await {
            Ok(result) => Some(success_response(id, result)),
            Err(err) => Some(error_response(id, err.code, &err.message)),
        }
    }

    async fn dispatch(&mut self, method: &str, params: Value) -> Result<Value, RpcError> {
        match method {
            "initialize" => {
                let protocol = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("2024-11-05");
                Ok(json!({
                    "protocolVersion": protocol,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "gullbur-dev-mcp",
                        "version": env!("CARGO_PKG_VERSION"),
                        "toolSchemaVersion": TOOL_SCHEMA_VERSION,
                    },
                    "instructions": APPROVAL_FLOW_HELP,
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({
                "tools": crate::tools::tool_definitions_for(self.mode)
            })),
            "tools/call" => self.tools_call(params).await,
            _ => Err(RpcError::new(-32601, format!("Method not found: {method}"))),
        }
    }

    async fn tools_call(&mut self, params: Value) -> Result<Value, RpcError> {
        let Some(obj) = params.as_object() else {
            return Err(RpcError::new(
                -32602,
                "Invalid params: tools/call params must be an object with 'name'",
            ));
        };
        let Some(name) = obj.get("name").and_then(Value::as_str) else {
            return Err(RpcError::new(
                -32602,
                "Invalid params: tools/call requires string 'name'",
            ));
        };
        let args = match obj.get("arguments") {
            None | Some(Value::Null) => Value::Object(Map::new()),
            Some(Value::Object(map)) => Value::Object(map.clone()),
            Some(_) => {
                return Err(RpcError::new(
                    -32602,
                    "Invalid params: tools/call 'arguments' must be an object",
                ));
            }
        };
        Ok(self.call_tool(name, args).await)
    }

    async fn call_tool(&mut self, name: &str, args: Value) -> Value {
        if let Err(message) = self.check_rate_limit() {
            return tool_result(self.redact(&message), true);
        }
        let args_size = serde_json::to_vec(&args)
            .map(|bytes| bytes.len())
            .unwrap_or(usize::MAX);
        if args_size > MAX_TOOL_ARGS_BYTES {
            return tool_result(
                format!(
                    "{name}: arguments exceed the {} KiB size cap",
                    MAX_TOOL_ARGS_BYTES / 1024
                ),
                true,
            );
        }
        if name == "vault_call" {
            let outcome = self.vault_call(&args).await;
            return self.render_outcome(outcome);
        }
        if name == "list_pending_approvals" {
            return self.render_outcome(Ok(self.pending_approvals_info()));
        }
        if let Some(method) = vault_method_for_tool(name) {
            let outcome = self.call_vault_tool(name, method, &args).await;
            return self.render_outcome(outcome);
        }
        // Dev tools exist only in dev mode; in agent mode they are unknown.
        if self.mode != Mode::Dev {
            return tool_result(format!("Unknown tool: {name}"), true);
        }
        let outcome: Result<Value, String> = match name {
            "dev_launch" => self.dev.dev_launch(&args).await,
            "dev_stop" => self.dev.dev_stop(),
            "dev_logs" => self.dev.dev_logs(&args),
            other => return tool_result(format!("Unknown tool: {other}"), true),
        };
        self.render_outcome(outcome)
    }

    /// Generic `vault_call {method, params?}` passthrough.
    async fn vault_call(&mut self, args: &Value) -> Result<Value, String> {
        let Some(obj) = args.as_object() else {
            return Err("vault_call: arguments must be an object".to_string());
        };
        for key in obj.keys() {
            if key != "method" && key != "params" {
                return Err(format!(
                    "vault_call: unknown argument '{key}' (only 'method' and 'params' are allowed)"
                ));
            }
        }
        let Some(method) = obj
            .get("method")
            .and_then(Value::as_str)
            .filter(|method| !method.is_empty())
        else {
            return Err(
                "vault_call: missing required argument 'method' (non-empty string)".to_string(),
            );
        };
        method_allowed(self.mode, self.method_allowlist.as_deref(), method)?;
        let params = match obj.get("params") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(map)) => map.clone(),
            Some(_) => return Err("vault_call: 'params' must be an object".to_string()),
        };
        let params_size = serde_json::to_vec(&params)
            .map(|bytes| bytes.len())
            .unwrap_or(usize::MAX);
        if params_size > MAX_VAULT_CALL_PARAMS_BYTES {
            return Err(format!(
                "vault_call: params exceed the {} KiB size cap",
                MAX_VAULT_CALL_PARAMS_BYTES / 1024
            ));
        }
        self.invoke_vault(method, params).await
    }

    /// Local-only approval-queue report. The vault IPC surface has no
    /// approval-list method; the desktop shell polls its own Tauri command.
    fn pending_approvals_info(&self) -> Value {
        json!({
            "supported": false,
            "pending": Value::Null,
            "source": "desktop-ui",
            "reason": "the vault IPC surface has no approval-queue read method; the desktop shell polls its own approval_list Tauri command",
            "message": APPROVAL_FLOW_HELP,
        })
    }

    async fn call_vault_tool(
        &mut self,
        tool: &str,
        method: &str,
        args: &Value,
    ) -> Result<Value, String> {
        method_allowed(self.mode, self.method_allowlist.as_deref(), method)?;
        let params = build_params(tool, args)?;
        self.invoke_vault(method, params).await
    }

    /// Forward one method+params to the vault IPC with the session's
    /// capability token (protected methods only) and a server-set
    /// `origin = "mcp:<mode>"` for approval-gated methods.
    async fn invoke_vault(
        &mut self,
        method: &str,
        mut params: Map<String, Value>,
    ) -> Result<Value, String> {
        // Never let a caller override the reserved capability key.
        params.remove("__capability");
        if ORIGIN_METHODS.contains(&method) {
            params.insert(
                "origin".to_string(),
                Value::String(format!("mcp:{}", self.mode.as_str())),
            );
        }
        if is_protected(method)
            && let Some(capability) = &self.capability
        {
            params.insert(
                "__capability".to_string(),
                Value::String(capability.clone()),
            );
        }
        let result = self.client.call(method, Value::Object(params)).await?;
        if method == "vault.unlock"
            && let Some(token) = result.get("capability").and_then(Value::as_str)
        {
            self.capability = Some(token.to_string());
            let mut redacted = result;
            if let Some(obj) = redacted.as_object_mut()
                && obj.contains_key("capability")
            {
                obj.insert(
                    "capability".to_string(),
                    Value::String("[REDACTED]".to_string()),
                );
            }
            return Ok(redacted);
        }
        Ok(result)
    }

    fn check_rate_limit(&mut self) -> Result<(), String> {
        let now = Instant::now();
        while let Some(front) = self.call_times.front() {
            if now.duration_since(*front) >= self.rate_window {
                self.call_times.pop_front();
            } else {
                break;
            }
        }
        if self.call_times.len() >= self.rate_limit_calls {
            return Err(format!(
                "rate limit exceeded: at most {} tool calls per {} s",
                self.rate_limit_calls,
                self.rate_window.as_secs()
            ));
        }
        self.call_times.push_back(now);
        Ok(())
    }

    fn render_outcome(&self, outcome: Result<Value, String>) -> Value {
        match outcome {
            Ok(value) => {
                let text = self.serialize_and_redact(&value);
                tool_result(text, false)
            }
            Err(message) => tool_result(self.redact(&message), true),
        }
    }

    fn serialize_and_redact(&self, value: &Value) -> String {
        let text = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
        self.redact(&text)
    }

    fn redact(&self, text: &str) -> String {
        match &self.capability {
            Some(token) if !token.is_empty() => text.replace(token.as_str(), "[REDACTED]"),
            _ => text.to_string(),
        }
    }
}

/// Free-function form of [`McpServer::handle_line`] for tests and embedding.
pub async fn handle_line<C: VaultClient>(server: &mut McpServer<C>, line: &str) -> Option<String> {
    server.handle_line(line).await
}

/// Build the vault IPC params from MCP tool arguments.
///
/// Only properties declared in the tool's input schema are copied, so a client
/// can never inject `__capability` (or any other reserved key) through
/// `arguments`. Required arguments are validated; a few defaults mirror the
/// IPC handler's own expectations (e.g. `index: 0` for account creation).
fn build_params(tool: &str, args: &Value) -> Result<Map<String, Value>, String> {
    let Some(def) = tool_definition(tool) else {
        return Err(format!("Unknown tool: {tool}"));
    };
    let schema = def.get("inputSchema").cloned().unwrap_or(Value::Null);
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let required: Vec<String> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let args_obj = args
        .as_object()
        .ok_or_else(|| format!("{tool}: arguments must be an object"))?;

    for req in &required {
        match args_obj.get(req) {
            Some(v) if !v.is_null() => {}
            _ => return Err(format!("{tool}: missing required argument '{req}'")),
        }
    }

    let mut params = Map::new();
    for (key, prop_schema) in &properties {
        let Some(value) = args_obj.get(key) else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        if let Some(expected) = prop_schema.get("type").and_then(Value::as_str) {
            let type_ok = match expected {
                "string" => value.is_string(),
                "integer" => value.is_i64() || value.is_u64(),
                "number" => value.is_number(),
                "boolean" => value.is_boolean(),
                "object" => value.is_object(),
                "array" => value.is_array(),
                _ => true,
            };
            if !type_ok {
                return Err(format!(
                    "{tool}: argument '{key}' must be of type {expected}"
                ));
            }
            if expected == "integer" {
                if let Some(min) = prop_schema.get("minimum").and_then(Value::as_i64)
                    && let Some(n) = value.as_i64()
                    && n < min
                {
                    return Err(format!("{tool}: argument '{key}' must be >= {min}"));
                }
                if let Some(max) = prop_schema.get("maximum").and_then(Value::as_i64)
                    && let Some(n) = value.as_i64()
                    && n > max
                {
                    return Err(format!("{tool}: argument '{key}' must be <= {max}"));
                }
            }
        }
        if let Some(allowed) = prop_schema.get("enum").and_then(Value::as_array)
            && !allowed.contains(value)
        {
            return Err(format!(
                "{tool}: argument '{key}' must be one of the allowed values"
            ));
        }
        params.insert(key.clone(), value.clone());
    }

    // vault.create_account requires `index` at the IPC layer; default it to 0
    // when the caller only supplies network/name.
    if (tool == "vault_create_account" || tool == "create_account") && !params.contains_key("index")
    {
        params.insert("index".to_string(), json!(0));
    }
    Ok(params)
}

struct RpcError {
    code: i64,
    message: String,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

fn success_response(id: Value, result: Value) -> String {
    let response = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    });
    serde_json::to_string(&response)
        .unwrap_or_else(|_| r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialization failed"}}"#.to_string())
}

fn error_response(id: Value, code: i64, message: &str) -> String {
    let response = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    });
    serde_json::to_string(&response).unwrap_or_else(|_| {
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialization failed"}}"#
            .to_string()
    })
}

fn tool_result(text: String, is_error: bool) -> Value {
    if is_error {
        json!({
            "content": [{ "type": "text", "text": text }],
            "isError": true,
        })
    } else {
        json!({
            "content": [{ "type": "text", "text": text }],
        })
    }
}
