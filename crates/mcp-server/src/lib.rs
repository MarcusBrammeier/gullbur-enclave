//! # Gullbúr Enclave — local MCP server (`gullbur-mcp`)
//!
//! A local MCP server that speaks the Model Context Protocol (MCP) over stdio
//! (newline-delimited JSON-RPC 2.0) and exposes the vault IPC surface to
//! local agents. It has two run modes, selected by environment variables at
//! startup:
//!
//! * **Dev mode** (`GULLBUR_DEV_MCP=1`): the 32 vault tools (13 legacy
//!   `vault_*` tools + 19 curated/`vault_call`/approval tools) plus three
//!   fixed-shape dev-process tools (`dev_launch`, `dev_stop`, `dev_logs`)
//!   that spawn the debug `gullbur-cli --port <port> launch` in an isolated
//!   profile dir. If both gate variables are `1`, dev mode wins.
//! * **Agent mode** (`GULLBUR_AGENT_MCP=1`, with `GULLBUR_DEV_MCP` not `1`):
//!   ONLY the 32 vault tools. `dev_launch` / `dev_stop` / `dev_logs` do not
//!   appear in `tools/list` and `tools/call` for them returns an `isError`
//!   result with "Unknown tool".
//!
//! If neither variable is `1` the server refuses to start with exit code 2
//! and a message naming both `GULLBUR_DEV_MCP` and `GULLBUR_AGENT_MCP`.
//!
//! ## What it does
//!
//! * Connects lazily to the vault's WebSocket IPC (loopback TCP or unix
//!   socket) using the same one-time token handshake as `extension-relay`
//!   (`gullbur-auth-*.token` discovery).
//! * Exposes the legacy 13 vault IPC methods as snake_case MCP tools, 19
//!   additional tools (generic [`vault_call`], curated agent-facing tools such
//!   as `get_balance`, `send_transaction`, `x402_pay`, `token_metadata`, and
//!   the local `list_pending_approvals` report), plus the three dev-process
//!   tools in dev mode only.
//! * Stores a capability token internally and injects `params.__capability`
//!   into protected vault calls: either loaded from `--capability-file` /
//!   `GULLBUR_CAPABILITY_FILE` at startup (the agent-mode grant flow), or
//!   minted by `vault_unlock`, which replaces any previously stored token.
//!   The token is redacted from every response text the MCP client sees and
//!   is never printed to stdout/stderr.
//! * Logs only to stderr. stdin/stdout carry JSON-RPC lines exclusively.
//!   Neither the capability token nor mnemonic/seed material is ever logged.
//!
//! ## Method allowlist and `vault_call`
//!
//! `vault_call {method, params?}` forwards a known `vault.*` method to the
//! vault IPC, gated by the same allowlist as every curated/legacy tool:
//!
//! * **Dev mode**: every method in `AUTH_TABLE` is allowed, except
//!   `vault.export_seed` which is blocked in every mode.
//! * **Agent mode**: only methods in the capability file's `methods` array.
//!   A legacy bare-hex token file (no `methods`) gets the safe read-only
//!   default allowlist ([`DEFAULT_AGENT_ALLOWLIST`]). `vault.export_seed`
//!   stays blocked even if listed.
//! * Unknown methods and methods outside the allowlist are rejected locally
//!   before any IPC call.
//! * `params.__capability` supplied by the caller is stripped; the server
//!   injects the session token for protected methods. For approval-gated
//!   methods (`vault.create_account`, `vault.replace_transaction`,
//!   `vault.send_token`, `vault.send_transaction`, `vault.sign_transaction`,
//!   `vault.x402_pay`) the server forces `origin = "mcp:<mode>"` so the
//!   approval queue sees a real MCP origin.
//! * Limits: 256 KiB serialized arguments, 128 KiB `vault_call.params`,
//!   and 120 tool calls per 60-second rolling window.
//!
//! ## Capability files
//!
//! Agent mode expects the human to have unlocked the vault in the desktop
//! app and granted the agent a capability token, delivered to this server
//! through a file passed as `--capability-file <path>` or
//! `GULLBUR_CAPABILITY_FILE`. The file must be mode `0600` (refused with a
//! clear error otherwise) and is capped at 4 KiB. Two formats are accepted:
//!
//! * **Legacy bare token**: trimmed content is a hex capability token. Agent
//!   mode uses the safe default read-only allowlist.
//! * **JSON grant**: `{"token": "<hex>", "methods": ["vault.status", ...]}`.
//!   `methods` is optional (absent/null → safe default allowlist); `version`
//!   is accepted. Unknown fields are rejected. The allowlist can grant
//!   mutating operations such as `vault.send_transaction` or
//!   `vault.x402_pay`, but never `vault.export_seed`.
//!
//! When present the token becomes the current capability and is injected into
//! protected calls until/unless `vault_unlock` returns a fresh one.
//! `vault_unlock(passphrase)` stays available as a local/trusted fallback
//! when the allowlist permits `vault.unlock` (it is not in the default agent
//! allowlist); on success it replaces the stored capability.
//!
//! ## Tool schema version
//!
//! `TOOL_SCHEMA_VERSION` (currently [`TOOL_SCHEMA_VERSION`]) is echoed in
//! `initialize` as `serverInfo.toolSchemaVersion`; see `docs/AGENT-API.md`.
//!
//! ## Vault error mapping
//!
//! * `-32001` → mainnet beta gate locked (or other vault error carrying the
//!   vault's message, e.g. `User denied: ...`; `data.beta_gate` is shown).
//! * `-32002` → "wallet is locked or the capability is invalid — unlock in
//!   the desktop app and grant a capability" (plus `data.capability` when
//!   present, e.g. `missing` or `invalid`).
//! * `-32003` → "approval timed out or was denied by the user" (plus
//!   `data.type` / `data.reason` when present, e.g. `approval_timeout` /
//!   `timeout` or `cancelled`).
//! * `-32601` → "method not available".
//! * any other vault error carries the vault's message.
//!
//! ## Approvals
//!
//! MCP never auto-approves. Mutating vault calls that require approval are
//! queued in the vault's shared approval queue; the desktop shell's approval
//! watcher shows the pending request and the MCP call blocks until the human
//! answers in the desktop app. If nobody answers within the 120 s approval
//! window the call fails with `-32003` (`data.type` = `approval_timeout`).
//! Nothing is ever auto-approved. The IPC client waits up to 150 s so the
//! 120 s approval window can complete.
//!
//! The vault IPC surface has no approval-queue read method (the desktop shell
//! polls its own Tauri `approval_list` command). Accordingly
//! `list_pending_approvals` makes no vault call and returns
//! `{supported: false, pending: null, source: "desktop-ui", reason, message}`
//! describing the flow instead of inventing an IPC method; approve/deny in
//! the desktop UI and the blocked call returns.
//!
//! ## Transport and security notes
//!
//! * Local-only transport: loopback TCP (`127.0.0.1`, default port 19876) or
//!   a unix domain socket, with the one-time token hello handshake. The
//!   server never targets a non-loopback interface and does not expose the
//!   vault on the network.
//! * stdio carries JSON-RPC lines exclusively; logs go to stderr. Capability
//!   tokens and mnemonic/seed material are never written to stdout or
//!   stderr.
//! * `vault.export_seed` is never exposed through MCP: there is no tool for
//!   it and `vault_call` rejects it in every mode, even when a capability
//!   file lists it.
//! * There is deliberately NO arbitrary-command-execution tool. `dev_launch`
//!   (dev mode only) only runs `<cli-bin> --port <port> launch` with `HOME`,
//!   `XDG_RUNTIME_DIR` and `TMPDIR` pointed at an isolated data dir.
//! * `vault_stage_mnemonic` / `vault_initialize` legitimately return the
//!   mnemonic to the client; it is never written to logs. The capability
//!   token minted by `vault_unlock` is stored server-side only and redacted
//!   from all tool output.
//!
//! ## Running / registering in an MCP client
//!
//! Build the crate and (for dev mode) the headless debug CLI, then register
//! the server:
//!
//! ```bash
//! cargo build -p mcp-server
//! cargo build -p gullbur-cli --features headless
//! ```
//!
//! Dev mode (`mcpServers` example):
//!
//! ```json
//! {
//!   "mcpServers": {
//!     "gullbur-dev": {
//!       "command": "/path/to/repo/target/debug/gullbur-mcp",
//!       "args": ["--ipc-port", "19876"],
//!       "env": {
//!         "GULLBUR_DEV_MCP": "1",
//!         "GULLBUR_CLI_BIN": "/path/to/repo/target/debug/gullbur-cli"
//!       }
//!     }
//!   }
//! }
//! ```
//!
//! Agent mode (the capability file must be mode 0600 and is written by the
//! human after unlocking/granting in the desktop app):
//!
//! ```json
//! {
//!   "mcpServers": {
//!     "gullbur-agent": {
//!       "command": "/path/to/repo/target/debug/gullbur-mcp",
//!       "args": ["--ipc-port", "19876", "--capability-file", "/run/user/1000/gullbur-agent.cap"],
//!       "env": { "GULLBUR_AGENT_MCP": "1" }
//!     }
//!   }
//! }
//! ```
//!
//! Arguments:
//!
//! * `--ipc-port <port>` — loopback TCP IPC port (default `19876`).
//! * `--ipc-socket <path>` — unix-socket IPC path (overrides `--ipc-port`).
//! * `--token-file <path>` — explicit one-time IPC token file (default:
//!   discover the newest `gullbur-auth-*.token` in `$XDG_RUNTIME_DIR` /
//!   `$TMPDIR` / `~/.gullbur/ipc-tokens` / cwd, like `extension-relay`).
//! * `--cli-bin <path>` — debug `gullbur-cli` used by `dev_launch` in dev
//!   mode (default: `$GULLBUR_CLI_BIN` or `target/debug/gullbur-cli`).
//! * `--capability-file <path>` — `0600` file holding a capability token
//!   (or JSON grant with a method allowlist) granted in the desktop app
//!   (default: `$GULLBUR_CAPABILITY_FILE`). The server exits 2 with a clear
//!   error if the file is missing, not `0600`, or malformed.
//!
//! The server terminates with exit code 2 when neither `GULLBUR_DEV_MCP` nor
//! `GULLBUR_AGENT_MCP` is `1`.

pub mod bounded_io;
pub mod capability;
pub mod client;
pub mod dev;
pub mod server;
pub mod tools;

pub use bounded_io::{MAX_STDIN_LINE_BYTES, read_bounded_line, read_bounded_line_sync};

pub use capability::{
    CapabilityGrant, MAX_CAPABILITY_FILE_BYTES, read_capability_file, read_capability_grant,
};
pub use client::{
    IpcTarget, VaultClient, WsVaultClient, discover_ipc_token, format_vault_error, token_base_dir,
};
pub use dev::{DevManager, dev_mcp_enabled};
pub use server::{McpServer, handle_line};
pub use tools::{
    APPROVAL_FLOW_HELP, DEFAULT_AGENT_ALLOWLIST, DENIED_METHODS, KNOWN_METHODS, ORIGIN_METHODS,
    PROTECTED_METHODS, TOOL_SCHEMA_VERSION, is_protected, method_allowed, tool_definitions,
    tool_definitions_for,
};

/// Run mode of the MCP server, selected from the environment at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `GULLBUR_DEV_MCP=1`: vault tools plus the `dev_*` process tools.
    Dev,
    /// `GULLBUR_AGENT_MCP=1` (and not dev): vault tools only.
    Agent,
}

impl Mode {
    /// Short lowercase label used in startup logs and `mcp:<mode>` origins.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Dev => "dev",
            Mode::Agent => "agent",
        }
    }
}

/// Pure mode gate from the two environment values.
///
/// `GULLBUR_DEV_MCP=1` selects [`Mode::Dev`] and wins if both gates are set;
/// otherwise `GULLBUR_AGENT_MCP=1` selects [`Mode::Agent`]; anything else
/// refuses to start (`None`).
pub fn server_mode(dev_mcp: Option<&str>, agent_mcp: Option<&str>) -> Option<Mode> {
    if dev_mcp == Some("1") {
        Some(Mode::Dev)
    } else if agent_mcp == Some("1") {
        Some(Mode::Agent)
    } else {
        None
    }
}
