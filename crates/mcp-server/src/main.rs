//! `gullbur-mcp` — local MCP server over stdio.
//!
//! Newline-delimited JSON-RPC 2.0 on stdin/stdout; all logs go to stderr.
//! Two run modes: dev mode (`GULLBUR_DEV_MCP=1`: vault tools + dev tools) and
//! agent mode (`GULLBUR_AGENT_MCP=1`: vault tools only). Refuses to start with
//! exit code 2 when neither gate is set.

use mcp_server::{
    DevManager, IpcTarget, MAX_STDIN_LINE_BYTES, McpServer, WsVaultClient, handle_line,
    read_bounded_line, read_capability_grant, server_mode,
};
use std::io::Write;
use std::path::PathBuf;
use tokio::io::BufReader;

const DEFAULT_IPC_PORT: u16 = 19876;

struct Args {
    ipc_port: Option<u16>,
    ipc_socket: Option<PathBuf>,
    token_file: Option<PathBuf>,
    cli_bin: Option<PathBuf>,
    capability_file: Option<PathBuf>,
}

fn usage() -> &'static str {
    "gullbur-mcp — Gullbúr Enclave local MCP server (stdio, JSON-RPC 2.0)

MODES (at least one env gate is required; exit 2 otherwise):
    GULLBUR_DEV_MCP=1      Dev mode: 32 vault tools (13 legacy + 19 curated /
                           vault_call / approvals) + 3 dev-process tools
                           (dev_launch, dev_stop, dev_logs). Wins if both are 1.
    GULLBUR_AGENT_MCP=1    Agent mode: the 32 vault tools only; dev tools are not
                           listed and tools/call for them answers \"Unknown tool\".
                           vault_call and curated tools are gated by the
                           capability-file method allowlist (safe read-only default).

USAGE:
    gullbur-mcp [--ipc-port <port>] [--ipc-socket <path>] [--token-file <path>]
                [--cli-bin <path>] [--capability-file <path>]

ARGS:
    --ipc-port <port>        Loopback vault IPC port (default 19876)
    --ipc-socket <path>      Unix-socket vault IPC path (overrides --ipc-port)
    --token-file <path>      One-time IPC token file (default: auto-discover newest gullbur-auth-*.token)
    --cli-bin <path>         Debug gullbur-cli used by dev_launch in dev mode
                             (default: $GULLBUR_CLI_BIN or target/debug/gullbur-cli)
    --capability-file <path> File (mode 0600) holding a capability granted in the desktop app.
                             Either a bare hex token (legacy; agent mode gets the safe read-only
                             default allowlist) or JSON {\"token\":\"<hex>\",\"methods\":[\"vault.status\",...]}.
                             The token is injected as params.__capability on protected calls until/
                             unless vault_unlock returns a fresh one. vault.export_seed is always
                             blocked through MCP, even if listed in methods.
                             (default: $GULLBUR_CAPABILITY_FILE)
    -h, --help               Show this help

ENV:
    GULLBUR_DEV_MCP=1        Dev mode gate (vault tools + dev tools)
    GULLBUR_AGENT_MCP=1      Agent mode gate (vault tools only; ignored when dev mode is on)
    GULLBUR_CAPABILITY_FILE  Optional path to --capability-file
    GULLBUR_CLI_BIN          Optional override for --cli-bin (dev mode)

CAPABILITY GRANT FLOW (agent mode):
    The human unlocks the vault in the desktop app and grants the agent a capability
    token, delivered to this server via --capability-file / GULLBUR_CAPABILITY_FILE.
    The file must be mode 0600; it is refused otherwise. Format: a bare hex token
    (legacy, safe read-only default allowlist) or a JSON grant
    {\"token\":\"<hex>\",\"methods\":[\"vault.status\", ...]} (explicit allowlist; unknown
    fields rejected; vault.export_seed stays blocked even if listed). The token is
    never printed to stdout/stderr and is redacted from tool output. vault_unlock
    replaces the stored capability with the freshly minted token; in agent mode it is
    only callable if the allowlist permits vault.unlock (not in the default set).

TOOLS:
    vault_call {method, params?} forwards a known vault.* method allowed by the mode/
    allowlist (dev: all AUTH_TABLE methods except vault.export_seed; agent: file
    allowlist, or the safe default read-only set). Curated tools cover status,
    networks, accounts, balances, history, fees, create/send/sign/broadcast, tokens,
    eth_call, x402_pay, beta gate get/set and list_plugins. list_pending_approvals is
    local-only: the vault IPC has no approval-queue read method, so it explains the
    desktop-UI flow instead of inventing one. Limits: 256 KiB arguments, 128 KiB
    vault_call.params, 120 tool calls per 60 s.

APPROVALS:
    MCP never auto-approves. Mutating vault calls carry origin=\"mcp:<mode>\" and block
    until the human answers the prompt in the desktop app (up to 120 s, then error
    -32003 approval_timeout). Approve or deny in the desktop UI; retry if needed.

TRANSPORT / SECRETS:
    Local-only transport: loopback TCP 127.0.0.1 or a unix socket for the vault IPC.
    MCP stdio carries one JSON-RPC object per line on stdout; logs are stderr only.
    Capability tokens and mnemonic/seed material are never written to stdout or stderr.
    Register with command=gullbur-mcp, args=[\"--ipc-port\",\"19876\"], and
    env={\"GULLBUR_DEV_MCP\":\"1\"} (dev) or env={\"GULLBUR_AGENT_MCP\":\"1\"} (agent)."
}

fn parse_args<I: IntoIterator<Item = String>>(iter: I) -> Result<Option<Args>, String> {
    // Expand `--flag=value` into `--flag value` for convenience.
    let mut expanded = Vec::new();
    for arg in iter {
        if arg.starts_with("--")
            && let Some((flag, value)) = arg.split_once('=')
        {
            expanded.push(flag.to_string());
            expanded.push(value.to_string());
            continue;
        }
        expanded.push(arg);
    }
    let mut it = expanded.into_iter();
    let mut args = Args {
        ipc_port: None,
        ipc_socket: None,
        token_file: None,
        cli_bin: None,
        capability_file: None,
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--ipc-port" => {
                let value = it.next().ok_or("--ipc-port requires a value")?;
                let port: u16 = value.parse().map_err(|_| {
                    format!("invalid --ipc-port value '{value}' (expected 1-65535)")
                })?;
                if port == 0 {
                    return Err("invalid --ipc-port value '0' (expected 1-65535)".to_string());
                }
                args.ipc_port = Some(port);
            }
            "--ipc-socket" => {
                let value = it.next().ok_or("--ipc-socket requires a value")?;
                if value.is_empty() {
                    return Err("--ipc-socket requires a non-empty path".to_string());
                }
                args.ipc_socket = Some(PathBuf::from(value));
            }
            "--token-file" => {
                let value = it.next().ok_or("--token-file requires a value")?;
                if value.is_empty() {
                    return Err("--token-file requires a non-empty path".to_string());
                }
                args.token_file = Some(PathBuf::from(value));
            }
            "--cli-bin" => {
                let value = it.next().ok_or("--cli-bin requires a value")?;
                if value.is_empty() {
                    return Err("--cli-bin requires a non-empty path".to_string());
                }
                args.cli_bin = Some(PathBuf::from(value));
            }
            "--capability-file" => {
                let value = it.next().ok_or("--capability-file requires a value")?;
                if value.is_empty() {
                    return Err("--capability-file requires a non-empty path".to_string());
                }
                args.capability_file = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(Some(args))
}

#[tokio::main]
async fn main() {
    // Mode gate: dev or agent mode must be explicitly selected.
    let mode = match server_mode(
        std::env::var("GULLBUR_DEV_MCP").ok().as_deref(),
        std::env::var("GULLBUR_AGENT_MCP").ok().as_deref(),
    ) {
        Some(mode) => mode,
        None => {
            eprintln!(
                "gullbur-mcp: refusing to start — set GULLBUR_DEV_MCP=1 (dev mode: vault tools + dev tools) or GULLBUR_AGENT_MCP=1 (agent mode: vault tools only)."
            );
            std::process::exit(2);
        }
    };

    let args = match parse_args(std::env::args().skip(1)) {
        Ok(Some(args)) => args,
        Ok(None) => {
            println!("{}", usage());
            return;
        }
        Err(e) => {
            eprintln!("gullbur-mcp: {e}\n\n{}", usage());
            std::process::exit(2);
        }
    };

    // Capability token granted by the human in the desktop app. Never print it.
    let capability_path = args.capability_file.or_else(|| {
        std::env::var_os("GULLBUR_CAPABILITY_FILE")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    });
    let grant = match capability_path {
        Some(path) => match read_capability_grant(&path) {
            Ok(grant) => Some(grant),
            Err(e) => {
                eprintln!("gullbur-mcp: {e}");
                std::process::exit(2);
            }
        },
        None => None,
    };
    let capability = grant.as_ref().map(|g| g.token.clone());
    let method_allowlist = grant.and_then(|g| g.methods);

    let target = match args.ipc_socket {
        Some(path) => IpcTarget::Unix(path),
        None => IpcTarget::Tcp(args.ipc_port.unwrap_or(DEFAULT_IPC_PORT)),
    };
    let cli_bin = args
        .cli_bin
        .unwrap_or_else(mcp_server::dev::cli_bin_from_env_or_default);

    let client = WsVaultClient::new(target, args.token_file);
    let mut server = McpServer::new(client, DevManager::new(cli_bin))
        .with_mode(mode)
        .with_capability(capability)
        .with_method_allowlist(method_allowlist);
    eprintln!(
        "gullbur-mcp: {} MCP server ready on stdio (JSON-RPC 2.0, newline-delimited)",
        mode.as_str()
    );

    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin);
    loop {
        match read_bounded_line(&mut lines, MAX_STDIN_LINE_BYTES).await {
            Ok(Some(bytes)) => {
                let line = match String::from_utf8(bytes) {
                    Ok(line) => line,
                    Err(_) => {
                        eprintln!("gullbur-mcp: stdin line is not valid UTF-8; ignoring");
                        continue;
                    }
                };
                if let Some(response) = handle_line(&mut server, &line).await {
                    let mut out = std::io::stdout().lock();
                    if writeln!(out, "{response}").is_err() || out.flush().is_err() {
                        eprintln!("gullbur-mcp: stdout write failed; exiting");
                        break;
                    }
                }
            }
            Ok(None) => break,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                eprintln!("gullbur-mcp: ignoring oversized stdin line: {e}");
                continue;
            }
            Err(e) => {
                eprintln!("gullbur-mcp: stdin read error: {e}");
                break;
            }
        }
    }
    eprintln!("gullbur-mcp: stdin closed, shutting down");
}
