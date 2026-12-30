//! MCP tool catalogue: JSON schemas + mapping onto vault IPC method names.
//!
//! Every `vault_*` / curated tool maps 1:1 onto a `vault.*` IPC method
//! registered in `crates/vault-core/src/ipc_handlers/`; property names are the
//! exact parameter names those handlers read. `vault_call` is the generic
//! passthrough, gated by the capability-file allowlist; `list_pending_approvals`
//! is local-only because the vault IPC surface has no approval-queue read
//! method (the desktop shell polls the Tauri `approval_list` command).
//! `dev_*` tools manage the fixed-shape debug CLI process.

use crate::Mode;
use serde_json::{Value, json};

/// Version of the MCP tool schema surface. Echoed in `initialize` under
/// `serverInfo.toolSchemaVersion` so clients can pin behaviour.
pub const TOOL_SCHEMA_VERSION: &str = "1.0";

/// Every `vault.*` IPC method currently in `AUTH_TABLE` (default-deny table
/// in `crates/vault-core/src/ipc_handlers/auth.rs`). `vault_call` rejects
/// anything outside this list before it reaches the vault.
pub const KNOWN_METHODS: &[&str] = &[
    "vault.add_watch_only_account",
    "vault.address_book_add",
    "vault.address_book_list",
    "vault.address_book_remove",
    "vault.broadcast_transaction",
    "vault.build_multisig_spend",
    "vault.clear_staged",
    "vault.create_account",
    "vault.create_multisig",
    "vault.estimate_fee",
    "vault.eth_call",
    "vault.export_seed",
    "vault.finalize_multisig_psbt",
    "vault.get_balance",
    "vault.get_beta_gate",
    "vault.get_fiat_prices",
    "vault.get_fiat_settings",
    "vault.get_tor_status",
    "vault.get_transaction_history",
    "vault.initialize",
    "vault.ledger_import_evm_account",
    "vault.ledger_status",
    "vault.list_labels",
    "vault.list_pending_transactions",
    "vault.list_plugins",
    "vault.remove_pending_transaction",
    "vault.replace_transaction",
    "vault.send_token",
    "vault.send_transaction",
    "vault.set_account_label",
    "vault.set_beta_gate",
    "vault.set_fiat_enabled",
    "vault.set_plugin_enabled",
    "vault.set_tor_enabled",
    "vault.sign_multisig_psbt",
    "vault.sign_transaction",
    "vault.stage_mnemonic",
    "vault.status",
    "vault.token_balance",
    "vault.token_metadata",
    "vault.unlock",
    "vault.validate_address",
    "vault.x402_pay",
];

/// Vault IPC methods that require `params.__capability` (mirrors `AUTH_TABLE`
/// in `vault-core`: every `AuthRule::Requires(BiometricUnlocked)` entry).
pub const PROTECTED_METHODS: &[&str] = &[
    "vault.add_watch_only_account",
    "vault.address_book_add",
    "vault.address_book_list",
    "vault.address_book_remove",
    "vault.broadcast_transaction",
    "vault.build_multisig_spend",
    "vault.create_account",
    "vault.create_multisig",
    "vault.export_seed",
    "vault.get_balance",
    "vault.get_transaction_history",
    "vault.ledger_import_evm_account",
    "vault.list_labels",
    "vault.list_pending_transactions",
    "vault.remove_pending_transaction",
    "vault.replace_transaction",
    "vault.send_token",
    "vault.send_transaction",
    "vault.set_account_label",
    "vault.set_beta_gate",
    "vault.set_fiat_enabled",
    "vault.set_plugin_enabled",
    "vault.set_tor_enabled",
    "vault.sign_multisig_psbt",
    "vault.sign_transaction",
    "vault.token_balance",
    "vault.x402_pay",
];

/// Methods that are never callable through MCP, in any mode and even when
/// named in a capability-file allowlist. Seed/backup export stays in the
/// desktop UI only.
pub const DENIED_METHODS: &[&str] = &["vault.export_seed"];

/// Methods whose handlers read `params.origin` (or are approval-gated and
/// should still see a real origin). The server forces `origin` to
/// `mcp:<mode>` and ignores any caller-supplied value.
pub const ORIGIN_METHODS: &[&str] = &[
    "vault.address_book_add",
    "vault.address_book_remove",
    "vault.broadcast_transaction",
    "vault.create_account",
    "vault.replace_transaction",
    "vault.send_token",
    "vault.send_transaction",
    "vault.set_beta_gate",
    "vault.set_plugin_enabled",
    "vault.set_tor_enabled",
    "vault.sign_multisig_psbt",
    "vault.sign_transaction",
    "vault.x402_pay",
];

/// Safe default allowlist for agent mode when the capability file is a legacy
/// bare-hex token (no explicit `methods` list) or has no `methods` field.
/// Read-only surface only: no sends, signs, account creation, unlock or settings.
pub const DEFAULT_AGENT_ALLOWLIST: &[&str] = &[
    "vault.estimate_fee",
    "vault.eth_call",
    "vault.get_balance",
    "vault.get_beta_gate",
    "vault.get_transaction_history",
    "vault.list_plugins",
    "vault.status",
    "vault.token_balance",
    "vault.token_metadata",
    "vault.validate_address",
];

/// Human-readable description of the approval flow. MCP never auto-approves;
/// the vault's approval queue is surfaced and answered in the desktop UI.
pub const APPROVAL_FLOW_HELP: &str = "MCP never auto-approves. Mutating vault calls (send_transaction, send_token, sign_transaction, \
     create_account, replace_transaction, x402_pay) are queued in the vault approval queue and shown \
     in the Gullbúr Enclave desktop app; the tool call blocks until the human approves or denies it \
     there (up to 120 s, then error -32003 approval_timeout). This version's vault IPC has no \
     approval-queue read method (the desktop shell polls its own approval_list Tauri command), so \
     pending approvals cannot be listed over MCP — answer the prompt in the desktop UI and the \
     blocked call returns. If the call did not complete after approval, retry it.";

/// Whether the vault IPC method is guarded by the capability token check.
pub fn is_protected(method: &str) -> bool {
    PROTECTED_METHODS.contains(&method)
}

/// Whether the method is explicitly denied through MCP in every mode.
pub fn is_denied_method(method: &str) -> bool {
    DENIED_METHODS.contains(&method)
}

/// Whether the method is a known `vault.*` IPC method from `AUTH_TABLE`.
pub fn is_known_method(method: &str) -> bool {
    KNOWN_METHODS.contains(&method)
}

/// Decide whether `method` may be called in `mode` with the capability file's
/// allowlist. Dev mode permits every known method except [`DENIED_METHODS`];
/// agent mode permits only the explicit allowlist (or
/// [`DEFAULT_AGENT_ALLOWLIST`]) minus [`DENIED_METHODS`]. Unknown methods are
/// always rejected.
pub fn method_allowed(
    mode: Mode,
    allowlist: Option<&[String]>,
    method: &str,
) -> Result<(), String> {
    if is_denied_method(method) {
        return Err(format!(
            "method '{method}' is blocked: seed export is never available through MCP"
        ));
    }
    if !is_known_method(method) {
        return Err(format!(
            "unknown vault method '{method}' (not in the vault IPC authorization table)"
        ));
    }
    match mode {
        Mode::Dev => Ok(()),
        Mode::Agent => {
            let allowed = match allowlist {
                Some(methods) => methods.iter().any(|allowed| allowed == method),
                None => DEFAULT_AGENT_ALLOWLIST.contains(&method),
            };
            if allowed {
                Ok(())
            } else {
                Err(format!(
                    "method '{method}' is not allowed for this agent session (not in the capability-file allowlist)"
                ))
            }
        }
    }
}

/// Map a tool name to its vault IPC method name (`None` for unknown / local /
/// dev tools).
pub fn vault_method_for_tool(tool: &str) -> Option<&'static str> {
    match tool {
        // Legacy 13-tool surface.
        "vault_status" => Some("vault.status"),
        "vault_stage_mnemonic" => Some("vault.stage_mnemonic"),
        "vault_clear_staged" => Some("vault.clear_staged"),
        "vault_initialize" => Some("vault.initialize"),
        "vault_unlock" => Some("vault.unlock"),
        "vault_create_account" => Some("vault.create_account"),
        "vault_get_balance" => Some("vault.get_balance"),
        "vault_estimate_fee" => Some("vault.estimate_fee"),
        "vault_validate_address" => Some("vault.validate_address"),
        "vault_sign_transaction" => Some("vault.sign_transaction"),
        "vault_broadcast_transaction" => Some("vault.broadcast_transaction"),
        "vault_send_transaction" => Some("vault.send_transaction"),
        "vault_get_transaction_history" => Some("vault.get_transaction_history"),
        // Curated agent-facing tools.
        "list_accounts" | "list_networks" => Some("vault.status"),
        "get_balance" => Some("vault.get_balance"),
        "get_history" => Some("vault.get_transaction_history"),
        "estimate_fee" => Some("vault.estimate_fee"),
        "create_account" => Some("vault.create_account"),
        "send_transaction" => Some("vault.send_transaction"),
        "sign_transaction" => Some("vault.sign_transaction"),
        "broadcast_transaction" => Some("vault.broadcast_transaction"),
        "list_plugins" => Some("vault.list_plugins"),
        "beta_gate_get" => Some("vault.get_beta_gate"),
        "beta_gate_set" => Some("vault.set_beta_gate"),
        "x402_pay" => Some("vault.x402_pay"),
        "token_metadata" => Some("vault.token_metadata"),
        "token_balance" => Some("vault.token_balance"),
        "send_token" => Some("vault.send_token"),
        "eth_call" => Some("vault.eth_call"),
        _ => None,
    }
}

fn empty_schema() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "required": []
    })
}

fn tool(name: &str, description: &str, schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": schema
    })
}

/// Legacy 13-tool surface (kept for backwards compatibility): vault lifecycle,
/// account creation, balance, fee, validation, signing, broadcast, send, history.
fn legacy_tool_definitions() -> Vec<Value> {
    vec![
        // ── Legacy 13-tool surface (kept for backwards compatibility) ──────
        tool(
            "vault_status",
            "Return vault status: initialized flag, plugin ids, supported networks, accounts and testnet-only mode. Open vault method; no capability required. Same IPC method as list_accounts/list_networks (vault.status).",
            empty_schema(),
        ),
        tool(
            "vault_stage_mnemonic",
            "Generate a fresh 24-word BIP-39 mnemonic and stage it in vault memory for backup. Follow with vault_initialize(passphrase) to consume it without re-sending the seed. Open vault method. The returned phrase is sensitive — never log or share it.",
            empty_schema(),
        ),
        tool(
            "vault_clear_staged",
            "Discard any staged mnemonic without initializing the vault. Open vault method.",
            empty_schema(),
        ),
        tool(
            "vault_initialize",
            "Initialize the vault with a passphrase (does NOT unlock it). If seed_phrase is omitted, the staged mnemonic or a newly generated one is used and the mnemonic is returned; if seed_phrase is supplied it is imported and not returned.",
            json!({
                "type": "object",
                "properties": {
                    "passphrase": {
                        "type": "string",
                        "description": "BIP-39 passphrase used to derive the seed (minimum 8 characters for new wallets)."
                    },
                    "seed_phrase": {
                        "type": "string",
                        "description": "Optional existing BIP-39 mnemonic to import instead of generating/staging one."
                    }
                },
                "required": ["passphrase"]
            }),
        ),
        tool(
            "vault_unlock",
            "Unlock the vault with its passphrase. On success the server stores the minted capability token internally and injects it into protected calls; the token is redacted from the tool output.",
            json!({
                "type": "object",
                "properties": {
                    "passphrase": {
                        "type": "string",
                        "description": "The vault passphrase used at initialize time."
                    }
                },
                "required": ["passphrase"]
            }),
        ),
        tool(
            "vault_create_account",
            "Derive/create an account for a network (protected; requires a prior vault_unlock in this session). Matches vault.create_account: 'network' and 'index' are the IPC params; 'name' is an optional human label. 'index' defaults to 0 when omitted. The server sets origin='mcp:<mode>' so the approval prompt shows a real MCP origin.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id, e.g. bitcoin, ethereum, monero, litecoin."
                    },
                    "name": {
                        "type": "string",
                        "description": "Optional account label."
                    },
                    "index": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Account derivation index (defaults to 0 if omitted)."
                    }
                },
                "required": ["network"]
            }),
        ),
        tool(
            "vault_get_balance",
            "Fetch the balance for an address on a network (protected; requires vault_unlock).",
            json!({
                "type": "object",
                "properties": {
                    "address": {
                        "type": "string",
                        "description": "Address to query."
                    },
                    "network": {
                        "type": "string",
                        "description": "Network id, e.g. bitcoin, ethereum, monero, litecoin."
                    }
                },
                "required": ["address", "network"]
            }),
        ),
        tool(
            "vault_estimate_fee",
            "Estimate the transaction fee for sending 'amount' to 'recipient' on 'network'. Open vault method; no capability required. 'amount' is an integer string in the chain's base unit. The IPC handler reads only 'network'.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "recipient": {
                        "type": "string",
                        "description": "Destination address."
                    },
                    "amount": {
                        "type": "string",
                        "description": "Amount in the chain's base unit as an integer string (satoshi/wei)."
                    }
                },
                "required": ["network", "recipient", "amount"]
            }),
        ),
        tool(
            "vault_validate_address",
            "Validate whether 'address' is valid for 'network'. Open vault method; no capability required.",
            json!({
                "type": "object",
                "properties": {
                    "address": {
                        "type": "string",
                        "description": "Address to validate."
                    },
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    }
                },
                "required": ["address", "network"]
            }),
        ),
        tool(
            "vault_sign_transaction",
            "Sign a raw unsigned transaction (protected; requires vault_unlock). Matches vault.sign_transaction: network, tx_hex, key_id (required by the IPC guard/handler) and optional account_index (default 0). Returns signed_tx_hex. The server sets origin='mcp:<mode>'.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "tx_hex": {
                        "type": "string",
                        "description": "Unsigned transaction bytes as hex."
                    },
                    "key_id": {
                        "type": "string",
                        "description": "Key identifier expected by vault.sign_transaction."
                    },
                    "account_index": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Derivation index of the signing account (default 0)."
                    }
                },
                "required": ["network", "tx_hex", "key_id"]
            }),
        ),
        tool(
            "vault_broadcast_transaction",
            "Broadcast a signed transaction hex to the network (protected; requires vault_unlock). Matches vault.broadcast_transaction (network, signed_tx_hex). Returns txid.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "signed_tx_hex": {
                        "type": "string",
                        "description": "Signed transaction bytes as hex."
                    }
                },
                "required": ["network", "signed_tx_hex"]
            }),
        ),
        tool(
            "vault_send_transaction",
            "Build, sign, finalize and broadcast a transaction (protected; requires vault_unlock). Matches vault.send_transaction: from, to, amount (integer string in base unit), network, fee_level, optional account_index (default 0). The server sets origin='mcp:<mode>' and the call blocks on the desktop approval prompt.",
            json!({
                "type": "object",
                "properties": {
                    "from": {
                        "type": "string",
                        "description": "Source address."
                    },
                    "to": {
                        "type": "string",
                        "description": "Destination address."
                    },
                    "amount": {
                        "type": "string",
                        "description": "Amount in the chain's base unit as an integer string (satoshi/wei); must be > 0."
                    },
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "fee_level": {
                        "type": "string",
                        "description": "Fee priority level (e.g. slow, medium, fast)."
                    },
                    "account_index": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Derivation index of the sending account (default 0)."
                    }
                },
                "required": ["from", "to", "amount", "network", "fee_level"]
            }),
        ),
        tool(
            "vault_get_transaction_history",
            "Fetch recent transaction history for an address on a network (protected; requires vault_unlock). Matches vault.get_transaction_history: address, network, optional limit (default 10).",
            json!({
                "type": "object",
                "properties": {
                    "address": {
                        "type": "string",
                        "description": "Address whose transactions to list."
                    },
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Maximum number of records to return (default 10)."
                    }
                },
                "required": ["address", "network"]
            }),
        ),
    ]
}

/// Generic `vault_call` passthrough tool.
fn passthrough_tool_definitions() -> Vec<Value> {
    vec![
        // ── Generic passthrough ────────────────────────────────────────────
        tool(
            "vault_call",
            "Generic passthrough to the vault IPC (JSON-RPC). 'method' must be a known vault.* method permitted by this session's mode/allowlist: dev mode allows every AUTH_TABLE method except vault.export_seed; agent mode allows only methods listed in the 0600 capability file (legacy bare-token files get the safe read-only default set). vault.export_seed is always blocked, even if listed. 'params' is forwarded verbatim except: __capability is stripped and replaced with the session token for protected methods; origin is forced to 'mcp:<mode>' for approval-gated methods. Limits: params <= 128 KiB, 256 KiB total arguments, 120 tool calls per 60 s.",
            json!({
                "type": "object",
                "properties": {
                    "method": {
                        "type": "string",
                        "description": "Vault IPC method name, e.g. vault.status or vault.get_balance."
                    },
                    "params": {
                        "type": "object",
                        "description": "Optional method params object (default {}). Reserved key __capability is stripped."
                    }
                },
                "required": ["method"]
            }),
        ),
    ]
}

/// Curated agent-facing tools (accounts, balances, send/sign/broadcast,
/// plugins, beta gate, x402, ERC-20 tokens, eth_call).
fn curated_tool_definitions() -> Vec<Value> {
    vec![
        // ── Curated agent-facing tools ────────────────────────────────────
        tool(
            "list_accounts",
            "List vault accounts. Calls vault.status and returns its full payload ({initialized, status, plugin_ids, networks, accounts, testnet_only}); the accounts array is the list of derived/watch-only accounts. Open IPC method.",
            empty_schema(),
        ),
        tool(
            "list_networks",
            "List networks supported by loaded plugins. Calls vault.status and returns its full payload; the networks array is the supported network list. Open IPC method.",
            empty_schema(),
        ),
        tool(
            "get_balance",
            "Fetch the balance for an address on a network. Calls vault.get_balance (protected; requires an unlocked vault and capability token).",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id, e.g. bitcoin, ethereum, monero, litecoin."
                    },
                    "address": {
                        "type": "string",
                        "description": "Address to query."
                    }
                },
                "required": ["network", "address"]
            }),
        ),
        tool(
            "get_history",
            "Fetch recent transaction history for an address on a network. Calls vault.get_transaction_history (protected; requires capability token).",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "address": {
                        "type": "string",
                        "description": "Address whose transactions to list."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of records to return (default 10)."
                    }
                },
                "required": ["network", "address"]
            }),
        ),
        tool(
            "estimate_fee",
            "Estimate the transaction fee on a network. Calls vault.estimate_fee (Open). The IPC handler reads only 'network'; 'recipient' and 'amount' are accepted for compatibility and ignored.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "recipient": {
                        "type": "string",
                        "description": "Optional destination address (accepted for compatibility)."
                    },
                    "amount": {
                        "type": "string",
                        "description": "Optional amount in the chain's base unit as an integer string (accepted for compatibility)."
                    }
                },
                "required": ["network"]
            }),
        ),
        tool(
            "create_account",
            "Derive/create an account for a network. Calls vault.create_account (protected; requires capability token). 'index' defaults to 0. The server sets origin='mcp:<mode>', so the vault shows an approval prompt for account creation.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id, e.g. bitcoin, ethereum, monero, litecoin."
                    },
                    "index": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Account derivation index (defaults to 0)."
                    },
                    "name": {
                        "type": "string",
                        "description": "Optional account label."
                    }
                },
                "required": ["network"]
            }),
        ),
        tool(
            "send_transaction",
            "Build, sign, finalize and broadcast a native transaction. Calls vault.send_transaction (protected; requires capability token). Blocks until the human approves or denies the prompt in the desktop UI (120 s window, then -32003). The server forces origin='mcp:<mode>'; any caller-supplied origin is ignored.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "from": {
                        "type": "string",
                        "description": "Source address."
                    },
                    "to": {
                        "type": "string",
                        "description": "Destination address."
                    },
                    "amount": {
                        "type": "string",
                        "description": "Amount in the chain's base unit as an integer string (satoshi/wei); must be > 0."
                    },
                    "fee_level": {
                        "type": "string",
                        "description": "Optional fee priority level (e.g. slow, medium, fast)."
                    },
                    "fee_rate": {
                        "type": "number",
                        "description": "Optional explicit fee rate."
                    },
                    "account_index": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Derivation index of the sending account (default 0)."
                    },
                    "origin": {
                        "type": "string",
                        "description": "Ignored. The server always sets origin to 'mcp:<mode>' so approvals show a real MCP origin."
                    }
                },
                "required": ["network", "from", "to", "amount"]
            }),
        ),
        tool(
            "sign_transaction",
            "Sign a raw unsigned transaction. Calls vault.sign_transaction (protected; requires capability token). key_id is required by the IPC handler. Blocks on the desktop approval prompt; the server forces origin='mcp:<mode>'.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "tx_hex": {
                        "type": "string",
                        "description": "Unsigned transaction bytes as hex."
                    },
                    "key_id": {
                        "type": "string",
                        "description": "Key identifier expected by vault.sign_transaction."
                    },
                    "account_index": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Derivation index of the signing account (default 0)."
                    },
                    "from": {
                        "type": "string",
                        "description": "Optional source address (used for the watch-only guard)."
                    },
                    "origin": {
                        "type": "string",
                        "description": "Ignored. The server always sets origin to 'mcp:<mode>'."
                    }
                },
                "required": ["network", "tx_hex", "key_id"]
            }),
        ),
        tool(
            "broadcast_transaction",
            "Broadcast a signed transaction hex to the network. Calls vault.broadcast_transaction (protected; requires capability token). Returns {txid}.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "signed_tx_hex": {
                        "type": "string",
                        "description": "Signed transaction bytes as hex."
                    }
                },
                "required": ["network", "signed_tx_hex"]
            }),
        ),
        tool(
            "list_plugins",
            "List loaded plugins with capabilities, signature status and networks. Calls vault.list_plugins (Open).",
            empty_schema(),
        ),
        tool(
            "beta_gate_get",
            "Read the mainnet beta gate state. Calls vault.get_beta_gate (Open). Returns {mainnet_acknowledged, notice}. Mainnet calls are refused with -32001 until the gate is acknowledged.",
            empty_schema(),
        ),
        tool(
            "beta_gate_set",
            "Persist the mainnet beta gate acknowledgement. Calls vault.set_beta_gate (protected; requires capability token). Set acknowledged=true to allow mainnet network calls (they are refused with -32001 until then).",
            json!({
                "type": "object",
                "properties": {
                    "acknowledged": {
                        "type": "boolean",
                        "description": "true acknowledges the beta warning and unlocks mainnet calls."
                    }
                },
                "required": ["acknowledged"]
            }),
        ),
        tool(
            "x402_pay",
            "Pay an HTTP 402 (x402) resource with the vault's EVM key. Calls vault.x402_pay (protected; requires capability token). ALWAYS approval-gated: the vault shows an approval prompt in the desktop UI before signing, even without an origin. GET/POST URLs only; non-402 responses return paid=false.",
            json!({
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "http(s) URL of the x402 resource."
                    },
                    "method": {
                        "type": "string",
                        "enum": ["GET", "POST"],
                        "description": "HTTP method (default GET)."
                    },
                    "body": {
                        "type": "string",
                        "description": "Optional request body string."
                    },
                    "headers": {
                        "type": "object",
                        "description": "Optional request headers as a JSON object of string values."
                    },
                    "network": {
                        "type": "string",
                        "description": "Optional network preference: 'base-sepolia' / 'eip155:84532' (default) or 'base' / 'eip155:8453'."
                    }
                },
                "required": ["url"]
            }),
        ),
        tool(
            "token_metadata",
            "Read ERC-20 token metadata (name, symbol, decimals). Calls vault.token_metadata (Open).",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id (EVM network, e.g. ethereum)."
                    },
                    "token": {
                        "type": "string",
                        "description": "Token contract address."
                    }
                },
                "required": ["network", "token"]
            }),
        ),
        tool(
            "token_balance",
            "Read an ERC-20 token balance for an owner. Calls vault.token_balance (protected; requires capability token). Returns the raw base-unit balance as a decimal string.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "token": {
                        "type": "string",
                        "description": "Token contract address."
                    },
                    "owner": {
                        "type": "string",
                        "description": "Owner address."
                    }
                },
                "required": ["network", "token", "owner"]
            }),
        ),
        tool(
            "send_token",
            "Build, sign, finalize and broadcast an ERC-20 transfer. Calls vault.send_token (protected; requires capability token). amount is an integer string in the token's raw units. Blocks on the desktop approval prompt; the server forces origin='mcp:<mode>'.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "token": {
                        "type": "string",
                        "description": "Token contract address."
                    },
                    "from": {
                        "type": "string",
                        "description": "Source address."
                    },
                    "to": {
                        "type": "string",
                        "description": "Destination address."
                    },
                    "amount": {
                        "type": "string",
                        "description": "Amount in the token's raw units as an integer string; must be > 0."
                    },
                    "account_index": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Derivation index of the sending account (default 0)."
                    },
                    "origin": {
                        "type": "string",
                        "description": "Ignored. The server always sets origin to 'mcp:<mode>'."
                    }
                },
                "required": ["network", "token", "from", "to", "amount"]
            }),
        ),
        tool(
            "eth_call",
            "Read-only contract call. Calls vault.eth_call (Open). data is optional hex calldata.",
            json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "description": "Network id."
                    },
                    "to": {
                        "type": "string",
                        "description": "Contract address."
                    },
                    "data": {
                        "type": "string",
                        "description": "Optional hex calldata."
                    }
                },
                "required": ["network", "to"]
            }),
        ),
    ]
}

/// Local-only approval-queue reporting tool.
fn approval_tool_definitions() -> Vec<Value> {
    vec![
        // ── Approvals (local-only; IPC has no queue read) ──────────────────
        tool(
            "list_pending_approvals",
            "Report the approval-queue state for this MCP session. MCP never auto-approves; approvals are shown and answered in the Gullbúr Enclave desktop UI. This version's vault IPC has no approval-queue read method (the desktop shell polls its Tauri approval_list command), so pending approvals cannot be listed over MCP: this tool makes no vault call and returns {supported:false, pending:null, reason, source:'desktop-ui', message} explaining the flow. Mutating calls block until the human approves/denies and return -32003 on timeout/denial.",
            empty_schema(),
        ),
    ]
}

/// Debug-process tools (`dev_*`, filtered out in agent mode).
fn dev_tool_definitions() -> Vec<Value> {
    vec![
        // ── Dev-process tools (dev mode only) ──────────────────────────────
        tool(
            "dev_launch",
            "DEV ONLY: spawn a headless debug vault (`gullbur-cli --port <port> launch`) with HOME/XDG_RUNTIME_DIR/TMPDIR pointed at an isolated data_dir, wait until 127.0.0.1:<port> answers, and return {pid, port, data_dir}. Fixed command shape only; no arbitrary command execution.",
            json!({
                "type": "object",
                "properties": {
                    "port": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65535,
                        "description": "Loopback IPC port to listen on (default 19876)."
                    },
                    "data_dir": {
                        "type": "string",
                        "description": "Isolated profile dir used as HOME for the child (default: a fresh temp dir)."
                    }
                },
                "required": []
            }),
        ),
        tool(
            "dev_stop",
            "DEV ONLY: stop the headless vault process started by dev_launch. Returns {stopped, pid}; errors cleanly when no dev process is running.",
            empty_schema(),
        ),
        tool(
            "dev_logs",
            "DEV ONLY: return the tail of captured stdout/stderr from the dev vault process started by dev_launch.",
            json!({
                "type": "object",
                "properties": {
                    "lines": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 2000,
                        "description": "Number of trailing log lines to return (default 100, max 2000)."
                    }
                },
                "required": []
            }),
        ),
    ]
}

/// All MCP tools exposed by `gullbur-mcp`.
///
/// The order is fixed: legacy surface, `vault_call`, curated tools, approvals,
/// then dev tools.
pub fn tool_definitions() -> Vec<Value> {
    let mut tools = legacy_tool_definitions();
    tools.extend(passthrough_tool_definitions());
    tools.extend(curated_tool_definitions());
    tools.extend(approval_tool_definitions());
    tools.extend(dev_tool_definitions());
    tools
}

/// Tool definitions visible in `mode`: all tools in dev mode, everything except
/// `dev_*` in agent mode. `vault_call` and curated tools are listed in both;
/// the capability-file allowlist is enforced at call time.
pub fn tool_definitions_for(mode: Mode) -> Vec<Value> {
    let all = tool_definitions();
    match mode {
        Mode::Dev => all,
        Mode::Agent => all
            .into_iter()
            .filter(|tool| {
                tool.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| !name.starts_with("dev_"))
            })
            .collect(),
    }
}

/// Find a tool definition by name.
pub fn tool_definition(name: &str) -> Option<Value> {
    tool_definitions()
        .into_iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some(name))
}
