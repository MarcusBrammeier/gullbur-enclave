# Agent API — `gullbur-mcp` MCP server

`gullbur-mcp` (crate `mcp-server`) is a local Model Context Protocol (MCP)
server over stdio (newline-delimited JSON-RPC 2.0). It exposes the vault's
IPC surface to local agents through:

- a generic allowlist-gated passthrough tool, `vault_call`;
- curated, schema-validated tools for the operations agents need;
- the original 13 legacy `vault_*` tools (kept for backwards compatibility);
- a local `list_pending_approvals` report (the vault IPC has no
  approval-queue read method — see [Approvals](#approvals));
- `dev_launch` / `dev_stop` / `dev_logs`, only in dev mode.

Tool schema version: **`1.0`** (`TOOL_SCHEMA_VERSION`). `initialize` echoes it
as `result.serverInfo.toolSchemaVersion` and returns the approval-flow text in
`result.instructions`.

Nothing here adds backend semantics: every curated/legacy tool maps 1:1 onto a
`vault.*` IPC method registered in `crates/vault-core/src/ipc_handlers/` and
listed in `AUTH_TABLE`.

## Setup

Build the server:

```bash
cargo build --locked -p mcp-server
```

### Run modes

At least one env gate is required; with neither set the process exits `2`.

| Mode | Env gate | Tools listed | Method allowlist |
| --- | --- | --- | --- |
| Dev | `GULLBUR_DEV_MCP=1` | 32 vault tools + `dev_launch`, `dev_stop`, `dev_logs` | Every `AUTH_TABLE` method except `vault.export_seed` |
| Agent | `GULLBUR_AGENT_MCP=1` (and dev not `1`) | 32 vault tools only | Capability-file `methods` list, or the safe default read-only set |

If both gates are `1`, dev mode wins.

### Environment variables and arguments

| Variable / flag | Meaning |
| --- | --- |
| `GULLBUR_DEV_MCP=1` | Dev-mode gate. |
| `GULLBUR_AGENT_MCP=1` | Agent-mode gate (ignored when dev is on). |
| `GULLBUR_CAPABILITY_FILE` | Default for `--capability-file`. |
| `GULLBUR_CLI_BIN` | Default for `--cli-bin` (dev mode). |
| `--ipc-port <port>` | Loopback vault IPC TCP port (default `19876`). |
| `--ipc-socket <path>` | Unix-socket vault IPC path (overrides `--ipc-port`). |
| `--token-file <path>` | One-time IPC hello token file (default: newest `gullbur-auth-*.token` in `$XDG_RUNTIME_DIR` / `$TMPDIR` / `~/.gullbur/ipc-tokens` / cwd). |
| `--cli-bin <path>` | Vault CLI binary used by `dev_launch` (dev mode). |
| `--capability-file <path>` | `0600` capability file (hex token or JSON grant, see below). Must exist, be mode `0600`, and parse; otherwise the server exits `2`. |

Example MCP client registrations:

```json
{
  "mcpServers": {
    "gullbur-dev": {
      "command": "/path/to/repo/target/debug/gullbur-mcp",
      "args": ["--ipc-port", "19876"],
      "env": {
        "GULLBUR_DEV_MCP": "1",
        "GULLBUR_CLI_BIN": "/path/to/vault-cli"
      }
    },
    "gullbur-agent": {
      "command": "/path/to/repo/target/debug/gullbur-mcp",
      "args": [
        "--ipc-port", "19876",
        "--capability-file", "/run/user/1000/agent-capability.token"
      ],
      "env": { "GULLBUR_AGENT_MCP": "1" }
    }
  }
}
```

Transport is local-only: loopback TCP `127.0.0.1` or a unix socket, with the
one-time token hello handshake. stdin/stdout carry JSON-RPC lines exclusively;
logs go to stderr. Neither the capability token nor mnemonic/seed material is
ever logged.

## Capability files and the method allowlist

Agent mode expects the human to unlock the vault in the desktop app and grant
the agent a capability token. The desktop command `grant_agent_capability`
mints a token at the current unlocked level and writes it to
`agent-capability.token` in the IPC token directory (next to the
`gullbur-auth-*.token` files); `revoke_agent_capability` (and locking the
vault) revokes it and removes the file.

**Capability tokens are method-scoped (H-9).** Every token carries an explicit
allow-list of `vault.*` methods and the vault dispatch guard verifies the
called method against it (`verify_for_method`). An out-of-scope method is
rejected exactly like an invalid token (`-32002`, `capability: invalid`), so a
token minted for one workflow cannot be replayed against another. The legacy
`issue`/`issue_with_ttl` defaults to the interactive session set
(`DEFAULT_SESSION_METHODS`); narrower grants use `issue_scoped`. The desktop
`grant_agent_capability` mints the agent token with `issue_scoped` over the
read-only set `vault.get_balance`, `vault.get_transaction_history` and
`vault.token_balance` — never send/sign/export/account mutation — so even a
direct IPC caller cannot use an agent token for anything else. This token
scope is enforced by the vault independently of the MCP-side method allowlist
below.

Point the server at the file with `--capability-file <path>` or
`GULLBUR_CAPABILITY_FILE`. Rules:

- The file must be a regular, non-symlink file with mode **`0600`** (owner
  read/write only) and owned by the current user; symlinks, other modes and
  other owners are refused at startup with a clear error.
- Maximum file size is 4 KiB.
- Two formats are accepted:

**Legacy bare token** — trimmed content is a hex capability token:

```text
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

Legacy bare-token files get the **safe default read-only allowlist** in agent
mode (10 methods):

```text
vault.status              vault.get_beta_gate       vault.list_plugins
vault.estimate_fee        vault.validate_address    vault.token_metadata
vault.eth_call            vault.get_balance        vault.get_transaction_history
vault.token_balance
```

**JSON grant** — token plus optional explicit allowlist:

```json
{
  "version": 1,
  "token": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "methods": [
    "vault.status",
    "vault.get_balance",
    "vault.get_transaction_history",
    "vault.send_transaction",
    "vault.x402_pay"
  ]
}
```

- `token` (required) must be a non-empty hex string.
- `methods` (optional) is an array of non-empty method-name strings. If
  omitted or `null`, the safe default allowlist applies in agent mode. If
  present, **only** those methods are allowed (an empty array allows nothing).
- `version` is accepted for forward compatibility; unknown fields are
  rejected.
- `vault.export_seed` is never allowed through MCP, in any mode, even when it
  appears in `methods`.

Allowlist rules by mode:

| Condition | Result |
| --- | --- |
| Method is `vault.export_seed` | Rejected in every mode (`seed export is never available through MCP`). |
| Method is not a known `vault.*` method in `AUTH_TABLE` | Rejected locally (`unknown vault method`). |
| Dev mode, any other known method | Allowed. |
| Agent mode, file has `methods` | Allowed only if listed. |
| Agent mode, legacy bare token / no `methods` | Allowed only if in the safe default read-only set. |

The allowlist gates **all** tools — the legacy `vault_*` tools, the curated
tools and `vault_call` — not just `vault_call`. Tools outside the allowlist are
still listed in `tools/list`, but calling them returns an `isError` result and
no vault IPC request is made.

`vault_unlock(passphrase)` mints a fresh capability token, stores it
server-side, replaces any previously loaded token, and redacts it from the
tool output. It is only callable when the allowlist permits `vault.unlock`
(not in the safe default set; dev mode allows it).

## Tools

### `vault_call` — generic passthrough

```json
{
  "method": "vault.get_balance",
  "params": { "network": "bitcoin", "address": "bc1q..." }
}
```

| Argument | Type | Required | Meaning |
| --- | --- | --- | --- |
| `method` | string | yes | Known `vault.*` IPC method permitted by the session allowlist. |
| `params` | object | no | Method params (default `{}`), forwarded verbatim except reserved keys below. |

Server-side rewriting before the IPC call:

- `params.__capability` supplied by the caller is **stripped**; for protected
  methods the session's capability token is injected instead.
- For approval-gated methods (`vault.create_account`,
  `vault.replace_transaction`, `vault.send_token`, `vault.send_transaction`,
  `vault.sign_multisig_psbt`, `vault.sign_transaction`, `vault.x402_pay`)
  `params.origin` is forced to
  `mcp:<mode>` (`mcp:dev` or `mcp:agent`), overriding any caller value.
- Unknown extra arguments at the tool-call level are rejected.
- Caps: `params` ≤ 128 KiB serialized; total `arguments` ≤ 256 KiB; at most
  **120** tool calls per rolling **60 s** window (all tools).

### Curated tools

Each maps 1:1 to one IPC method (no new backend semantics). Protected methods
require an unlocked vault and a valid capability token; open methods need
neither. `origin` is always server-set to `mcp:<mode>` for approval-gated
methods — any `origin` property in the schema is accepted but ignored.

| Tool | IPC method | Auth | Arguments (required in **bold**) | Returns |
| --- | --- | --- | --- | --- |
| `vault_status` | `vault.status` | Open | none | `{initialized, status, plugin_ids, networks, accounts, testnet_only}` |
| `list_accounts` | `vault.status` | Open | none | Full `vault.status` payload; `accounts` is the account list |
| `list_networks` | `vault.status` | Open | none | Full `vault.status` payload; `networks` is the supported list |
| `list_plugins` | `vault.list_plugins` | Open | none | `{plugins: [...], disabled_external: [...]}` |
| `beta_gate_get` | `vault.get_beta_gate` | Open | none | `{mainnet_acknowledged, notice}` |
| `beta_gate_set` | `vault.set_beta_gate` | Protected | **`acknowledged`** (bool) | `{mainnet_acknowledged, notice}` |
| `estimate_fee` | `vault.estimate_fee` | Open | **`network`**; optional `recipient`, `amount` (accepted, ignored by the handler) | Plugin fee estimate JSON |
| `eth_call` | `vault.eth_call` | Open | **`network`**, **`to`**; optional `data` (hex) | `{result}` |
| `token_metadata` | `vault.token_metadata` | Open | **`network`**, **`token`** | Token metadata JSON |
| `get_balance` | `vault.get_balance` | Protected | **`network`**, **`address`** | Balance JSON |
| `get_history` | `vault.get_transaction_history` | Protected | **`network`**, **`address`**; optional `limit` (1..=1000, default 10) | `{transactions: [{txid, from, to, amount, blockHeight, timestamp, status}]}` |
| `token_balance` | `vault.token_balance` | Protected | **`network`**, **`token`**, **`owner`** | `{balance}` (raw base-unit decimal string) |
| `create_account` | `vault.create_account` | Protected | **`network`**; optional `index` (≥0, default 0), `name` | Account JSON. Approval-gated via `origin=mcp:<mode>`. |
| `send_transaction` | `vault.send_transaction` | Protected | **`network`**, **`from`**, **`to`**, **`amount`**; optional `fee_level`, `fee_rate`, `account_index`, `origin` (ignored) | `{txid, raw_tx_hex, network}`. Blocks on desktop approval. |
| `send_token` | `vault.send_token` | Protected | **`network`**, **`token`**, **`from`**, **`to`**, **`amount`**; optional `account_index`, `origin` (ignored) | `{txid, raw_tx_hex, network}`. Blocks on desktop approval. |
| `sign_transaction` | `vault.sign_transaction` | Protected | **`network`**, **`tx_hex`**, **`key_id`**; optional `account_index`, `from`, `origin` (ignored) | `{signed_tx_hex}`. Blocks on desktop approval. |
| `broadcast_transaction` | `vault.broadcast_transaction` | Protected | **`network`**, **`signed_tx_hex`** | `{txid}` |
| `x402_pay` | `vault.x402_pay` | Protected | **`url`**; optional `method` (`GET`/`POST`), `body` (string), `headers` (object), `network` (`base-sepolia`/`eip155:84532` default or `base`/`eip155:8453`) | `{status, body, paid, url, ...}`; on 402 always approval-gated and includes `payment`/`settlement_header`. HTTPS only; blocks loopback/private/link-local/multicast hosts; no redirects. |
| `list_pending_approvals` | — (local only) | — | none | `{supported: false, pending: null, source: "desktop-ui", reason, message}` — see Approvals |
| `vault_call` | caller-chosen | — | **`method`**; optional `params` | Raw IPC result |

`amount` is always an **integer string** in the chain's base unit
(satoshi/wei) or the token's raw units — floats never touch a transaction.

### Legacy tools (kept for backwards compatibility)

All 13 original tools remain available in both modes and are subject to the
same allowlist:

| Tool | IPC method | Arguments | Notes |
| --- | --- | --- | --- |
| `vault_status` | `vault.status` | none | Same as above. |
| `vault_stage_mnemonic` | `vault.stage_mnemonic` | none | Returns a fresh 24-word mnemonic (sensitive; never log). |
| `vault_clear_staged` | `vault.clear_staged` | none | Discards a staged mnemonic. |
| `vault_initialize` | `vault.initialize` | `passphrase` (min 8 chars), optional `seed_phrase` | Returns the mnemonic only when it generated/staged one. Does NOT unlock. Short/empty passphrase → `-32602 passphrase too short`. |
| `vault_unlock` | `vault.unlock` | `passphrase` | Stores the minted capability, redacts it from output. |
| `vault_create_account` | `vault.create_account` | `network`, optional `name`, `index` | Origin `mcp:<mode>` injected. |
| `vault_get_balance` | `vault.get_balance` | `network`, `address` | — |
| `vault_estimate_fee` | `vault.estimate_fee` | `network`, `recipient`, `amount` | Handler reads only `network`. |
| `vault_validate_address` | `vault.validate_address` | `network`, `address` | `{valid}` |
| `vault_sign_transaction` | `vault.sign_transaction` | `network`, `tx_hex`, `key_id`, optional `account_index` | Origin `mcp:<mode>` injected. |
| `vault_broadcast_transaction` | `vault.broadcast_transaction` | `network`, `signed_tx_hex` | — |
| `vault_send_transaction` | `vault.send_transaction` | `network`, `from`, `to`, `amount`, `fee_level`, optional `account_index` | Origin `mcp:<mode>` injected. |
| `vault_get_transaction_history` | `vault.get_transaction_history` | `network`, `address`, optional `limit` | — |

### Dev-only tools

Shown only when `GULLBUR_DEV_MCP=1`; in agent mode they are absent from
`tools/list` and `tools/call` answers `Unknown tool`.

| Tool | Arguments | Returns |
| --- | --- | --- |
| `dev_launch` | optional `port` (1..=65535), `data_dir` | `{pid, port, data_dir}` after spawning `<cli-bin> --port <port> launch` with isolated `HOME`/`XDG_RUNTIME_DIR`/`TMPDIR` |
| `dev_stop` | none | `{stopped, pid}` |
| `dev_logs` | optional `lines` (1..=2000, default 100) | `{logs}` tail |

There is deliberately no arbitrary-command-execution tool.

### Schema validation and caps

- Curated/legacy tools only forward properties declared in their
  `inputSchema`: missing required arguments, wrong JSON types, integer
  `minimum`/`maximum` violations and `enum` mismatches are rejected locally
  with an `isError` tool result before any IPC request. Undeclared arguments
  are ignored (so a caller cannot smuggle `__capability`).
- Serialized `arguments` are capped at 256 KiB; `vault_call.params` at
  128 KiB.
- Tool calls are capped at 120 per rolling 60-second window per server
  process (configurable programmatically via `McpServer::with_rate_limit` for
  tests/embedding).

## Approvals

MCP never auto-approves. There is no MCP tool that approves, denies, or
answers an approval request, and no origin value bypasses the prompt.

Flow for an approval-gated call (`send_transaction`, `send_token`,
`sign_transaction`, `create_account`, `replace_transaction` via `vault_call`,
or `x402_pay`):

1. The agent calls the tool with a valid capability token.
2. The server injects `origin = "mcp:<mode>"` (except `x402_pay`, whose
   handler always uses `x402:<host>`) and sends the IPC request.
3. The vault handler queues an approval request on the shared
   `ApprovalQueue`. The desktop shell's approval watcher polls its Tauri
   `approval_list` command and shows a non-bypassable modal.
4. The MCP call **blocks** while the request is pending (the IPC client waits
   up to 150 s so the 120 s approval window can complete).
5. The human approves or denies in the desktop UI (`approval_respond`). The
   blocked call then returns:
   - approved → the handler completes and returns its normal result;
   - denied → `-32001` with `User denied: <reason>`;
   - no answer within 120 s / vault locked → `-32003` (`data.type` =
     `approval_timeout`, `data.reason` = `timeout` or `cancelled`).
6. If the call timed out and the human still wants it, the agent retries.

### `list_pending_approvals` and the IPC gap

The vault IPC surface (the 43 methods in `AUTH_TABLE`) has **no**
approval-queue read method. Approvals are surfaced only through the desktop
shell's Tauri commands `approval_list` / `approval_respond`, which read/write
`Vault::approval_queue` directly. Rather than inventing a non-existent IPC
method, `list_pending_approvals`:

- makes **no** vault IPC call;
- returns `{ "supported": false, "pending": null, "source": "desktop-ui",
  "reason": "...the vault IPC surface has no approval-queue read method...",
  "message": "<approval flow help>" }`.

Agents should treat a blocked tool call as the signal that an approval prompt
is waiting in the desktop UI; there is no polling API over MCP/IPC in this
version. Adding a `vault.approvals_pending` read would require a new
`AUTH_TABLE` entry and handler in `vault-core` (out of scope for this
packet).

## Security notes

- **No seed export through MCP.** `vault.export_seed` has no MCP tool, is
  listed in `DENIED_METHODS`, and `vault_call` rejects it in every mode —
  dev included — even if a capability file explicitly lists it. The rejection
  happens locally before any IPC call. (The legacy `vault_stage_mnemonic` /
  `vault_initialize` tools can still return a newly generated mnemonic when
  called in dev mode or when explicitly allowlisted; treat that phrase as
  secret and never log or share it.)
- **No auto-approval.** Every approval-gated operation blocks on the human in
  the desktop UI. MCP cannot respond to the queue.
- **Capability calls without `origin` are still gated.** Omitting `origin` does
  not skip approval: a call authenticated by a capability token is gated under
  the synthetic origin `ipc:capability` for `sign_transaction`,
  `send_transaction`, `replace_transaction`, `send_token` and
  `sign_multisig_psbt` (`x402_pay` is always gated as `x402:<host>`). MCP also
  forces `origin=mcp:<mode>`, so agents always see a real MCP origin.
- **Origin is server-controlled.** `origin` is forced to `mcp:<mode>` for
  approval-gated methods; caller-supplied `origin` is ignored. This makes
  approvals show a real MCP origin in the desktop prompt and digest.
- **Capabilities.** Protected methods require both an unlocked vault and a
  valid `params.__capability` token (32 random bytes as 64 hex chars, bound
  to an auth level, constant-time compared, capped at 8 live tokens, revoked
  on lock/auto-lock). Each token also carries an explicit method allow-list;
  `verify_for_method` rejects a token used for a method outside its scope as
  invalid (`-32002`). The token loaded from the capability file is held in
  memory, never printed, and redacted from every tool result.
- **Capability file hygiene.** Mode `0600` mandatory, owned by the current
  user, symlinks refused (`O_NOFOLLOW`), 4 KiB cap, parent dir should be
  `0700` (the desktop writer sets this). Revoke by locking the vault, using
  `revoke_agent_capability`, or deleting the file. Legacy bare-token files
  only grant the safe read-only default set; the MCP-side `methods` array can
  narrow or widen only what MCP will forward — the vault token scope still
  applies (desktop-granted agent tokens are read-only scoped to the three
  balance/history methods).
- **Beta gate (mainnet).** After auth succeeds, any call whose `params.network`
  resolves to a mainnet network is refused with `-32001` and
  `data.beta_gate = "mainnet_locked"` until
  `beta_gate_set {acknowledged: true}` (`vault.set_beta_gate`) has been
  persisted. Agents see this as `vault error -32001: <notice> (data:
  {"beta_gate":"mainnet_locked"})`. Testnet/regtest networks and calls without
  a `network` pass through. Query `beta_gate_get` first.
- **Locked vault.** Protected calls return `-32002` (`data.capability` =
  `missing` / `invalid`) while locked or without a token; unlock in the
  desktop app and grant/refresh the capability.
- **No arbitrary command execution.** The only process-spawning tool is
  `dev_launch` in dev mode, with a fixed launch command shape and isolated
  data dir.
- **Local-only transport.** Loopback TCP or unix socket with the one-time
  token handshake; logs only on stderr; nothing is exposed on the network.

## Error mapping

Vault JSON-RPC errors are flattened into `isError` tool results:

| Vault code | MCP tool text / meaning |
| --- | --- |
| `-32001` | Mainnet beta gate locked (`data.beta_gate`), approval denied (`User denied: ...`), or other vault error message with `data` appended. |
| `-32002` | `wallet is locked or the capability is invalid — unlock in the desktop app and grant a capability` (+ `capability: missing/invalid`). Also used by the dispatch guard for unlisted methods (`denied`). |
| `-32003` | `approval timed out or was denied by the user` (+ `type: approval_timeout`, `reason: timeout/cancelled`). |
| `-32601` | `method not available`. |
| other | `vault error <code>: <message> (data: ...)`. |

## Raw vault IPC API reference (`AUTH_TABLE`)

43 methods; the dispatch guard is **default-deny** (anything absent returns
`-32002`). `Open` needs no unlock or capability token. `Protected` requires
`AuthRule::Requires(BiometricUnlocked)`: the vault must be unlocked and
`params.__capability` must carry a valid token at that level
(`PasswordUnlocked`/`BiometricUnlocked` satisfy it) **and** the called method
must be in the token's method allow-list (H-9, `verify_for_method`; an
out-of-scope method fails as `-32002` `capability: invalid`). For value-moving handlers
(`sign_transaction`, `send_transaction`, `replace_transaction`, `send_token`,
`sign_multisig_psbt`) and the sensitive admin mutations (`set_beta_gate`,
`set_plugin_enabled`, `set_tor_enabled`, `broadcast_transaction`,
`address_book_add`, `address_book_remove`), approval is mandatory whenever
`origin` is present OR the call is capability-authenticated; a capability-token
call with no `origin` blocks under the synthetic origin `ipc:capability`
instead of skipping the prompt. `vault.create_account` uses the same origin
rule. The beta gate check runs after auth on every method with a
`params.network` that resolves to a mainnet `NetworkSpec`.

| # | Method | Auth | Params | Returns / notes | MCP tools |
| --- | --- | --- | --- | --- | --- |
| 1 | `vault.add_watch_only_account` | Protected | `{network, address, label?}` | Account JSON | `vault_call` |
| 2 | `vault.address_book_add` | Protected | `{network, address, name}` | `{id, network, address, name, created_at}`. Validates network + address through the routed plugin; `name` trimmed 1..=64 chars; dedupes on same network+address by updating `name` (keeps deterministic 16-hex SHA-256 `id` + `created_at`). Persists in encrypted `store.enc` `address_book` section. `-32602` bad network/address/name. **Approval-gated** (explicit `origin` or capability auth) before mutation; beta gate checked on the trimmed network first. | `vault_call` |
| 3 | `vault.address_book_list` | Protected | `{}` | `{entries: [{id, network, address, name, created_at}]}` sorted by name, from encrypted `store.enc`. Requires unlocked vault + capability token. | `vault_call` |
| 4 | `vault.address_book_remove` | Protected | `{id}` | `{success: true, id}`; unknown id `-32602`. **Approval-gated** (explicit `origin` or capability auth). | `vault_call` |
| 5 | `vault.broadcast_transaction` | Protected | `{network, signed_tx_hex}` (`signed_tx` alias accepted); optional pending metadata `{from? (or address/owner), amount?, asset? (or token), kind? (native\|token\|multisig\|replace)}` | `{txid}`. **Approval-gated** (explicit `origin` or capability auth) with tx hash/size/hex summary. Records a best-effort pending entry in encrypted `store.enc` `pending_txs` (owner address/amount/kind only when supplied; a stored multisig owner address tags `multisig`). Covers the multisig finalize → broadcast flow. | `broadcast_transaction`, `vault_broadcast_transaction`, `vault_call` |
| 6 | `vault.build_multisig_spend` | Protected | `{network, multisig_address, to, amount (sats u64 or integer string), fee (sats u64 or integer string)}` | `{psbt_hex}`. Unknown/non-multisig address `-32602`. | `vault_call` |
| 7 | `vault.clear_staged` | Open | `{}` | `{success: true}` | `vault_clear_staged`, `vault_call` |
| 8 | `vault.create_account` | Protected | `{network, index (u32), origin?, ...}` | Account JSON. Approval-gated whenever `origin` is present OR the call is capability-authenticated (`ipc:capability`). | `create_account`, `vault_create_account`, `vault_call` |
| 9 | `vault.create_multisig` | Protected | `{network, m, pubkeys: [hex 33-byte compressed keys], label?}` | `{spec: MultisigSpec, account: Account}`; stores a watch-only account with `multisig` metadata (`m`, `n`, hex `pubkeys`, hex `witness_script`). | `vault_call` |
| 10 | `vault.estimate_fee` | Open | `{network}` | Plugin fee estimate JSON (handler reads only `network`) | `estimate_fee`, `vault_estimate_fee`, `vault_call` |
| 11 | `vault.eth_call` | Open | `{network, to, data?}` | `{result}` | `eth_call`, `vault_call` |
| 12 | `vault.export_seed` | Protected | `{}` | `{mnemonic, seed_hex}`; requires unlock + capability token AND explicit human approval through the approval queue (unconditional, purpose "Export recovery seed phrase") — **blocked through MCP in all modes** | none (denied) |
| 13 | `vault.finalize_multisig_psbt` | Open | `{network, psbt_hex}` | `{tx_hex}` ready for `vault.broadcast_transaction` (pure, no seed). | `vault_call` |
| 14 | `vault.get_balance` | Protected | `{network, address}` | Balance JSON | `get_balance`, `vault_get_balance`, `vault_call` |
| 15 | `vault.get_beta_gate` | Open | `{}` | `{mainnet_acknowledged, notice}` | `beta_gate_get`, `vault_call` |
| 16 | `vault.get_fiat_prices` | Open | `{force?: bool}` | `{enabled: bool, currency: string, fetched_at: number, source: string, stale: bool, prices: {btc_usd?, ltc_usd?, eth_usd?, xmr_usd?}}`. Public CoinGecko simple-price cache (USD); 5-minute TTL (`PRICE_TTL_SECONDS = 300`), fetched on demand only when fiat display is enabled and the cache is stale or `force` is true. Requests use the `socks5h://…` Tor proxy when Tor is enabled (direct otherwise). Fetch/store errors are non-fatal (cached snapshot with `stale: true`, or empty prices). Non-bool `force` → `-32602`. | `vault_call` |
| 17 | `vault.get_fiat_settings` | Open | `{}` | `{enabled: bool, currency: string}` — persisted opt-in fiat-display preference from the encrypted `store.enc` `fiat` section (default `{enabled: false, currency: "usd"}`). | `vault_call` |
| 18 | `vault.get_tor_status` | Open | `{}` | `{enabled: bool, wired: bool, proxy: string\|null, daemon_running: bool, last_error?: string}`. `enabled` is the persisted preference; `wired` is true because this build routes built-in plugin HTTP through the SOCKS5 proxy; `proxy` is `socks5h://127.0.0.1:<port>` while enabled; `daemon_running` is a live loopback probe of the SOCKS port (false when no Tor daemon is listening); `last_error` explains a missing `arti`/failed start. | `vault_call` |
| 19 | `vault.get_transaction_history` | Protected | `{network, address, limit?}` (default 10) | `{transactions: [{txid, from, to, amount, blockHeight, timestamp, status}]}` | `get_history`, `vault_get_transaction_history`, `vault_call` |
| 20 | `vault.initialize` | Open | `{passphrase, seed_phrase?}` | `{success, initialized, master_key, mnemonic?}`; does **not** unlock. `passphrase` must be at least 8 characters (`-32602 passphrase too short`). | `vault_initialize`, `vault_call` |
| 21 | `vault.ledger_import_evm_account` | Protected | `{path? (default m/44'/60'/0'/0/0), display? (default false), label?, network? (default sepolia, any EVM network)}` | Account JSON with `hardware` metadata (`hw:ledger:<address>`, `kind/path/pubkey`). Default network is testnet Sepolia; `ensure_testnet_ok` and the beta gate apply (`-32000`/`-32001` when refused). Duplicate `-32602 account already exists`; device errors `-32000`; invalid path `-32602`. **Device signing not implemented yet.** | `vault_call` |
| 22 | `vault.ledger_status` | Open | `{}` | `{available: bool, kind: "ledger"}` | `vault_call` |
| 23 | `vault.list_labels` | Protected | `{}` | `{labels: {account_id: label}}` from encrypted `store.enc` `labels` section. Requires unlocked vault + capability token. | `vault_call` |
| 24 | `vault.list_pending_transactions` | Protected | `{}` | `{entries: [{txid, network, address, kind, amount?, asset?, created_at, status, last_checked}]}` newest first, from encrypted `store.enc` `pending_txs` section. Each `pending` entry is reconciled against the routed plugin's `get_transaction_history(network, address)`: matching txid `Confirmed` (≥1 confirmation) → `confirmed`, `Failed` → `dropped`; reconcile errors are non-fatal (entry stays `pending` with `last_checked`). Entries older than 7 days are pruned. | `vault_call` |
| 25 | `vault.list_plugins` | Open | `{}` | `{plugins: [{id, name, plugin_version, fpi_version, external, signature, capabilities, builds_transactions, networks}], disabled_external: [...]}` | `list_plugins`, `vault_call` |
| 26 | `vault.remove_pending_transaction` | Protected | `{txid}` | `{success: true, txid}`; dismisses the tracked entry; unknown txid `-32602`. | `vault_call` |
| 27 | `vault.replace_transaction` | Protected | `{network, tx_hex, fee_rate?, account_index?, broadcast?, from?, origin?}` | `{replacement_tx_hex, broadcasted, txid?, network}`. Approval-gated with `origin` or capability auth (`ipc:capability`). With `broadcast: true`, records a pending `replace` entry. | `vault_call` |
| 28 | `vault.send_token` | Protected | `{network, token, from, to, amount (integer string), account_index?, origin?}` | `{txid, raw_tx_hex, network}`. Approval-gated with `origin` or capability auth (`ipc:capability`). Records a pending `token` entry (`address=from`, `amount`, `asset=token`). | `send_token`, `vault_call` |
| 29 | `vault.send_transaction` | Protected | `{network, from, to, amount (integer string >0), fee_level?, fee_rate?, account_index?, origin?}` | `{txid, raw_tx_hex, network}`. Approval-gated with `origin` or capability auth (`ipc:capability`); summary includes fee tier/rate and `account_index`. Records a pending `native` entry. | `send_transaction`, `vault_send_transaction`, `vault_call` |
| 30 | `vault.set_account_label` | Protected | `{account_id, label}` | `{account_id, label}` — trimmed, max 64 chars, empty clears (removes the entry); persists in encrypted `store.enc` `labels` section. `-32602` bad params/over-long label. | `vault_call` |
| 31 | `vault.set_beta_gate` | Protected | `{acknowledged: bool}` | `{mainnet_acknowledged, notice}`; persists `<data_dir>/beta-gate.json`. **Approval-gated** (explicit `origin` or capability auth) before mutating. | `beta_gate_set`, `vault_call` |
| 32 | `vault.set_fiat_enabled` | Protected | `{enabled: bool}` | `{enabled, currency}`; persists the opt-in preference in the encrypted `store.enc` `fiat` section (default off). Non-bool → `-32602`; persistence failure → `-32000`. | `vault_call` |
| 33 | `vault.set_plugin_enabled` | Protected | `{id, enabled}` | `{id, enabled, effective: "next_start"}`. **Approval-gated** (explicit `origin` or capability auth); unknown external plugin `-32602` before approval. | `vault_call` |
| 34 | `vault.set_tor_enabled` | Protected | `{enabled: bool}` | Persists `<data_dir>/tor.json` (`{"enabled": bool}`, atomic 0600), applies/clears the `socks5h://…` proxy on every registered plugin's reqwest client (and plugins registered later), best-effort starts/stops the managed `tor-daemon` (`arti`), returns the same status shape as `vault.get_tor_status`. **Approval-gated** (explicit `origin` or capability auth). Non-bool → `-32602`; persistence failure → `-32000`. | `vault_call` |
| 35 | `vault.sign_multisig_psbt` | Protected | `{network, psbt_hex, account_index?, origin?}` | `{psbt_hex}`. Partially signs with the `LocalSigner` key at `account_index` (default 0). Approval-gated with `origin` or capability auth (`ipc:capability`). | `vault_call` |
| 36 | `vault.sign_transaction` | Protected | `{network, tx_hex, key_id, account_index?, from?, origin?}` | `{signed_tx_hex}`. Approval-gated with `origin` or capability auth (`ipc:capability`). The prompt summary includes the raw tx hex, SHA-256, byte count, network, `account_index`, `from` (or derived-from note) and a plain-text risk explanation. `account_index` > `u32::MAX` is rejected (`-32602`); EVM `from` must match derivation. | `sign_transaction`, `vault_sign_transaction`, `vault_call` |
| 37 | `vault.stage_mnemonic` | Open | `{}` | `{mnemonic}` (24-word BIP-39, staged in Rust memory) | `vault_stage_mnemonic`, `vault_call` |
| 38 | `vault.status` | Open | `{}` | While locked: `{initialized, version, locked: true}` only — no accounts/addresses/labels/watch-only metadata. While unlocked: `{initialized, version, locked: false, status, plugin_ids, networks, accounts, testnet_only}`. | `vault_status`, `list_accounts`, `list_networks`, `vault_call` |
| 39 | `vault.token_balance` | Protected | `{network, token, owner}` | `{balance}` (raw base-unit decimal string) | `token_balance`, `vault_call` |
| 40 | `vault.token_metadata` | Open | `{network, token}` | Token metadata JSON | `token_metadata`, `vault_call` |
| 41 | `vault.unlock` | Open | `{passphrase}` | `{unlocked: true, capability}` — token is stored and redacted by MCP. Empty passphrase is rejected for wallets initialized with one; after 3 failed attempts the vault backs off 1s doubling to a 30s cap (`-32000 Too many attempts, retry in Ns`), reset on success. | `vault_unlock`, `vault_call` |
| 42 | `vault.validate_address` | Open | `{network, address}` | `{valid}` | `vault_validate_address`, `vault_call` |
| 43 | `vault.x402_pay` | Protected | `{url, method? (GET\|POST), body?, headers?, network? (base-sepolia\|eip155:84532\|base\|eip155:8453)}` | `{status, body, paid, url, payment?, settlement_header?}`. **Always** approval-gated (`x402:<host>` origin); the prompt summary shows a human-readable amount (`0.01 USDC`), atomic amount and provenance (challenge host + resource URL). **HTTPS only** (HTTP loopback only when `GULLBUR_X402_ALLOW_LOOPBACK=1` in debug/test builds); rejects hosts resolving to loopback/private/link-local/multicast IPs; redirects are never followed (3xx returned as `paid:false`). | `x402_pay`, `vault_call` |

Auth split: **16 Open** (`clear_staged`, `estimate_fee`,
`eth_call`, `finalize_multisig_psbt`, `get_beta_gate`, `get_fiat_prices`,
`get_fiat_settings`, `get_tor_status`, `initialize`, `ledger_status`,
`list_plugins`, `stage_mnemonic`, `status`, `token_metadata`,
`unlock`, `validate_address`) and **27 Protected** (`add_watch_only_account`,
`address_book_add`, `address_book_list`, `address_book_remove`,
`broadcast_transaction`, `build_multisig_spend`, `create_account`,
`create_multisig`, `export_seed`, `get_balance`, `get_transaction_history`,
`ledger_import_evm_account`, `list_labels`, `list_pending_transactions`,
`remove_pending_transaction`, `replace_transaction`, `send_token`,
`send_transaction`, `set_account_label`, `set_beta_gate`, `set_fiat_enabled`,
`set_plugin_enabled`, `set_tor_enabled`, `sign_multisig_psbt`,
`sign_transaction`, `token_balance`, `x402_pay`).
