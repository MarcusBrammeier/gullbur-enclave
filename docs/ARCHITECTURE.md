# Architecture

Gullbúr Enclave separates the **vault engine** (keys, signing, authorization,
approvals, encrypted storage, IPC) from **chain plugins** (chain-specific
transaction construction, parsing, and RPC). All four chain families — BTC,
LTC, EVM, and XMR — implement the same `WalletPlugin` trait, and out-of-tree
plugins run as isolated stdio subprocesses.

<p align="center">
  <img src="assets/enclave-architecture.png" alt="Gullbúr Enclave trust boundary architecture" width="100%" />
</p>

## Workspace crates (34 crates)

| Crate | Purpose |
|---|---|
| `apps/desktop` + `src-tauri` | Svelte 5 / SvelteKit UI and Tauri v2 shell (`dev-mcp` optional, no DevTools in release) |
| `vault-core` | Headless vault engine — `PluginHost`, IPC lifecycle, auth/dispatch, approvals, beta gate, Tor controller, fiat service, `external_sign`, migration |
| `wallet-plugin` | `WalletPlugin` trait, capability model, proxy normalization, shared types |
| `plugin-manifest` / `plugin-remote` | `plugin.toml` validation & isolated `fpi-jsonrpc-1` external binary runner (re-hashed on every spawn, `env_clear`) |
| `plugins/{btc,ltc,evm,xmr}` | Built-in chain plugins implementing `WalletPlugin` |
| `utxo-core` | Shared BTC/LTC UTXO stack — Esplora client, coin selection, PSBT/RBF/fee-bump (`ChainConfig`-parameterised) |
| `crypto-core` | Key derivation, pure-Rust Monero BP+/CLSAG/stealth primitives, `SignerHandle` (`NonceTable`-bounded single-use nonces) |
| `crypto-isolation` / `crypto-wasm` | AES-256-GCM IPC isolation crypto with AAD & zeroization (native + WASM) |
| `bip` / `bitcoin` | In-house `gullbur-bip` (BIP-39/BIP-32/Base58Check) and `gullbur-bitcoin` (Bech32, BIP-143, PSBT, RFC-6979 low-S) |
| `keystore-core` | Argon2id `GBKF` v3 header-AAD envelopes + `hard_link` atomic device-key providers |
| `ipc-core` / `ipc-protocol` | Encrypted JSON-RPC 2.0 server (WS Origin allowlist + UID-scoped Unix socket, `plaintext-dev` gated) |
| `auth-core` | Fail-closed auth state machine (`UnavailableEngine`), monotonic auto-lock, unlock backoff, Ed25519 `SessionKeyModule` |
| `vault-approval` | Canonical SHA-256 digest-bound approval queue (120 s timeout, post-approval auth re-check) |
| `vault-capability` | Method-scoped per-call capability tokens (`issue_scoped`, `verify_for_method`, 12 h TTL) |
| `vault-store` | Single encrypted non-seed store (`GBAF` v2 header AAD, gap-checked migrations, `flock` atomic writes) |
| `vault-trust` | Typed trust facts between engine and UI trust surfaces |
| `session-policy` | ERC-7715 session-key policy types |
| `ledger` | Ledger HID/APDU packet layer (5 s timeout), BTC Base58Check xpub, ETH `keccak256`-verified address import (`docs/LEDGER.md`) |
| `x402` | In-house HTTP 402 payments (v2 + v1 reader), EIP-3009/EIP-712, SSRF DNS pinning, `eth_call` pre-settle simulation |
| `lws-server` | Self-hosted Monero light-wallet-server (`gullbur-lws`, view-key verification, Tor daemon proxy, rate limits) |
| `xmr-host` | Optional hash-verified `monero-wallet-rpc` helper (not used by the plugin's native send path) |
| `mcp-server` | Local stdio MCP server (`gullbur-mcp`, 32 vault tools + 3 dev tools, `O_NOFOLLOW` scoped grants) |
| `tauri-mcp` | Optional dev-only Tauri automation plugin (`dev-mcp` feature, off by default) |
| `extension-relay` | Browser extension native messaging relay (fail-closed `--allowed-ids`, `argv` origin, AES-GCM `session_key`) |
| `tor-daemon` | Managed `arti` Tor `socks5h://` lifecycle (`SIGTERM` graceful stop, live loopback probe) |
| `update-checker` | GitHub release checker with Ed25519 metadata signature verification & SemVer 2.0 prerelease order |
| `homedir` / `fuzz` | Safe home directory resolution and 8 `cargo-fuzz` harnesses |

## Chain capability & security matrix

<p align="center">
  <img src="assets/chain-matrix.png" alt="Gullbúr Enclave 4-chain capability and security matrix" width="100%" />
</p>

## IPC & authorization surface

- **43-method `AUTH_TABLE`** (`crates/vault-core/src/ipc_handlers/auth.rs`) — single default-deny source of truth:
  - **16 `AuthRule::Open`:** `clear_staged`, `estimate_fee`, `eth_call`, `finalize_multisig_psbt`, `get_beta_gate`, `get_fiat_prices`, `get_fiat_settings`, `get_tor_status`, `initialize`, `ledger_status`, `list_plugins`, `stage_mnemonic`, `status`, `token_metadata`, `unlock`, `validate_address`.
  - **27 `AuthRule::Requires(BiometricUnlocked)`:** `add_watch_only_account`, `address_book_add`, `address_book_list`, `address_book_remove`, `broadcast_transaction`, `build_multisig_spend`, `create_account`, `create_multisig`, `export_seed`, `get_balance`, `get_transaction_history`, `ledger_import_evm_account`, `list_labels`, `list_pending_transactions`, `remove_pending_transaction`, `replace_transaction`, `send_token`, `send_transaction`, `set_account_label`, `set_beta_gate`, `set_fiat_enabled`, `set_plugin_enabled`, `set_tor_enabled`, `sign_multisig_psbt`, `sign_transaction`, `token_balance`, `x402_pay`.
- Locked `vault.status` strips account/label/watch-only metadata and reports `{initialized, version, locked}` (honestly reflecting on-disk keystore presence after daemon restart).
- Authorized capability-bearing RPC calls refresh the 30 s inactivity auto-lock timer (`auth.touch()`).
- Sensitive mutations (`set_beta_gate`, `set_plugin_enabled`, `set_tor_enabled`, `broadcast_transaction`, `address_book_add`, `address_book_remove`, `create_account`, `export_seed`, `x402_pay`, and all send/sign/replace/multisig-sign calls) require human approval through `vault-approval`.
- See [`docs/AGENT-API.md`](AGENT-API.md) for full request/response schemas and [`docs/NETWORKS.md`](NETWORKS.md) for endpoints and overrides.