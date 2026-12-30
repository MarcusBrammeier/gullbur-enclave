# Architecture

Gullbúr Enclave separates the **vault engine** (keys, signing, approval, IPC)
from **chain plugins** (chain-specific construction, parsing and RPC). Every
chain — BTC, LTC, EVM, XMR — implements the same `WalletPlugin` trait, and
out-of-tree plugins can run as separate processes.

## Workspace crates

| Crate | Purpose |
|---|---|
| `apps/desktop` + `src-tauri` | SvelteKit UI and the Tauri v2 shell |
| `vault-core` | headless vault engine — plugin host, crypto orchestrator, IPC lifecycle, IPC handlers, approval, beta gate, Tor proxy controller, external sign bridge, legacy migration |
| `wallet-plugin` | `WalletPlugin` trait, capability model and shared data types |
| `plugin-manifest` | FPI `plugin.toml` loading and validation |
| `plugin-remote` | out-of-tree binary plugins over stdio (`fpi-jsonrpc-1`) |
| `plugins/btc`, `plugins/ltc`, `plugins/evm`, `plugins/xmr` | chain plugins |
| `crypto-core` | BIP-32/44 derivation, Monero tx/CLSAG/BP+ primitives, `SignerHandle` |
| `ledger` | Ledger hardware-wallet packet layer: Linux hidraw transport, HID/APDU framing, BTC/Ethereum app commands, mock transport (`docs/LEDGER.md`) |
| `crypto-isolation` / `crypto-wasm` | minimal AES-256-GCM isolation crypto and its WASM build |
| `keystore-core` | Argon2id disk encryption envelopes + device-key provider |
| `ipc-core` / `ipc-protocol` | JSON-RPC 2.0 server (WebSocket + unix socket, token auth) and message types |
| `auth-core` | auth state machine: unlock levels, status, session/auto-lock |
| `vault-approval` | approval queue and digest rule for consent-gated operations |
| `vault-store` | one encrypted non-seed store with transactional migrations |
| `vault-trust` | typed trust facts between engine and UI trust surfaces |
| `vault-capability` | per-call capability tokens (mint/verify/revoke), method-scoped (H-9) |
| `session-policy` | ERC-7715 session-key policy data types |
| `xmr-host` | Monero binary downloader / `monero-wallet-rpc` helper (not used by the plugin's send path) |
| `bitcoin` | in-house Bitcoin primitives (`gullbur-bitcoin`), replacing `rust-bitcoin` |
| `x402` | in-house x402 HTTP 402 payments (v2 + v1 reader) |
| `mcp-server` | local MCP server (`gullbur-mcp`) for dev and agent modes |
| `tauri-mcp` | optional dev-only Tauri MCP automation plugin (desktop `dev-mcp` feature, off by default; no tauri devtools in release) |
| `lws-server` | self-hosted Monero light-wallet-server (`gullbur-lws`) |
| `extension-relay` | EIP-6963 browser-extension native messaging relay |
| `tor-daemon` | managed Tor SOCKS5 daemon lifecycle |
| `update-checker` | GitHub release update check with Ed25519-signed metadata |
| `fuzz` | cargo-fuzz targets |

## Layers

```
┌──────────────────────────────────────────────────────────────┐
│ apps/desktop (SvelteKit + Tauri v2)                          │
├──────────────────────────────────────────────────────────────┤
│ vault-core                                                   │
│   lifecycle · PluginHost · IPC handlers/dispatch/auth        │
│   approval · beta gate · external_sign · migrate             │
├──────────────────────────────────────────────────────────────┤
│ plugins/ (wallet-plugin trait)                               │
│   btc · ltc · evm · xmr        plugin-remote / manifest      │
│   (fpi-jsonrpc-1 external binary plugins)                    │
├──────────────────────────────────────────────────────────────┤
│ crypto-core · keystore-core · ipc-core · ipc-protocol ·      │
│ auth-core                                                    │
├──────────────────────────────────────────────────────────────┤
│ micro-crates: vault-approval · vault-store · vault-trust ·   │
│ vault-capability · session-policy · xmr-host                 │
└──────────────────────────────────────────────────────────────┘
Sidecars: lws-server · mcp-server · extension-relay ·
          tor-daemon · x402 · update-checker
```

## IPC

- **43-method `AUTH_TABLE`** (`crates/vault-core/src/ipc_handlers/auth.rs`),
  the single authorization source. 16 entries are `AuthRule::Open`
  (`clear_staged`, `estimate_fee`, `eth_call`,
  `finalize_multisig_psbt`, `get_beta_gate`, `get_fiat_prices`,
  `get_fiat_settings`, `get_tor_status`, `initialize`, `ledger_status`,
  `list_plugins`, `stage_mnemonic`, `status`, `token_metadata`,
  `unlock`, `validate_address`); the other 27 require `BiometricUnlocked`
  (`add_watch_only_account`, `address_book_add`, `address_book_list`,
  `address_book_remove`, `broadcast_transaction`, `build_multisig_spend`,
  `create_account`, `create_multisig`, `export_seed`, `get_balance`,
  `get_transaction_history`, `ledger_import_evm_account`, `list_labels`,
  `list_pending_transactions`, `remove_pending_transaction`,
  `replace_transaction`, `send_token`, `send_transaction`,
  `set_account_label`, `set_beta_gate`, `set_fiat_enabled`,
  `set_plugin_enabled`, `set_tor_enabled`, `sign_multisig_psbt`,
  `sign_transaction`, `token_balance`, `x402_pay`). The
  dispatch guard is **default-deny**: a method absent from the table is
  refused with `-32002`. `vault.status` while locked returns only
  `{initialized, version, locked}`; account/label/watch-only metadata is
  stripped until unlock, and both `vault.list_labels` and
  `vault.address_book_list` require unlock + capability. Sensitive mutations
  (`set_beta_gate`, `set_plugin_enabled`, `set_tor_enabled`,
  `broadcast_transaction`, `address_book_add`, `address_book_remove`) queue
  `approval::request_and_wait` before mutating when `origin` is present or the
  call is capability-authenticated; auto-lock cancels pending approvals.
- **Phase-1A security blockers.** Production `VaultState` uses deny-by-default
  `UnavailableEngine` / `UnavailableFido2Authenticator` (no mock auth in
  production; unsupported/failed biometric or FIDO2 fails closed with no
  `SoftwareAuth` fallback). The unauthenticated `http_bridge` / `VaultBridgeImpl`
  public API is deleted and `get_seed_phrase` is removed from the Tauri command
  surface. The Tauri shell restores the shared vault in place on cold start and
  launches the WS IPC server on that same `Vault` (no split-brain vault swap);
  imported keystores are loaded through `try_restore` honoring
  `encrypted_seed`, and replacing the active vault restarts the IPC server.
  `TMPDIR` is passed explicitly to the IPC server (no `unsafe set_var`), the
  isolation-key hex is never logged and `__get_isolation_key` is not registered.
- **Truthful Tor SOCKS5 proxy wiring.** `vault-core::tor::TorController`
  owns the persisted preference (`<data_dir>/tor.json`, atomic 0600
  `{"enabled": bool}`), applies/clears `socks5h://127.0.0.1:<port>` on every
  registered plugin's `reqwest` client (and on plugins registered later;
  built-in btc/ltc/evm/xmr HTTP traffic, including XMR daemon/LWS/decoy
  requests, is built per call from the configured proxy with remote DNS) and
  best-effort supervises `tor-daemon` (`arti`). `vault.get_tor_status`
  (Open) returns `{enabled, wired, proxy, daemon_running, last_error?}`:
  `wired` is true for this build, `proxy` is `socks5h://…` while enabled, and
  `daemon_running` is a live loopback probe of the SOCKS port (false when no
  daemon is listening — the status never claims protection that is not
  present). `vault.set_tor_enabled {enabled}` (BiometricUnlocked) persists
  the preference, reconfigures plugins and returns the same status. External
  binary plugins manage their own transport and keep the trait's no-op
  `set_socks5_proxy` default.
- **Opt-in fiat price display.** `vault-core::fiat::PriceService` keeps
  the opt-in preference in the encrypted `store.enc` `fiat` section
  (`{enabled, currency}`; default disabled) and the price snapshot in
  `price_cache` (`{fetched_at, source, prices: {bitcoin?, litecoin?,
  ethereum?, monero?}}`). When enabled, `vault.get_fiat_prices` (Open;
  `{force?}`) fetches the keyless CoinGecko simple-price endpoint
  (`ids=bitcoin,litecoin,ethereum,monero&vs_currencies=usd`), caches it for
  300 s, and returns `{enabled, currency, fetched_at, source, stale, prices:
  {btc_usd?, ltc_usd?, eth_usd?, xmr_usd?}}`. The reqwest client is built
  with the `socks5h://127.0.0.1:<port>` Tor proxy when Tor is enabled (direct
  otherwise); fetch/store errors are non-fatal (stale cache or empty prices).
  `vault.get_fiat_settings` (Open) returns `{enabled, currency}`;
  `vault.set_fiat_enabled {enabled}` (BiometricUnlocked) persists the
  preference. The fetcher and clock are injectable for network-free tests.
  Desktop: Settings → General has the opt-in switch with source/age/stale
  provenance; Home shows `≈ $` portfolio and per-chain totals with
  `CoinGecko · N min ago` only while enabled; the Account overview and the
  Send amount step (native sends) show the same `≈ $` line, and everything
  hides when disabled/unavailable. No charts.
- **Ledger hardware accounts (L2).** `vault.ledger_status` (Open) probes device
  presence (`{available, kind: "ledger"}`); `vault.ledger_import_evm_account`
  (`BiometricUnlocked`) reads the Ethereum address/public key through the
  Ledger Ethereum app (`GET_PUBLIC_KEY`) and stores an `hw:ledger:<address>`
  account with `Account.hardware` metadata (`kind/path/pubkey`), persisted and
  listed by `vault.status`. The default network is testnet `sepolia`, and
  `ensure_testnet_ok` plus the beta gate apply before the device is touched. A
  `LedgerManager` transport factory is injectable
  via `register_vault_handlers_with_ledger` for mock-device tests. Device
  signing is **not implemented yet** — send/sign/build/replace/token/multisig
  paths reject hardware addresses with `-32000 hardware-account signing is not
  implemented yet`. See `docs/LEDGER.md`.
- **BTC multisig.** `vault.create_multisig {network, m, pubkeys, label?}`
  validates a P2WSH m-of-n descriptor through the routed plugin, stores it as
  a watch-only account carrying `multisig` metadata (`m`, `n`, hex `pubkeys`,
  hex `witness_script`) and returns `{spec, account}`;
  `vault.build_multisig_spend {network, multisig_address, to, amount, fee}`
  recovers the descriptor from the stored address (`-32602` unknown) and
  returns `{psbt_hex}`; `vault.sign_multisig_psbt {network, psbt_hex,
  account_index?}` partially signs with a `LocalSigner` key index and is
  approval-gated whenever `origin` is present or the call is authenticated by
  a capability token (`ipc:capability`); and
  `vault.finalize_multisig_psbt {network, psbt_hex}` is a pure Open
  transformation returning `{tx_hex}` for `vault.broadcast_transaction`.
  Create/build/sign require `BiometricUnlocked`; `vault.status` lists the
  stored multisig account with its metadata.
- **Pending-transaction tracking.** Every successful broadcast records a
  best-effort entry (failure is logged and never fails the broadcast) in the
  encrypted `store.enc` `pending_txs` section: `{txid, network, address,
  kind: native|token|multisig|replace, amount?, asset?, created_at, status
  (pending|confirmed|dropped), last_checked}`. Covered paths:
  `vault.broadcast_transaction` (including multisig finalize → broadcast;
  optional `from`/`address`, `amount`, `asset`/`token`, `kind` metadata),
  `vault.send_transaction`, `vault.send_token`, and
  `vault.replace_transaction` with `broadcast: true`.
  `vault.list_pending_transactions` (BiometricUnlocked, mirrors
  `vault.get_transaction_history`) reconciles each `pending` entry against the
  routed plugin's `get_transaction_history(network, address)` (matching txid
  with ≥1 confirmation → `confirmed`, `Failed` → `dropped`; per-entry errors
  are non-fatal and stamp `last_checked`), prunes entries older than 7 days,
  persists changes, and returns `{entries: [...]}` newest first.
  `vault.remove_pending_transaction {txid}` (BiometricUnlocked; unknown txid
  `-32602`) dismisses an entry.
- **Tokens and contract calls.** `vault.token_metadata {network, token}` and
  `vault.eth_call {network, to, data?}` are read-only and Open;
  `vault.token_balance {network, token, owner}` returns the raw base-unit
  balance as a decimal string; `vault.send_token {network, token, from, to,
  amount, origin?, account_index?}` builds an EIP-1559 `transfer(address,
  uint256)` call to the token contract (value 0), signs it through the normal
  signer path and broadcasts it, with the same approval/digest gate as
  `vault.send_transaction`. Plugin-evm reads ERC-20 metadata/balances via
  `eth_call` with in-crate ABI helpers; other plugins inherit the
  `Unsupported` defaults.
- **Per-call capability tokens (method-scoped, H-9).** A protected call must
  carry `params.__capability`; tokens are 32 random bytes as 64 hex chars, bound
  to an auth level **and** an explicit method allow-list, constant-time
  compared, capped at 8 live tokens, and revoked when the vault locks or
  auto-locks. The dispatch guard verifies the called method with
  `verify_for_method`, so a token minted for one workflow cannot be replayed
  against an unrelated protected method (out-of-scope fails closed as `-32002`
  `capability: invalid`). Legacy `issue()`/`issue_with_ttl()` default to
  `DEFAULT_SESSION_METHODS` (the protected methods the interactive session
  calls); narrower grants use `issue_scoped`/`issue_scoped_with_ttl`; agent
  grants are read-only scoped (`get_balance`/`get_transaction_history`/
  `token_balance`).
- **Beta gate.** After auth succeeds, a call whose `params.network` resolves
  across all plugins to a mainnet `NetworkSpec` is refused with `-32001`
  until `vault.set_beta_gate {"acknowledged": true}` has been persisted.
- **Approval queue.** State-changing handlers call the single
  `request_and_wait` path: digest = lowercase hex SHA-256 of the canonical
  `{method, params}`, hard **120 s** timeout, denied → error, timeout/cancel →
  typed `approval_timeout`. Every approval-gated operation uses this path.
  Value-moving handlers (`sign_transaction`, `send_transaction`,
  `replace_transaction`, `send_token`, `sign_multisig_psbt`) and sensitive
  admin mutations (`set_beta_gate`, `set_plugin_enabled`, `set_tor_enabled`,
  `broadcast_transaction`, `address_book_add`, `address_book_remove`) require
  approval whenever `origin` is present **or** the request is authenticated by a
  capability token: a capability-authenticated call that omits `origin` is
  gated under the synthetic origin `ipc:capability`, so dropping `origin`
  cannot skip user consent. `create_account` uses the same origin rule;
  `x402_pay` is always approval-gated (`x402:<host>`). Approval summaries carry
  the fee tier/rate, `account_index`, full raw-tx details/risk for
  `sign_transaction`, and a human-readable amount + provenance for x402.
  Auto-lock cancels pending approvals; the desktop `approval_respond` binds the
  answer to the displayed digest via `expected_digest`.
- **Transport.** JSON-RPC 2.0 over WebSocket; unix socket under a `0700`
  directory with `SO_PEERCRED` uid equality checks on Linux/Android, plus
  short-lived token files for clients (`gullbur-auth-*.token` discovery). The
  plaintext (unencrypted) server path is compile-gated behind the non-default
  `ipc-core` feature `plaintext-dev` (also available under
  `debug_assertions` for tests); release library builds refuse
  `with_encryption(false)`, and only the headless CLI enables
  `ipc-core/plaintext-dev`.

## SignerHandle boundary

Plugins never receive the seed. They receive `&dyn SignerHandle`
(`crates/crypto-core/src/signer_handle.rs`):

- `LocalSigner` wraps the seed in-process and zeroizes it on drop.
- Key paths: `KeyPath::bip84(coin_type, index)` (BTC/LTC),
  `KeyPath::bip44_evm(index)` (`m/44'/60'/0'/0/i`), `KeyPath::monero(index)`.
- Methods expose public keys, `sign` (secp256k1, returns r‖s + recovery),
  and Monero-specific `monero_keys`, `monero_view_key`, `monero_key_image`,
  `monero_clsag_sign`. Plugins verify returned signatures against the public
  key and reject a corrupt or lying signer.

## External plugins (`fpi-jsonrpc-1`)

- `plugin-remote` loads plugins from `~/.gullbur/plugins/*` (manifests with
  `sandbox = "binary"`), spawning the child lazily over stdio.
- **Pin and path hardening:** manifest validation rejects absolute, empty or
  `..` executable paths and requires a 64-hex SHA-256 pin; loading
  canonicalizes the plugin dir and executable, rejects escapes/symlinks and
  non-regular files, and compares the executable hash against the pin.
- **Timeouts:** `CALL_TIMEOUT` = **30 s** per socket read/write;
  `HOST_CALL_TIMEOUT` = **150 s** for a host-call handler await (exceeds the
  120 s approval window); max **8** host calls per request; response lines
  capped at 1 MiB.
- **Host-call channel:** `HostCallSlot` is late-bindable; an empty slot fails
  closed with `-32601`. `host.sign_request` is implemented in
  `vault-core/src/external_sign.rs` and is unconditionally approval-gated,
  showing the plugin id and manifest signature status; the plugin only gets
  finalised signed bytes.
- **Trust chain:** optional detached Ed25519 `plugin.toml.sig` over the raw
  manifest bytes, verified against `plugins/trusted-keys.txt`. Absent →
  `Unverified` (loads with warning); present but invalid or signed with an
  unknown key → load error (never downgraded).
- **Surface:** external plugins advertise balance, fee estimation, address
  validation, and broadcast only with `capabilities = ["broadcast"]`; never
  signing or account creation. Disabled plugin ids persist in
  `plugins/disabled.txt`; management IPC is `vault.list_plugins` (Open) and
  `vault.set_plugin_enabled` (protected).

## Capability matrix

`crates/vault-core/src/capabilities.rs` is the source of truth: 4 chain rows
(`btc`, `evm`, `ltc`, `xmr`) × 6 columns (`account_creation`,
`address_validation`, `balance`, `broadcast`, `fee_estimation`, `signing`).
All 24 cells are `Supported`; every cell names an evidence test, and the
UI-side copy of the matrix lives in `apps/desktop/src/lib/capabilities/matrix.json`.

## Monero stack

- Plugin-local scanner is the default (`XmrSyncMode::Local`): view secret
  stays in process; state persists device-key-encrypted to
  `~/.gullbur/xmr-scan-state.enc`.
- Opt-in `LightWallet` mode delegates to an LWS server; `lws-server` ships
  `gullbur-lws` (axum, loopback default `127.0.0.1:38084`, holds view keys).
- Transaction builder produces RCT type-6 with Bulletproofs+ ranges and CLSAG
  rings; decoys come from a gamma-distribution sampler mirroring Monero's
  `wallet2` picker; daemon endpoints have ordered failover.
- `monero-wallet-rpc` is not required for balance, history, fee estimation,
  building, signing or broadcast. The `xmr-host` binary downloader fails
  closed: every platform needs a non-empty SHA-256 pin (currently only
  `x86_64-linux` is pinned, so Android/macOS refuse to download until pins
  are filled), and a cached binary is re-hashed before reuse with a mismatch
  deleting the cache and erroring.

## Storage

- **Seed:** `keystore` (mode 0600, atomic write), sealed with Argon2id and a
  device key (OS keychain, with `keystore.key` file fallback). Sealed blobs use
  the `GBKF` v3 envelope, which binds the 14-byte header
  (`magic || version || m_cost || t_cost || p_cost`) into the AES-GCM AAD;
  legacy `GBKF` v2 (no header AAD) and pre-v2 HKDF blobs still open and are
  upgraded on re-seal/migration. Both
  `Vault::initialize` and the IPC `vault.initialize` handler persist the same
  sealed `{seed, mnemonic, passphrase_protected}` payload, so a wallet created
  over IPC survives a restart and restores/unlocks on the same data directory.
  New wallets require a passphrase of at least 8 characters (`-32602
  passphrase too short`); an empty passphrase is rejected on unlock when the
  wallet was initialized with one, and failed unlock attempts back off 1s
  doubling to a 30s cap after 3 failures (reset on success). `try_restore`
  keeps only the sealed blob resident while locked — plaintext seed/mnemonic
  are re-derived only on a verified unlock — and lock wipes both from memory
  (explicit lock and auto-lock). `vault.export_seed` is protected by unlock +
  capability and always queues a human approval request (`Export recovery
  seed phrase`). `export_current_keystore` accepts a plain filename only and
  writes 0600 atomically under `<data_dir>/exports/`.
- **Non-seed state:** `vault-store` — one `store.enc` (AES-256-GCM `GBAF` v2
  envelope binding the 17-byte header `magic || version || nonce` into the
  AAD; legacy `GBAF` v1 blobs still open and are transparently rewritten as v2
  on the next save) with `schema_version`, sections (`accounts`, `address_book`,
  `fiat`, `labels`, `pending_txs`, `price_cache`, `utxo_freeze`), a
  transactional migration runner, and refusal of future schema versions. The
  `labels` map and `address_book` array back the protected (unlocked)
  `vault.set_account_label` / `vault.list_labels` and
  `vault.address_book_add` / `vault.address_book_list` /
  `vault.address_book_remove`; the `pending_txs` array backs pending
  transaction tracking (`vault.list_pending_transactions` /
  `vault.remove_pending_transaction`); the `fiat` map stores the opt-in
  preference and `price_cache` stores the CoinGecko snapshot backing
  `vault.get_fiat_settings` / `vault.set_fiat_enabled` /
  `vault.get_fiat_prices`. All writes are atomic encrypted saves with no
  plaintext fallback.
- **Legacy migration:** `migrate.rs` copies a pre-rename dot-directory to
  `~/.gullbur` once via a temp sibling + rename, leaving the legacy dir
  untouched.

## Sidecars

- **x402** — types, headers, EIP-712/EIP-3009, verify/replay, payer, payee,
  facilitator, axum middleware; wired to `vault.x402_pay`. The handler enforces
  an egress policy: HTTPS only (HTTP only for loopback when
  `GULLBUR_X402_ALLOW_LOOPBACK=1` in tests), rejects hosts resolving to
  loopback/private/link-local/multicast addresses (literal IPs too), and never
  follows redirects (`reqwest` redirect policy disabled).
- **mcp-server** — `gullbur-mcp` stdio MCP server, dev/agent modes: 13 legacy
  tools, curated agent tools, allowlist-gated `vault_call` and a local
  `list_pending_approvals` report (no IPC approval-list method; approvals are
  answered in the desktop UI). See `docs/AGENT-API.md`.
- **extension-relay** — `gullbur-relay` EIP-6963 native messaging host.
- **lws-server** — `gullbur-lws` Monero light-wallet-server.
- **tor-daemon** — managed Tor SOCKS5 daemon for privacy-routed RPC; supervised
  by `vault-core::tor::TorController` when Tor is enabled.
- **update-checker** — GitHub Releases update check (`check_for_updates` /
  `check_for_updates_with_proxy`). Release metadata is accepted only with a
  detached Ed25519 signature (`release.json.sig`, 128 hex chars) over the
  exact metadata bytes, verified against the embedded
  `EMBEDDED_RELEASE_PUBKEY_HEX` (32-byte key; `GULLBUR_UPDATE_PUBKEY`
  overrides it at runtime). Missing key/signature or a failed verification
  fails closed before any version/URL is trusted; optional asset `digest`
  values (`sha256:<64 hex>`) are validated and covered by the signature.
  Release tooling: `gen-release-metadata` emits deterministic `release.json`
  and `sign-release` writes `release.json.sig` from
  `GULLBUR_UPDATE_SIGNING_KEY` (see [`RELEASING.md`](RELEASING.md)).
