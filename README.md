# Gullbúr Enclave

**⚠ BETA SOFTWARE — do not use for personal funds or live transactions.**
Gullbúr Enclave is under active development and has not been externally
audited. Test networks and local regtest chains are always available;
mainnet is deliberately locked behind the beta gate described below.

A self-custody, multi-chain wallet: **Bitcoin, Litecoin, EVM chains, Monero**.
Rust engine + SvelteKit desktop UI on Tauri v2, with local MCP servers for
development and agent use.

## Beta gate

Mainnet is refused unless the user explicitly acknowledges the beta warning:

- The IPC dispatch guard rejects any call whose `network` resolves to a
  mainnet `NetworkSpec` (`is_testnet == false`) with error `-32001`
  (`data.beta_gate = "mainnet_locked"`).
- State lives in `~/.gullbur/beta-gate.json` (`{"mainnet_acknowledged": false}`
  by default, atomic `0600` write; missing or malformed means **locked**).
- `vault.get_beta_gate` reads it (Open); `vault.set_beta_gate` sets it
  (requires an unlocked vault + capability token). The desktop UI presents a
  warning dialog and a separate confirmation page.
- Testnet, regtest, unknown network ids and calls without a `network` string
  pass through.

## Features

| Chain | Networks | Key derivation | Transactions |
|---|---|---|---|
| Bitcoin | mainnet, testnet (testnet4), signet, regtest | BIP-84 P2WPKH | PSBT build / sign / finalize / broadcast, opt-in RBF + fee bump, P2WSH m-of-n multisig (create / build spend / partial sign / finalize), Esplora-backed balance & history |
| Litecoin | mainnet, testnet3, testnet4, testnet alias | BIP-84 (`m/84'/2'`), P2WPKH mainnet, P2PKH testnet for faucet compatibility | PSBT build / sign / finalize / broadcast, opt-in RBF + fee bump, Esplora-backed |
| EVM | ethereum, arbitrum, optimism, base, polygon, bnb, sepolia, base-sepolia | BIP-44 (`m/44'/60'/0'/0/i`) | EIP-1559 (type-2) signing, `eth_getBalance`, JSON-RPC, ERC-20 `transfer`/metadata/`balanceOf` via `eth_call` |
| Monero | mainnet, stagenet, testnet, regtest | BIP-44 style spend/view keys | own tx builder (Bulletproofs+ / CLSAG), local view-key scanner, own LWS server, device-key-encrypted scan state, gamma decoy selection — **no `monero-wallet-rpc`** |

The plugins advertise the same capability surface: account creation, address
validation, balance, fee estimation, signing and broadcast (see
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the 4 × 6 capability
matrix).

- **Truthful Tor SOCKS5 proxy wiring.** `vault-core::tor::TorController`
  owns the persisted Tor preference (`<data_dir>/tor.json`, atomic 0600
  `{"enabled": bool}`), applies/clears `socks5h://127.0.0.1:<port>` (remote
  DNS) on every built-in plugin's `reqwest` client (btc/ltc/evm/xmr, including
  XMR daemon/LWS/decoy requests, and plugins registered after the toggle) via
  `WalletPlugin::set_socks5_proxy`, and best-effort supervises `tor-daemon`
  (`arti`). `vault.get_tor_status` (Open) returns `{enabled, wired, proxy,
  daemon_running, last_error?}`; `wired` is true for this build,
  `daemon_running` is a live loopback probe of the SOCKS port and is false
  when no daemon is listening (the status makes no protection claim without a
  running daemon), and `vault.set_tor_enabled {enabled}` (Protected) persists
  the preference, reconfigures plugins and returns the same status. The Tauri
  `toggle_tor` command delegates to `Vault::set_tor_enabled`. External binary
  plugins manage their own transport (default no-op). Tests cover proxy
  propagation with a stub plugin, a fake SOCKS5 server proving reqwest hands
  the target hostname to the proxy (`socks5h`), persistence/toggle/auth
  levels, and missing-`arti` honest status; a real Tor circuit remains the
  ignored real-binary test (`tor-daemon/tests/tor_real_circuit.rs`). `AUTH_TABLE`
  now has 43 methods (16 Open / 27 BiometricUnlocked).
- **Opt-in RBF + fee bump (BTC/LTC).** Built BTC and LTC transactions signal
  BIP-125 opt-in RBF (`nSequence = 0xfffffffd`, locktime zero). Unconfirmed
  outgoing transactions can be fee-bumped with
  `WalletPlugin::bump_fee(tx, signer, account_index, network, fee_rate?)`
  (rebuilds change, re-signs with the account signer) or through the
  approval-gated `vault.replace_transaction` IPC method, which returns
  `replacement_tx_hex` and only broadcasts when `broadcast: true`.
- **BTC P2WSH multisig (m-of-n, vault IPC).** `WalletPlugin` exposes
  `create_multisig(network, m, pubkeys)`,
  `build_multisig_spend(spec, to, amount, fee, network)`,
  `sign_multisig_psbt(psbt, signer, key_index, network)` and
  `finalize_multisig_psbt(psbt)`; plugin-btc canonicalizes the 33-byte keys in
  BIP-67 order, builds the `OP_M <keys…> OP_N OP_CHECKMULTISIG` witness script
  and P2WSH address, and builds/signs/finalizes PSBT v0 spends. Vault IPC:
  `vault.create_multisig {network, m, pubkeys, label?}` validates through the
  plugin, stores a watch-only account with `multisig` metadata (`m`, `n`, hex
  `pubkeys`, hex `witness_script`) and returns `{spec, account}`;
  `vault.build_multisig_spend {network, multisig_address, to, amount, fee}`
  recovers the descriptor from the stored address and returns `{psbt_hex}`;
  `vault.sign_multisig_psbt {network, psbt_hex, account_index?}` partially
  signs with a `LocalSigner` key index (approval-gated when an extension
  `origin` is present) and returns `{psbt_hex}`; `vault.finalize_multisig_psbt
  {network, psbt_hex}` is pure/Open and returns `{tx_hex}` for
  `vault.broadcast_transaction`. Partners sign the same PSBT out of band and
  pass it back; `vault.status` lists the multisig account with its metadata.
  Broadcasts (including finalized multisig spends through
  `vault.broadcast_transaction`) are tracked as pending transactions.
  `AUTH_TABLE` now has 43 methods.
- **Encrypted account labels & address book.** Account labels and saved
  recipients live in the encrypted non-seed store (`vault-store` →
  `<data_dir>/store.enc`, AES-256-GCM `GBAF`, atomic write; `labels` map and
  `address_book` array sections). `vault.set_account_label {account_id, label}`
  (Protected; trims, max 64 chars, empty clears) and `vault.list_labels`
  (Protected → `{labels: {account_id: label}}`; requires unlock + capability
  token, like `vault.address_book_list`); `vault.address_book_add {network,
  address, name}` (Protected; approval-gated; validates network + address
  through the routed plugin, name 1..=64 chars trimmed, dedupes on
  network+address by updating the name while keeping the deterministic
  SHA-256 hex id and `created_at`), `vault.address_book_list` (Protected →
  `{entries: [...]}` sorted by name) and `vault.address_book_remove {id}`
  (Protected; approval-gated; unknown id `-32602`). Labels and addresses are
  never written in plaintext; legacy client-side labels migrate only after
  unlock and the legacy key is kept on failure. `vault.status` while locked
  returns only `{initialized, version, locked}` (no account metadata).
- **Pending-transaction tracking.** `vault-store` adds the
  encrypted `pending_txs` section (`PendingTxEntry {txid, network, address,
  kind: native|token|multisig|replace, amount?, asset?, created_at, status:
  pending|confirmed|dropped, last_checked}`) with `pending_txs()`,
  `add_pending_tx`, `update_pending_tx` and `remove_pending_tx`. Successful
  broadcasts through `vault.broadcast_transaction` (including multisig
  finalize → broadcast), `vault.send_transaction`, `vault.send_token` and
  `vault.replace_transaction` (`broadcast: true`) best-effort record an entry
  (store failures never fail the broadcast). `vault.list_pending_transactions`
  (Protected; mirrors `vault.get_transaction_history`) reconciles each pending
  entry against the routed plugin's `get_transaction_history` (matching txid
  with ≥1 confirmation → `confirmed`, `Failed` → `dropped`; reconcile errors
  are non-fatal and stamp `last_checked`), prunes entries older than 7 days,
  and returns `{entries: [...]}` newest first;
  `vault.remove_pending_transaction {txid}` (Protected; unknown `-32602`)
  dismisses an entry. `AUTH_TABLE` now has 43 methods (16 Open / 27
  BiometricUnlocked).
- **Opt-in fiat price display.** `vault-store` gains the encrypted
  `fiat` section (`{enabled, currency}`, default disabled) with
  `fiat_settings()` / `set_fiat_settings()` and typed `price_cache` helpers
  (`PriceCache {fetched_at, source, prices: {bitcoin?, litecoin?, ethereum?,
  monero?}}`). `vault-core::fiat::PriceService` fetches the keyless CoinGecko
  simple-price endpoint (`ids=bitcoin,litecoin,ethereum,monero&vs_currencies=
  usd`) only when fiat display is enabled and the 5-minute cache is stale or
  `force` is requested; the reqwest client uses the `socks5h://127.0.0.1:<port>`
  Tor proxy when Tor is enabled (direct otherwise), and fetch/store errors are
  non-fatal. IPC: `vault.get_fiat_settings` (Open → `{enabled, currency}`),
  `vault.set_fiat_enabled {enabled}` (Protected; persists the opt-in toggle)
  and `vault.get_fiat_prices {force?}` (Open → `{enabled, currency,
  fetched_at, source, stale, prices: {btc_usd?, ltc_usd?, eth_usd?,
  xmr_usd?}}`). `AUTH_TABLE` now has 43 methods (16 Open / 27
  BiometricUnlocked). Desktop: Settings → General has the opt-in switch with
  CoinGecko source/age/fetched_at/stale provenance; Home shows `≈ $` portfolio
  and per-chain equivalents with `CoinGecko · N min ago` (stale badge) only
  while enabled; the Account overview and the Send amount step (native sends)
  show the same `≈ $` line; everything hides when off/unavailable. Fetcher
  and clock are injectable for network-free tests. No price charts.
- **Ledger hardware accounts (L2: address import only).** `Account.hardware:
  Option<HardwareInfo {kind, path, pubkey}>` records a device-backed account
  (serde-defaulted, omitted when absent). `vault.ledger_status` (Open) reports
  `{available, kind: "ledger"}`; `vault.ledger_import_evm_account`
  (`Requires(BiometricUnlocked)`, params `{path?, display?, label?, network?}`;
  defaults `m/44'/60'/0'/0/0`, `false`, `"Ledger <n>"`, `"sepolia"`; testnet
  default + `ensure_testnet_ok`/beta gate) reads the
  address through the Ledger Ethereum app's `GET_PUBLIC_KEY` via a
  `LedgerManager` transport factory (real Linux hidraw in production, scripted
  `MockTransport` in tests), stores `hw:ledger:<address>` with `hardware`
  metadata (`kind/path/pubkey`), persists it, and lists it in `vault.status`.
  Duplicate address → `-32602 account already exists`; missing device/device
  error → `-32000` (message forwarded); invalid BIP-32 path → `-32602`.
  **Signing through the device is NOT implemented yet** (requires physical
  device work): send/sign/build/replace/token/multisig paths reject hardware
  accounts with `-32000 hardware-account signing is not implemented yet`;
  balances still read by address. Tests use a mock-device factory. See
  `docs/LEDGER.md`.
- **ERC-20 tokens + read-only contract calls (EVM).** New default-`Unsupported`
  `WalletPlugin` methods `token_metadata(token, network)`,
  `token_balance(token, owner, network)`, `build_token_transfer(token, from,
  to, amount, network)` and `eth_call(to, data, network)`; plugin-evm
  implements them with minimal in-crate ABI encoding/decoding
  (`name()`, `symbol()`, `decimals()`, `balanceOf(address)`,
  `transfer(address,uint256)`) over the existing RPC endpoint. Token
  transfers build an unsigned EIP-1559 tx to the token contract with
  `value = 0` and `transfer` calldata, then reuse the normal
  sign/finalize/broadcast path. IPC: `vault.token_metadata` and
  `vault.eth_call` are Open read-only calls; `vault.token_balance` mirrors
  `vault.get_balance`; `vault.send_token` mirrors `vault.send_transaction`
  (approval-gated when an extension `origin` is present). The desktop
  capabilities page adds a Tokens card (add by contract, per-account
  balances, hold-to-sign send) and a Contract call card.

## Security model

- **Seed never leaves the vault process.** Plugins see a `SignerHandle`
  (`LocalSigner` today), never seed bytes; derivation and signing are
  mediated by key paths (`KeyPath::bip84`, `bip44_evm`, `monero`).
- **Default-deny authorization.** `AUTH_TABLE` in
  `crates/vault-core/src/ipc_handlers/auth.rs` is the single list of permitted
  `vault.*` methods (43 today); a method absent from it is refused. Protected
  methods additionally require a per-call capability token in
  `params.__capability`, minted at unlock, compared in constant time, and
  revoked when the vault locks. Production auth engines fail closed: the
  default biometric/FIDO2 engines return `NotSupported`, and hardware
  confirmation never falls back to an unauthenticated software path. The
  unauthenticated HTTP bridge is removed; the Tauri MCP plugin is opt-in via
  the non-default `dev-mcp` feature and never compiles tauri devtools into
  release builds.
- **Seed export & watch-only accounts.** `vault.export_seed` (unlocked vault +
  capability token AND explicit human approval through the approval queue —
  every export queues an "Export recovery seed phrase" request) returns the
  recovery phrase and 64-byte seed hex; the desktop Backup & export card
  requires a 1.5 s hold, auto-hides after 30 s and clears the clipboard after
  30 s. New wallets require a passphrase of at least 8 characters; the vault
  wipes plaintext seed/mnemonic from memory on lock and never keeps them
  resident while a restored vault is locked. Unlock attempts are throttled
  (1s doubling to 30s after 3 failures). `vault.add_watch_only_account` validates and
  persists an address-only account (`watch_only: true` in `accounts.json`);
  watch-only accounts show balances/history but every send/sign/build path
  refuses them with `-32000 watch-only account cannot send`.
- **Approval path.** State-changing operations queue an approval request with
  a hard **120 s** timeout and a digest rule: lowercase hex SHA-256 over the
  canonical `{method, params}` that will actually be signed/executed. For
  value-moving handlers and sensitive admin mutations (`set_beta_gate`,
  `set_plugin_enabled`, `set_tor_enabled`, `broadcast_transaction`,
  `address_book_add`, `address_book_remove`), approval is mandatory whenever
  `origin` is present or the call is authenticated by a capability token; a
  capability-token call without `origin` is gated under `ipc:capability`.
  Auto-lock cancels pending approvals, and the desktop answer is bound to the
  displayed digest via `expected_digest`.
- **IPC.** Unix socket in a `0700` directory, with `SO_PEERCRED` uid checks
  (Linux/Android) and short-lived token files (`~/.gullbur/ipc-tokens` or the
  runtime/temp fallback).
- **Storage.** Seed sealed with Argon2id + device key (`keystore`,
  `keystore.key` fallback); one encrypted non-seed store (`vault-store`,
  `store.enc`) with a `schema_version` and transactional migrations.
- **External plugins.** Out-of-tree binary plugins speak `fpi-jsonrpc-1` over
  stdio with a SHA-256 executable pin, path confinement, an optional detached
  Ed25519 manifest signature (`plugin.toml.sig` + `trusted-keys.txt`), a
  fail-closed host-call channel, and an approval-gated `host.sign_request`
  bridge — no seed or signer crosses the process boundary.
- **Hardware wallets (foundation).** `crates/ledger` (`gullbur-ledger`)
  implements the Ledger HID/APDU packet layer over Linux `/dev/hidraw`
  (vendor id `0x2c97`), the Bitcoin app's `GET_EXTENDED_PUBKEY` /
  `GET_MASTER_FINGERPRINT` and the Ethereum app's `GET_PUBLIC_KEY` /
  `GET_APP_CONFIGURATION` / `SIGN_TRANSACTION` framing, with a mock transport
  and scripted protocol tests. No hardware account is wired into the vault
  yet; see [`docs/LEDGER.md`](docs/LEDGER.md) for the support matrix and next
  steps (BTC wallet-policy/PSBT, `SignerHandle` hw accounts).
- **Beta gate** on mainnet (above).

## x402 payments

The in-house `crates/x402` crate implements HTTP 402 payments (v2 canonical
wire format: `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`
headers, CAIP-2 networks, EIP-3009 / EIP-712 signing, with a v1 compatibility
reader). USDC is supported on Base (`eip155:8453`) and Base Sepolia
(`eip155:84532`). The vault exposes `vault.x402_pay`: it fetches a URL, and
on `402` always asks for explicit approval, signs the authorization with the
vault's derived EVM key, retries once, and returns the response plus the
settlement header. URL egress is restricted: HTTPS only (HTTP loopback only
with `GULLBUR_X402_ALLOW_LOOPBACK=1`, a test opt-in), hosts resolving to
loopback/private/link-local/multicast addresses are refused, and redirects
are never followed.

## MCP servers

`gullbur-mcp` (crate `mcp-server`) is a local MCP server over stdio:

- `GULLBUR_DEV_MCP=1` — vault tools plus `dev_launch` / `dev_stop` /
  `dev_logs` (development helpers).
- `GULLBUR_AGENT_MCP=1` — vault tools only.
- Neither set → exit code 2. Protected calls carry a capability token from
  `--capability-file` / `GULLBUR_CAPABILITY_FILE` or minted by `vault_unlock`;
  the desktop shell can grant/revoke an agent-capability token file.
- 32 vault tools: generic allowlist-gated `vault_call`, curated tools for
  status/networks/accounts/balances/history/fees/send/sign/broadcast/tokens/
  `eth_call`/`x402_pay`/beta gate/plugins, and the 13 legacy `vault_*` tools.
  Agent mode reads a `0600` capability file (bare hex token → safe read-only
  default allowlist, or JSON `{"token":"<hex>","methods":[...]}` for an
  explicit allowlist); `vault.export_seed` is always blocked.
- Approvals never auto-approve: mutating calls carry `origin="mcp:<mode>"`
  and block until the human answers in the desktop UI (120 s window, then
  `-32003`); the vault IPC has no approval-list method, so
  `list_pending_approvals` reports that the queue is answered in the desktop
  app.

Full setup, capability-file format, tool schemas, approval flow, security
notes and the raw 43-method IPC reference: [`docs/AGENT-API.md`](docs/AGENT-API.md).

## Data directory

The vault lives in `~/.gullbur/`:

| Path | Purpose |
|---|---|
| `keystore` | sealed seed envelope (0600) |
| `keystore.key` | device-key fallback file when no OS keychain backend wins (0600) |
| `store.enc` | encrypted non-seed vault store (`vault-store`) |
| `beta-gate.json` | mainnet beta-warning acknowledgement (default locked) |
| `tor.json` | Tor SOCKS5 proxy preference `{"enabled": bool}` (default off) |
| `xmr-scan-state.enc` | device-key-encrypted Monero scan state |
| `ipc.sock` | unix-socket IPC fallback (runtime/temp dirs are tried first) |
| `ipc-tokens/` | short-lived IPC auth tokens; agent-capability grant file |
| `plugins/` | external binary plugins, `trusted-keys.txt`, `disabled.txt` |
| `crashes/` | desktop crash reports |
| `lws/` | `gullbur-lws` data |
| `xmr-bin/` | optional `xmr-host` binary cache (fail-closed: only `x86_64-linux` is hash-pinned; unpinned platforms refuse to download and cached binaries are re-hashed before reuse) |

**Legacy migration:** on first start, if `~/.gullbur` does not exist and the
project's pre-rename dot-directory does, the legacy directory is copied once
through a temporary sibling renamed into place (modes preserved, symlinks
skipped). The legacy directory is left untouched; an existing `~/.gullbur` is
never overwritten or merged.

## Build and run

```bash
# WASM crypto blob first — a stale blob is silently hashed into dist/
wasm-pack build crates/crypto-wasm
cd apps/desktop && npm ci && npm run build

# Rust workspace (always --locked)
cargo build --locked
cd apps/desktop && npm run tauri:dev            # desktop shell (or npx tauri dev)
```

Full prerequisites and commands: [`docs/BUILDING.md`](docs/BUILDING.md).
Tests and gates: [`docs/TESTING.md`](docs/TESTING.md).

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — crates, IPC, plugins, storage
- [`docs/SECURITY.md`](docs/SECURITY.md) — threat model summary and reporting
- [`docs/NETWORKS.md`](docs/NETWORKS.md) — every network id, endpoint, override
- [`docs/LEDGER.md`](docs/LEDGER.md) — Ledger hardware-wallet packet layer and protocol notes
- [`docs/BUILDING.md`](docs/BUILDING.md) — prerequisites and build commands
- [`docs/TESTING.md`](docs/TESTING.md) — gates, tiers, ignored-test policy
- [`CHANGELOG.md`](CHANGELOG.md) — release history

## Licence

**Dual-licensed: Apache-2.0 OR GPL-3.0-or-later** — full open source. Pick
whichever licence suits you: the permissive [Apache License 2.0](LICENSE-APACHE)
or the copyleft [GNU GPL v3.0 or later](LICENSE-GPL). SPDX:
`Apache-2.0 OR GPL-3.0-or-later`. See [`LICENSE`](LICENSE).

Repository: <https://github.com/MarcusBrammeier/gullbur-enclave>
