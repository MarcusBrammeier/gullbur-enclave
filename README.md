<p align="center">
  <img src="docs/assets/hero.png" alt="Gullbúr Enclave — self-custody multi-chain wallet" width="100%" />
</p>

# Gullbúr Enclave

> **⚠️ BETA SOFTWARE — unaudited.** Do not use for personal funds or live
> transactions. Gullbúr Enclave has not undergone a third-party security audit.
> Test networks and local regtest chains are always available; mainnet is locked
> behind the explicit beta gate described below (`-32001`).

> **⚠️ BREAKING — Monero view key / address derivation (`beta.1`–`beta.3` wallets).**
> From `v1.0.0-beta.4` onward, Monero view-scalar derivation matches standard
> `keccak256(spend) mod l`. Wallets created on `beta.1`–`beta.3` derive a
> different view key and primary XMR address — restore from the pre-`beta.4`
> seed/address with an older build to recover funds sent to an old XMR address.
> BTC, LTC, and EVM addresses are unchanged.

A self-custody, multi-chain wallet in **Rust + Tauri v2 / Svelte 5**:
**Bitcoin, Litecoin, EVM chains, and pure-Rust Monero**, with an encrypted
local IPC enclave, opt-in `socks5h://` Tor wiring, in-house `x402` HTTP-402
payments, and capability-scoped MCP servers for development and agent use.

## At a glance (`v1.0.0-beta.9`)

- **34 Rust crates** + **Svelte 5 / Tauri v2 desktop app** + **browser extension (`v0.2.0`)**
- **4 chain families · 20 networks** — BTC (4), LTC (4), EVM (8), Monero (4)
- **43-method default-deny `AUTH_TABLE`** (`16` Open / `27` Protected) with method-scoped capability tokens (12 h TTL)
- **2,839 automated tests** (`1,584` Rust + `1,255` Vitest) · **8 `cargo-fuzz` targets**
- **Dual-licensed:** [`Apache-2.0 OR GPL-3.0-or-later`](LICENSE) (full open source)

## Supported chains

| Chain | Networks | Key derivation | Transactions & stack |
|---|---|---|---|
| **Bitcoin** | mainnet, testnet (`testnet4`), signet, regtest | BIP-84 P2WPKH | PSBT build / sign / finalize / broadcast, opt-in RBF + fee bump, P2WSH m-of-n multisig, Esplora-backed balance & history — in-house `gullbur-bitcoin` & `gullbur-bip` |
| **Litecoin** | mainnet, testnet3, testnet4, testnet alias | BIP-84 (`m/84'/2'`), P2WPKH mainnet / P2PKH testnet | PSBT build / sign / finalize / broadcast, opt-in RBF + fee bump, raw-tx prevout verification on legacy P2PKH, Esplora-backed |
| **EVM** | ethereum, arbitrum, optimism, base, polygon, bnb, sepolia, base-sepolia | BIP-44 (`m/44'/60'/0'/0/i`) | EIP-1559 (type-2) canonical RLP / low-S signing, ERC-20 metadata / `balanceOf` / `transfer` / `eth_call`, `x402` USDC payments (Base & Base Sepolia) |
| **Monero** | mainnet, stagenet, testnet, regtest | BIP-44 style spend / view (`keccak256(spend) mod l`) | Pure-Rust tx builder (Bulletproofs+ / CLSAG), log-gamma `exp()` decoy selector, HF12 ≥2 shuffled outputs, local view-key scanner + own `gullbur-lws` server, encrypted scan state — **no `monero-wallet-rpc` required** |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the crate layout and capability matrix.

## Beta gate

Mainnet stays refused until the user explicitly acknowledges the beta warning:

- Any IPC call whose `network` resolves to a mainnet `NetworkSpec` (`is_testnet == false`, including CAIP-2 aliases) returns `-32001` (`data.beta_gate = "mainnet_locked"`).
- State persists in `~/.gullbur/beta-gate.json` (`{"mainnet_acknowledged": false}` by default, atomic `0600` write; missing or malformed fails **closed**).
- `vault.get_beta_gate` is Open; `vault.set_beta_gate` requires an unlocked vault, capability token, and human approval.
- Testnet, regtest, and calls without a mainnet network pass through.

## Key features

- **Opt-in RBF & fee bumping (BTC/LTC):** built transactions signal BIP-125 opt-in RBF (`nSequence = 0xfffffffd`). Unconfirmed outgoing transactions can be fee-bumped via `vault.replace_transaction` (never shrinks recipient outputs; enforces incremental relay fee).
- **BTC P2WSH multisig (`m-of-n`):** `vault.create_multisig`, `vault.build_multisig_spend`, `vault.sign_multisig_psbt`, and `vault.finalize_multisig_psbt` (BIP-67 sorted keys, PSBT v0 out-of-band co-signing, partial-sig verification).
- **ERC-20 tokens & read-only contract calls:** `vault.token_metadata`, `vault.eth_call`, `vault.token_balance`, and approval-gated `vault.send_token` with minimal in-crate ABI encoding/decoding.
- **Encrypted labels, address book & pending-tx tracking:** stored in `store.enc` (`vault-store`, AES-256-GCM `GBAF` v2 header-bound AAD, kernel-released `flock` atomic saves). `vault.list_labels` and `vault.address_book_list` require an unlocked vault and capability token.
- **Opt-in fiat price display:** CoinGecko simple-price endpoint (5-min cache, source + timestamp + stale badge, `socks5h://` Tor-proxied when enabled, hidden when off).
- **Seed export & watch-only accounts:** `vault.export_seed` requires an unlocked vault, capability token, and unconditional human approval (fails closed if the vault locks mid-prompt). Watch-only accounts display balances/history while every send/sign/build path rejects them.
- **Truthful Tor SOCKS5h proxy wiring:** `vault-core::tor::TorController` persists `<data_dir>/tor.json` (`0600`), routes outbound requests through `socks5h://127.0.0.1:<port>` (remote DNS) across all 4 chain plugins, fiat pricing, `x402_pay`, `update-checker`, `simulate_transfer`, `lws-server`, and `xmr-host`, and probes `daemon_running` live so the UI never claims Tor protection without a running daemon.
- **Hardware wallets (Ledger L2 foundation):** `crates/ledger` implements Linux `/dev/hidraw` packet framing (5 s read timeout), BTC Base58Check `xpub`/`tpub`, and ETH `GET_PUBLIC_KEY` with `keccak256(pubkey)[12..32]` address verification. `vault.ledger_import_evm_account` imports EVM addresses (defaults to `sepolia`). **Device signing (L3) is not yet implemented.** See [`docs/LEDGER.md`](docs/LEDGER.md).

## Security model

- **Seed stays inside the vault process.** Plugins receive `&dyn SignerHandle` (`LocalSigner` uses single-use `OsRng` nonces with bounded `NonceTable`), never raw seed bytes. Plaintext seed and mnemonic are wiped on lock/auto-lock (`lock_and_wipe`) and never resident while locked.
- **Fail-closed authentication.** Production builds use `UnavailableEngine` / `UnavailableFido2Authenticator` (no mock engines in release, no unauthenticated `SoftwareAuth` fallback). New wallets require an ≥8-character passphrase; `vault.unlock` applies exponential backoff throttling.
- **Default-deny `AUTH_TABLE` + scoped capabilities.** 43 permitted `vault.*` methods (`16` Open / `27` Protected). Capability tokens carry an explicit method allow-list (`issue_scoped` / `verify_for_method`), 12-hour TTL, constant-time compare, max 8 live, and revoke on lock/idle. Locked `vault.status` exposes only minimal liveness metadata.
- **Digest-bound human approvals.** State-changing and security-sensitive calls queue a canonical SHA-256 digest over `{method, params}` with a hard 120 s timeout. `respond_verified` checks `expected_digest`; auto-lock cancels pending requests; `wait_for_approval` re-checks auth after approval resolves.
- **Encrypted local IPC & storage.** Unix socket in a `0700` dir with `SO_PEERCRED` UID checks and AES-256-GCM session encryption (`plaintext-dev` is compile-gated out of release builds). Keystore uses Argon2id `GBKF` v3 (header-bound AAD + bounded params) and atomic `hard_link` device keys.
- **Process-isolated external plugins (`fpi-jsonrpc-1`).** Executable, manifest, and optional Ed25519 signature are re-hashed before every spawn; child environment is cleared (`PATH` allowlist only); symlinks are rejected; built-in plugin IDs and network namespaces are reserved; `host.sign_request` is approval-gated and beta-gated.
- **Signed update metadata.** `update-checker` verifies detached Ed25519 signatures over release metadata and checks `https` GitHub hosts and `sha256:` asset digests before trusting version strings or URLs.

Full threat model and private vulnerability reporting: [`docs/SECURITY.md`](docs/SECURITY.md).

## Architecture

<p align="center">
  <img src="docs/assets/enclave-architecture.png" alt="Gullbúr Enclave trust-boundary architecture — clients, IPC authorisation, engine, chain plugins, storage and egress" width="100%" />
</p>

Vault engine (keys, signing, authorisation, approvals, encrypted storage, IPC)
is separated from chain plugins; external plugins run as isolated stdio
subprocesses. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the crate
layout, the 43-method `AUTH_TABLE` and the 4-chain capability matrix.

## x402 payments

`crates/x402` implements HTTP 402 payments (v2 canonical headers + v1 reader) using EIP-3009 / EIP-712 USDC authorizations on Base (`eip155:8453`) and Base Sepolia (`eip155:84532`). `vault.x402_pay` enforces HTTPS (loopback HTTP test-only in debug/test builds), blocks private/reserved IPv4/IPv6 ranges, pins resolved DNS addresses (`resolve_to_addrs`) to prevent DNS rebinding, disables redirects, routes through `socks5h://` when Tor is enabled, never falls back implicitly to mainnet, and requires explicit human approval showing human-readable amounts.

## MCP servers (`gullbur-mcp`)

Local stdio MCP server over the vault IPC:

- `GULLBUR_DEV_MCP=1` — 32 vault tools + development helpers.
- `GULLBUR_AGENT_MCP=1` — 32 vault tools only, capability-file scoped (`0600`, `O_NOFOLLOW`, UID-checked; read-only default allow-list).
- `vault.export_seed` is hard-blocked in all MCP modes.
- Mutating calls carry `origin="mcp:<mode>"` and block on human approval in the desktop UI (120 s timeout).

Full schemas and capability-file docs: [`docs/AGENT-API.md`](docs/AGENT-API.md).

## Data directory (`~/.gullbur/`)

| Path | Purpose |
|---|---|
| `keystore` | Sealed seed envelope (`GBKF` v3, Argon2id + header AAD, `0600`) |
| `keystore.key` | Device-key fallback file when OS keychain is unavailable (`0600`, `hard_link` atomic) |
| `store.enc` | Encrypted non-seed store (`GBAF` v2, header AAD, `flock` atomic saves) |
| `beta-gate.json` | Mainnet beta-warning acknowledgement (default locked, `0600`) |
| `tor.json` | Tor SOCKS5h proxy preference (default off, `0600`) |
| `xmr-scan-state.enc` | Device-key-encrypted Monero scan state (`0600`) |
| `ipc.sock` / `ipc-tokens/` | UID-scoped Unix socket (`0700`) and short-lived auth/capability tokens (`0600`) |
| `plugins/` | External binary plugins, `trusted-keys.txt`, `disabled.txt` |
| `crashes/` | Sanitized crash reports (`0700` dir / `0600` files) |
| `lws/` · `xmr-bin/` | `gullbur-lws` data and hash-verified optional `xmr-host` binary cache |

## Build and run

```bash
# 1. Build WASM crypto blob first (stale blobs get hashed into dist/)
wasm-pack build crates/crypto-wasm --target web

# 2. Build desktop frontend
cd apps/desktop && npm ci && npm run build

# 3. Build Rust workspace (always --locked)
cargo build --locked
cd apps/desktop && npm run tauri:dev
```

Prerequisites & platform notes: [`docs/BUILDING.md`](docs/BUILDING.md) · Tests, fuzzing & gates: [`docs/TESTING.md`](docs/TESTING.md).

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — crates, security boundaries, IPC, plugins, sidecars
- [`docs/SECURITY.md`](docs/SECURITY.md) — threat model, `beta.9` hardening, reporting vulnerabilities
- [`docs/AGENT-API.md`](docs/AGENT-API.md) — `gullbur-mcp` setup, tool schemas, raw 43-method IPC reference
- [`docs/NETWORKS.md`](docs/NETWORKS.md) — network IDs, endpoints, `GULLBUR_*_OVERRIDE` vars
- [`docs/LEDGER.md`](docs/LEDGER.md) — Ledger HID/APDU packet layer & L2/L3 roadmap
- [`docs/BUILDING.md`](docs/BUILDING.md) — build prerequisites & commands
- [`docs/TESTING.md`](docs/TESTING.md) — 2,839-test suite, fuzzing, static gates
- [`CHANGELOG.md`](CHANGELOG.md) — full release history

## Licence

Dual-licensed: **[Apache License 2.0](LICENSE-APACHE) OR [GNU GPL v3.0 or later](LICENSE-GPL)** (`Apache-2.0 OR GPL-3.0-or-later`). See [`LICENSE`](LICENSE).

Repository: <https://github.com/MarcusBrammeier/gullbur-enclave>