# Changelog

All notable changes to **Gullbúr Enclave**.

Format based on [Keep a Changelog](https://keepachangelog.com/).
Versioning follows SemVer: the current series is **1.0.0-beta.N**
(prereleases, flagged as pre-release on GitHub); `1.0.0` is tagged at the
dual licence: Apache-2.0 OR GPL-3.0-or-later). Entries before 0.1.0-beta are
pre-beta snapshots kept for history.

---

## [1.0.0-beta.9] — 2026-12-30 — utxo-core, modularization, fuzz + public CI

- **`utxo-core` extracted (34 crates):** shared BTC/LTC UTXO stack —
  `ChainConfig` trait (dust, fee caps, Esplora bases/overrides, legacy-prevout
  rule, script hooks), shared `EsploraClient`, coin selection, PSBT
  build/finalize, BIP-125 RBF helpers, P2WPKH/P2PKH signing loop and fee-bump
  flow; `plugin-btc` / `plugin-ltc` refactored onto it (−1,973/+303 lines in
  the plugins; chain quirks stay chain-local). No cross-plugin dependency.
- **Modularization (no API/behaviour change):** split `xmr/lib.rs` into
  `address`/`rpc`/`fees`/`plugin`/`tests`; `evm/plugin.rs` into
  `rlp`/`abi`/`rpc`/`plugin`/`tests`; `vault-core/host.rs` into
  `accounts_store`/`routing`/`guards`; `commands.rs` into `commands/*`
  submodules; `vault.svelte.ts` into `vault/*.svelte.ts` modules with the same
  barrel exports; `mcp tool_definitions()` into category helpers;
  `send::register()` into per-handler async fns; `handle_connection()` into
  accept/auth/dispatch phases.
- **Fuzz coverage (8 targets):** new `fuzz_monero_tx` (tx_format + BP+ proof
  deserialization), `fuzz_evm_rlp` (RLP decoder), `fuzz_gbkf` (GBKF envelope
  header parse/Argon2 bounds, KDF never invoked on valid attacker params).
- **Public CI:** `.github/workflows/ci.yml` (fmt, clippy, workspace tests,
  all-target check, cargo-deny; frontend vitest + lint-tokens + build) now
  published to the public repo and dry-run green on the staged tree.
- **Polish:** `Vault::set_encrypted_seed` is async (last runtime
  `try_write().expect` removed); unused `@tauri-apps/plugin-dialog`/`plugin-fs`
  npm deps dropped; docs/graphics updated (34 crates, 1,584 Rust + 1,255
  Vitest = 2,839 tests, 8 fuzz targets, beta.9 art).

## [1.0.0-beta.8] — 2026-12-30 — Installable Linux packages + portable build

- **`.deb` package name fixed:** the Debian control `Package` field was derived
  from the accented product name (`gullbúr-enclave`) and rejected by `dpkg`
  ("invalid package name"). The bundle product name is now ASCII
  `Gullbur Enclave` (package `gullbur-enclave`; the window title and UI keep
  "Gullbúr Enclave"), and the package description is updated from the stale
  internal snapshot text to the proper beta description.
- **AppImage startup crash fixed:** `tauri.conf.json` carried a leftover
  `plugins.biometric` config map that the biometric plugin deserializes as
  `unit` — the app aborted at startup (`PluginInitialization("biometric", ...)`).
  The obsolete config block is removed; the plugin initializes cleanly.
- **Portable build:** `build-all.sh` now also stages an extracted AppDir tarball
  (`gullbur-enclave_<version>_linux-x64-portable.tar.gz`) — run `./AppRun`
  from the extracted directory; no package manager, no FUSE, no install step.
- **Update checker:** the 404 fallback for repositories with only prereleases
  now verifies the first release's immutable `release.json` + `release.json.sig`
  assets (instead of failing with `MissingSignature`), forwards the auth token
  to the release list, and caps downloaded metadata/signature assets at 1 MiB.
- **Graphics:** pack regenerated for `v1.0.0-beta.8` (version pill width uses
  the true monospace advance; no clipped trailing digit).

## [1.0.0-beta.7] — 2026-12-30 — Update-checker verification + keystore-open auth order

- **Update checker (production fix):** the `/releases/latest` API response is
  now used only to locate the immutable `release.json` and `release.json.sig`
  assets; the Ed25519 signature is verified over the exact `release.json`
  bytes (and `release.json` is parsed only after verification). Previously the
  signature was checked over the live `/releases/latest` JSON, which mutates
  with `download_count`/asset uploads and would invalidate on real GitHub.
- **Update pubkey override:** `GULLBUR_UPDATE_PUBKEY` now overrides the
  embedded release key only in debug/test builds; release builds always use
  `EMBEDDED_RELEASE_PUBKEY_HEX`.
- **Keystore import auth order:** `open_vault_from_path` / `open_vault_from_bytes`
  now check the unlock requirement *before* probing path existence or reading
  the file/data (no locked-caller existence oracle), and no longer hold the
  vault read guard across the approval wait (cloned queue/auth Arcs only).
- **Ledger:** documented that a timed-out HID `receive_packet` leaves its
  blocking reader thread parked until device data/disconnect.
- **Docs:** `SECURITY.md` / `ARCHITECTURE.md` updated for the release-asset
  verification flow and debug-only pubkey override. (`crypto-wasm` already
  carries the inline workspace-equivalent `[lints]`.)

---

## [1.0.0-beta.6] — 2026-12-29 — Third-party review regressions + H-10 plugin isolation

- **Bitcoin:** `ecdsa::verify_digest` now verifies uncompressed (65-byte) and
  compressed (33-byte) public keys instead of rejecting 65-byte keys.
- **Vault store:** the `O_EXCL` lockfile is replaced by an OS advisory lock
  (`flock`, kernel-released on crash); a stale `store.enc.lock` no longer bricks
  saves after a crash/abort.
- **Export-seed lock race:** approval wait re-checks auth after approval and the
  `export_seed` disk-unseal fallback is removed (locked vault fails closed,
  `-32002`); no mnemonic after auto-lock.
- **Device keys:** file device-key creation now writes/fsyncs a temp file and
  `hard_link`s into place; tiered provider falls back to the file key on
  keychain errors and no longer discards a racing winner's keychain entry.
- **Signer:** `LocalSigner::nonces` bounded (256, FIFO eviction, 64-byte label
  cap); secp256k1 scalar inputs use `from_canonical_bytes`; `verify_ecdsa_secp256k1`
  accepts DER in addition to compact; `XPrv` Debug redacts `chain_code`.
- **Keystore:** `has_v2_magic` validates the full GBKF v2/v3 prefix; unlock
  ciphertext is zeroized; v2→v3 AAD reseal covered by tests.
- **H-10 plugin isolation:** external plugin binaries are re-hashed (executable
  + manifest/signature) before **every** spawn (no load-time TOCTOU); child env
  is cleared and only `PATH` forwarded; discovery rejects symlinked plugin
  directories/files; external plugins cannot claim built-in ids or overwrite
  `network_routing`; `ExternalSignHandler` applies the mainnet beta gate
  (`-32001`).
- **Tauri/UI:** `simulate_transfer` requires unlock, enforces testnet/beta-gate,
  routes through Tor `socks5h` when enabled, strict `u128` parse, 256 KiB response
  cap; keystore export/open commands require unlock (+ digest-bound approval when
  replacing an initialized vault); `isolation.rs` fails closed once the key is
  sent; hold-to-sign aborts when disabled mid-hold; backup quiz hides the
  plaintext secret; exact-network `initialFrom` + reset on asset switch;
  `IpcClient` terminates stale workers, preserves `code`/`data`, adds a per-call
  timeout; testnet/Polygon/BNB fiat guarded on Send/Account; UI `APP_VERSION`
  1.0.0-beta.6.
- **Browser extension:** 180 s `provider.request()` timeout, sender-origin
  validation in background, manifest 0.2.0, native-host origins fixed.
- **Docs:** CHANGELOG cleanup + explicit **BREAKING Monero view-key/address
  derivation** note for wallets created on beta.1–beta.3.
- **Capabilities (H-9):** capability tokens now carry an explicit method
  allow-list (`issue_scoped` / `verify_for_method`); the legacy `issue` is scoped
  to `DEFAULT_SESSION_METHODS`; agent grants are read-only scoped; out-of-scope
  methods are rejected as invalid tokens.
- **Session keys (H-13):** strict decimal/expiry/destination/selector/pubkey
  validation, canonical `signing_payload` binding key+tx, replay/regression nonce
  tracker, and **Ed25519 signature verification** (`SessionTx.signature`,
  `verify_strict` over the canonical payload; missing/malformed/wrong-key
  rejected).
- **Update checker (H-22):** Ed25519 signature verification of release metadata
  (`release.json.sig`, exact response bytes, fail-closed
  `MissingPublicKey`/`MissingSignature`/`InvalidSignature`) plus optional
  `sha256:` asset digest validation. Key comes from the embedded constant or
  `GULLBUR_UPDATE_PUBKEY`; signing helper included.
- **Storage format:** GBAF v2 binds the header (`magic||version||nonce`) in AAD;
  legacy v1 blobs still open and are transparently rewritten as v2 on next save.
  `maybe_reseal_legacy_envelope` upgrades GBKF v2 keystore envelopes to v3.
- **Crypto isolation:** `crypto-isolation`/`crypto-wasm` gain `AAD` encrypt/decrypt
  APIs (existing empty-AAD API compatible) and zeroize keys/plaintexts.
- **IPC/plaintext:** `ipc-core` plaintext path is compile-gated behind the
  non-default `plaintext-dev` feature (enabled only by the test CLI `headless`
  feature); release libraries refuse `with_encryption(false)`.
- **Multisig:** `sign_multisig_psbt` no longer holds a seed clone across the
  approval wait; seed is re-read after approval (fail-closed if locked,
  `Zeroizing`).
- **Crash reports:** `sanitize_crash_report` redacts full mnemonic/seed/private
  key/keystore/passphrase line tails and drops single-line and multi-line
  12/24-word mnemonic sequences.
- **Ledger:** ETH address verified against `keccak256(pubkey)[12..32]`; HID
  `read_packet` bounded to a 5 s timeout.
- **Services:** `lws-server` `DaemonClient` Tor `socks5h` proxy (`--proxy` /
  `GULLBUR_LWS_PROXY`); `xmr-host` random `--rpc-login` for all daemons, correct
  `aarch64-linux` platform mapping; `extension-relay` decrypts/encrypts
  `__encrypted__` frames (session-key handshake).
- **Lints/licence:** `crypto-wasm` and `tauri-mcp` inherit `[lints] workspace`
  and the dual licence.
- **Update signing end-to-end:** release signing public key embedded in
  `update-checker` (`7ffd97…0a205`); `gen-release-metadata` + `sign-release`
  tooling; private `Release` workflow generates `release.json`, signs it with
  `GULLBUR_UPDATE_SIGNING_KEY` (GitHub secret) into `release.json.sig`, and
  uploads both; documented in `docs/RELEASING.md`.
- **Session keys:** additive runtime signing helpers
  (`SessionKeyModule::sign_tx`, `create_session_with_signer`).
- **WASM:** `crypto-wasm` rebuilt with `wasm-pack` and the UI bundle's vendored
  wasm refreshed — `encrypt_with_aad`/`decrypt_with_aad` now exported (with
  vitest coverage); crate is self-contained for wasm-pack.
- **Tests/docs/cleanup:** `vault-core/tests/capability.rs` temp-dir race fixed
  (unique per-test dirs, parallel reruns green); `SECURITY.md`, `AGENT-API.md`,
  `ARCHITECTURE.md` updated for capability scoping, update signatures,
  GBAF v2/GBKF v3, `plaintext-dev` gating; warning-only fixes in `ipc-core`,
  `tor-daemon`, `crypto-core`, `plugin-xmr`.

---

## [1.0.0-beta.5] — 2026-12-29 — Recovery & build follow-up

> **BREAKING — Monero view key/address derivation:** wallets created on
> beta.1–beta.3 derive a **different Monero view key and primary XMR address**
> in beta.4+ because of the corrected `keccak256(spend) mod l` view-scalar
> derivation. Funds in an old XMR address are **not sweepable** by beta.5 —
> restore from the pre-beta.4 seed/address or use an old build to recover them.

- **Locked status honesty:** `vault.status` now reports `initialized: true` and
  `locked: true` when a keystore exists on disk (it previously reported the
  in-memory flag only); the locked payload stays minimal.
- **Restart restore:** the headless CLI / lifecycle now restores an existing
  persisted keystore in locked state at startup (`unseal_current`, no plaintext
  resident), so a restarted daemon unlocks without re-initialising and accounts
  persist; `vault.initialize` still refuses to overwrite an existing keystore.
- **Auth inactivity:** authorized capability-bearing RPC activity refreshes the
  30 s auto-lock timer; idle still locks.
- **Build/tooling:** vault-core path-only plugin deps (`publish = false`,
  `allow-wildcard-paths`), path-dep version pins bumped, `@tauri-apps/plugin-*`
  npm versions aligned so the Tauri bundle builds, sweep layers 9/10 launch the
  CLI with the test auto-approver and capture output safely.

---

## [1.0.0-beta.4] — 2026-12-29 — Security audit fixes

Full code-audit remediation (critical → low findings) over beta.3.

> **BREAKING — Monero view key/address derivation:** the corrected
> `keccak256(spend) mod l` view-scalar derivation means wallets created on
> beta.1–beta.3 now derive a **different Monero view key and primary XMR
> address** in beta.4+. Funds sent to an old XMR address are **not sweepable**
> by beta.5 — restore from the pre-beta.4 seed/address or use an old build to
> recover them.

### Security
- Auth: production authenticators fail closed (no mock engines in release, no
  `SoftwareAuth` fallback); `get_seed_phrase` deleted; seed/mnemonic wiped on
  lock/auto-lock and kept sealed while locked; `export_seed` always human-
  approved; unlock throttling; `initialize` requires ≥8-char passphrase.
- API surface: unauthenticated HTTP bridge deleted; dev MCP optional
  (`dev-mcp`, no `devtools` in release); split-brain vault fixed; IPC token
  files 0600 atomic, uid-scoped socket, connection/message caps, Origin
  allowlist, bounded dispatch permits.
- Crypto/keystore: deterministic-nonce oracle removed (single-use OsRng
  nonces); IV-length panic fixed; keystore v3 AAD + Argon2 param bounds + real
  password verification; CLSAG verification aligned with monerod; devkey
  overwrite races fixed; ECDSA prehash; redacted secret Debug; Monero view
  scalar = keccak(spend); key-image/subaddress checks; base58 length caps.
- Approvals: gates on `set_beta_gate`, `set_plugin_enabled`, `set_tor_enabled`,
  `broadcast_transaction`, `address_book_add|remove`; digest-verified
  responses; auto-lock cancels pending; richer approval summaries.
- Tor/x402: `socks5h://` everywhere, Tor-proxied x402/updater; x402 nonce
  normalization replay fix, SSRF ranges + DNS pinning + bounded bodies,
  settle-before-serve, simulation + nonce mutex; `x402_pay` never implicit
  mainnet.
- Locked-vault metadata boundary: `vault.status` while locked returns only
  `{initialized, version, locked}` (no accounts/labels/watch-only metadata);
  `vault.list_labels` and `vault.address_book_list` require unlocked +
  capability; UI legacy label migration runs post-unlock.

### Fixed
- EVM: RLP leading-zero r/s + low-S, access lists >55 bytes preserved,
  `max_priority_fee` = tip (2× gas overpay fixed), reverts propagated, EIP-55,
  eth_chainId check, integer balances.
- BTC/LTC: RBF never shrinks recipient + BIP-125 incremental fee,
  `validate_address` no prefix fallback, dust/fee caps, witness_utxo checks,
  finalize verifies partial sigs, LTC legacy prevout from raw tx.
- XMR: log-gamma `exp()` decoy ages (wallet2 distribution), HF12 ≥2 outputs +
  shuffle, key-image/reorg/lookback, timestamp `unlock_time`, balance
  semantics, protocol prefix tables, fee units.
- lws-server view-key verification + scan bounds; xmr-host archive/binary hash
  verification + RPC login/proxy; mcp-server grant read O_NOFOLLOW/uid; relay
  fail-closed allowlist, argv origin, mutexed framing; browser extension
  origin checks + EIP-6963 + id echo.
- UI: secret log redaction, worker fail-closed, hold-to-sign cancel paths,
  deep-link validation/poison guard, clipboard clear, EIP-681 token QR,
  per-network portfolio + dynamic decimals, security-lock listener, WS-close
  pending rejection, Tauri command auth, capability prune, crash-report
  hardening.
- Build: `[lints] workspace = true` across crates; deny.toml strict; single
  wasm; portable tauri dev script; SECURITY.md counts.

---

## [1.0.0-beta.3] — 2026-12-29

### Security (Phase-1A audit: C-1, C-2, C-6, C-7, H23, H24)
- **C-1 fail-closed auth:** `auth-core` adds `UnavailableEngine` /
  `UnavailableFido2Authenticator`; production `VaultState::default()` uses them
  instead of mock engines. `biometric_unlock_vault` fails closed on
  unsupported/failed verification (never unlocks, never mints a capability) and
  `confirm_hardware` no longer falls back to unauthenticated SoftwareAuth.
- **C-2 seed handling:** `get_seed_phrase` deleted from Tauri commands/handler
  registration; `Vault::lock_and_wipe` zeroizes and clears plaintext
  seed/mnemonic (Tauri lock + auto-lock guard); `try_restore` keeps only the
  sealed blob while locked and unlock re-derives/hydrates plaintext after
  verification; `vault.export_seed` now requires explicit human approval
  (`approval::request_and_wait`, "Export recovery seed phrase") on top of
  unlock + capability; `vault.unlock` throttles failed attempts (3 failures →
  1s doubling to 30s cap, reset on success) and rejects an empty passphrase
  for passphrase-protected wallets; `vault.initialize` / `Vault::initialize`
  require an 8-character minimum passphrase (`-32602 passphrase too short`),
  with onboarding validation + MockIpcClient parity updated.
- **C-6 dev-only MCP:** `tauri-mcp` is an optional desktop dependency behind
  the non-default `dev-mcp` feature; `features = ["devtools"]` removed from
  `crates/tauri-mcp/Cargo.toml` so release builds do not compile tauri devtools.
- **C-7 delete unauthenticated HTTP bridge:** removed `ipc-core::http_bridge`
  and `vault-core::vault_bridge` (and its axum/async-trait deps); the headless
  CLI rejects `--http-port`.
- **H23 single shared vault:** removed the duplicate `biometric_unlock_vault`
  registration and `unsafe std::env::set_var("TMPDIR", …)`; the app cache dir
  is passed explicitly to IPC token resolution; cold start restores the shared
  `Vault` in place and `launch_ipc_server` binds that same vault (users land on
  `/lock`, tokens minted on unlock work over WS IPC); unlock paths no longer
  swap in a new vault and imported vaults rebind the IPC server.
- **H24 hardening:** `export_current_keystore` accepts a plain filename only
  and writes atomically with 0600 under `<data_dir>/exports/`; `try_restore`
  honors `encrypted_seed` (fixes `open_vault_from_*`); removed the 64-bit
  isolation-key log and unregistered `__get_isolation_key`. Regression tests:
  `vault-core/tests/split_brain.rs`, `seed_export_watch_only` approval
  allow/deny, `capability` throttle/passphrase-policy tests, `commands.rs`
  fail-closed engine + path/export tests.

### Licence
- Relicensed from BUSL-1.1 to **dual Apache-2.0 OR GPL-3.0-or-later** (full open
  source); `LICENSE` rewritten, `LICENSE-APACHE` + `LICENSE-GPL` added.

### Added (post-beta.2)
- Opt-in fiat price display (CoinGecko, Tor-proxied when Tor enabled, 5-min
  cache, source + timestamp + stale marker; hidden when off)
- CI: release clippy gate aligned with the local gate; rustflags override;
  root-only migrate test made portable; RUSTSEC-2026-0370..0372 ignored
  (unmaintained zvariant/zbus_names via keyring, no safe upgrade)

### Added
- **Opt-in fiat price display** — `vault-store` adds the encrypted
  `fiat` section (`FiatSettings {enabled: bool, currency: "usd"}`, default
  disabled) with `fiat_settings()` / `set_fiat_settings()` and typed
  `price_cache` helpers (`PriceCache {fetched_at, source, prices:
  {bitcoin?, litecoin?, ethereum?, monero?}}`); `SECTIONS` now has seven
  entries. `vault-core` adds `fiat::PriceService`: when the opt-in toggle is
  on it fetches the keyless CoinGecko simple-price endpoint
  (`ids=bitcoin,litecoin,ethereum,monero&vs_currencies=usd`), caches for
  `PRICE_TTL_SECONDS = 300`, refetches on demand when stale or `force`, and
  wraps the reqwest client with the `socks5h://127.0.0.1:<port>` Tor proxy
  when Tor is enabled (same `TorController::proxy_url()` the plugins use;
  direct otherwise). Fetch/store errors are non-fatal (stale cache or empty
  prices) and no request is made while disabled. The fetcher and clock are
  injectable via `PriceService::with_fetcher` / `with_clock`. IPC:
  `vault.get_fiat_settings` (Open → `{enabled, currency}`),
  `vault.set_fiat_enabled {enabled}` (`Requires(BiometricUnlocked)`,
  persists the encrypted preference) and `vault.get_fiat_prices {force?}`
  (Open → `{enabled, currency, fetched_at, source, stale, prices: {btc_usd?,
  ltc_usd?, eth_usd?, xmr_usd?}}`; prices are public market data, so the
  read is Open like `vault.get_tor_status`). `AUTH_TABLE` now has **43
  methods (16 Open / 27 BiometricUnlocked)**;
  `register_vault_handlers_with_fiat_persistence` injects a test
  `PriceService`. Desktop: vault wrappers/types/MockIpcClient (43 methods,
  deterministic fake prices)/demo; Settings → General gains the opt-in
  `Show fiat prices` switch with CoinGecko source, relative age, fetched_at
  UTC timestamp, stale badge and non-fatal error handling; Home shows
  `≈ $` portfolio total and per-chain equivalents with
  `CoinGecko · N min ago` + stale marker only while enabled and priced, and
  hides them when disabled/unavailable; the Account overview and the Send
  amount step (native sends) show the same `≈ $` line with provenance. Tests:
  `vault-store` fiat
  settings/cache encrypted round-trip + malformed-section corrupt;
  `vault-core` `fiat::tests` (CoinGecko parse, TTL/force cache, disabled
  no-fetch, Tor proxy forwarding, non-fatal errors, malformed fallback),
  `tests/fiat.rs` (Open reads, locked `-32002`, encrypted persistence, TTL,
  force, error recovery, Tor socks5h proxy, standard shape); auth/registry/
  MCP counts updated (43); UI tests for `fiat` helpers, GeneralPanel toggle/
  provenance/stale/hidden/error, WalletHome total/chain fiat/hidden/stale,
  vault fiat wrappers, MockIpcClient 43-method parity, demo sample state,
  Account overview fiat display and AmountStep fiat line.
- **Truthful Tor SOCKS5 proxy wiring** — `workspace` `reqwest`
  now enables the existing `socks` feature; `wallet-plugin` adds
  `normalize_socks5_proxy` (bare/`socks5://` → `socks5h://` remote DNS) and
  the default-no-op `WalletPlugin::set_socks5_proxy` / `socks5_proxy` methods,
  implemented by plugin-btc, plugin-ltc, plugin-evm and plugin-xmr (every
  per-call reqwest client — Esplora, EVM JSON-RPC, XMR daemon/LWS/decoy
  requests — is built with the configured proxy; plugin-ltc gained the proxy
  field and client builder it was missing). `PluginHost` stores the active
  proxy, applies it to every registered plugin and to plugins registered
  later (`set_tor_proxy`/`tor_proxy`). `vault-core::tor::TorController`
  replaces the `AtomicBool`-only flag: persists the preference at
  `<data_dir>/tor.json` (atomic 0600 `{"enabled": bool}`), applies/clears the
  proxy on the plugin host, best-effort supervises `tor-daemon` (`arti`)
  in the background, and reports honest status
  `{enabled, wired, proxy, daemon_running, last_error?}` where `wired` is
  true for this build and `daemon_running` is a live loopback probe of the
  SOCKS port (false whenever no daemon is listening; enabling without `arti`
  still records the preference + proxy but reports the missing-daemon error
  instead of claiming protection). New IPC methods: `vault.get_tor_status`
  (`AuthRule::Open`, params ignored, returns the status above) and
  `vault.set_tor_enabled` (`Requires(BiometricUnlocked)`, `{enabled: bool}`,
  persists, applies/clears plugin proxies, returns status; non-bool `-32602`,
  persistence failure `-32000`). `AUTH_TABLE` now has **40 methods (16 Open /
  24 BiometricUnlocked)**; `vault_core::Vault` exposes `set_tor_enabled`
  → status, `tor_status`, `tor_enabled`, shares its controller with the WS
  lifecycle registration, and Tauri `toggle_tor` delegates and reports the
  real `VaultStatus.tor_enabled`/debug-report value. MCP
  `KNOWN_METHODS`/`PROTECTED_METHODS`, registry tests and docs
  (`AGENT-API.md`, `ARCHITECTURE.md`, `README.md`) updated. Tests:
  `plugin-btc` fake-SOCKS5-server test proving the reqwest client hands the
  hostname to the proxy (`socks5h`) plus proxy toggle/normalisation tests in
  all four plugins; `wallet-plugin` normalisation tests; `vault-core` host
  stub-plugin propagation test, `tor::tests` (default status, toggle +
  persistence + reload, missing-`arti` honest state), and
  `vault-core/tests/tor_proxy.rs` (Open status default, locked `-32002`,
  enable applies proxy to btc/ltc/evm/xmr + persists `tor.json` 0600, reload
  sees enabled, toggle-off clears, non-bool `-32602`, persisted preference
  applied at handler registration). **Honest proof boundary:** the fake
  SOCKS5 handshake proves reqwest routes through the configured proxy; a real
  end-to-end Tor circuit is not verified in default CI (no `arti`/Tor binary
  or network) and remains the `#[ignore]`d real-binary test in
  `tor-daemon/tests/tor_real_circuit.rs`.
- **Pending-transaction tracking backend** — `vault-store` adds the
  encrypted `pending_txs` section (`PendingTxEntry {txid, network, address,
  kind: native|token|multisig|replace, amount?, asset?, created_at, status:
  pending|confirmed|dropped, last_checked}`, serde lowercase enums, `asset`
  accepts a `token` alias) with typed helpers `pending_txs()`,
  `add_pending_tx` (replaces an existing row for the same txid),
  `update_pending_tx` and `remove_pending_tx`, following the `address_book`
  array pattern (atomic encrypted save, malformed section → `Corrupt`).
  `vault-core` best-effort records an entry after a successful broadcast
  through `vault.broadcast_transaction` (optional `from`/`address`, `amount`,
  `asset`/`token`, `kind` metadata; a stored multisig owner address tags
  `multisig`; covers the multisig finalize → broadcast flow),
  `vault.send_transaction` (`native`), `vault.send_token` (`token`,
  `asset=token`), and `vault.replace_transaction` with `broadcast: true`
  (`replace`); a store failure is logged and never fails the broadcast. New
  IPC methods: `vault.list_pending_transactions` (Protected, mirrors
  `vault.get_transaction_history`; returns `{entries: [...]}` newest first,
  reconciles each `pending` entry against the routed plugin's
  `get_transaction_history(network, address)` — matching txid `Confirmed`
  with ≥1 confirmation → `confirmed`, `Failed` → `dropped`, per-entry
  reconcile errors non-fatal with `last_checked` stamped — prunes entries
  older than 7 days, persists changes) and `vault.remove_pending_transaction`
  (Protected, `{txid}`, unknown txid `-32602`, returns `{success: true,
  txid}`). `AUTH_TABLE` now has 38 methods (15 Open / 23 BiometricUnlocked);
  MCP `KNOWN_METHODS` / `PROTECTED_METHODS`, registry tests and docs
  (`AGENT-API.md`, `ARCHITECTURE.md`, `README.md`) updated. Tests:
  `vault-store` unit tests for the pending helpers and
  `vault-core/tests/pending_txs.rs` (broadcast paths record entries,
  encrypted-at-rest check,
  persist/reload, pending → confirmed and failed → dropped reconciliation,
  non-fatal reconcile errors, 7-day TTL pruning, remove unknown `-32602`,
  auth levels/locked behaviour, broadcast succeeds when recording fails).
- **Encrypted account labels & address book** — `vault-store`
  now has typed helpers over the encrypted `store.enc` sections:
  `labels` (`{account_id: label}` map: `labels()`, `set_label`) and
  `address_book` (`AddressBookEntry {id, network, address, name, created_at}`
  array: `address_book()`, `upsert_address_book_entry` deduping on
  network+address and preserving id/created_at, `remove_address_book_entry`).
  `vault-core` opens the store through `SeedPersistence` (same data dir +
  device key as the seed, AES-256-GCM `GBAF`, atomic save; reads of a missing
  store do not create key material, writes always encrypt under the device
  key — no plaintext fallback) and adds IPC methods: `vault.set_account_label`
  (`Requires(BiometricUnlocked)`, `{account_id, label}`, trims, max 64 chars,
  empty clears, returns `{account_id, label}`), `vault.list_labels`
  (`AuthRule::Open`, returns `{labels: {account_id: label}}`),
  `vault.address_book_add` (`BiometricUnlocked`, `{network, address, name}`;
  validates network/address through the routed plugin, trims name 1..=64
  chars, dedupes same network+address by updating the name, deterministic
  16-hex SHA-256 id, persists, returns entry), `vault.address_book_list`
  (`Open`, `{entries: [...]}` sorted by name) and `vault.address_book_remove`
  (`BiometricUnlocked`, `{id}`, unknown id `-32602`, returns `{success,
  id}`). That packet brought `AUTH_TABLE` to 36 methods (15 Open / 21
  BiometricUnlocked);
  MCP `KNOWN_METHODS` / `PROTECTED_METHODS`, registry tests and docs
  (`AGENT-API.md`, `ARCHITECTURE.md`, `README.md`) updated. The Tauri
  `rename_account` stub lives in `apps/desktop` and was left untouched (the UI
  packet wires it to `vault.set_account_label`). Tests:
  `vault-core/tests/labels_address_book.rs` (label set/list/clear + reload,
  encrypted-at-rest plaintext checks, validation `-32602`, locked `-32002`,
  Open vs protected, address book add/list/remove/dedupe, unknown id).
- **Ledger hardware accounts (L2: Ethereum address import; device signing not
  yet)** — `wallet-plugin` adds optional `Account.hardware: Option<HardwareInfo
  {kind: String, path: String, pubkey: String}>` (serde-defaulted, omitted from
  JSON when absent) with a serde roundtrip test; `Account` literals across
  workspace crates updated. `vault-core` adds a `LedgerManager` transport
  factory seam (default: real `LinuxHidraw::open()`; new
  `register_vault_handlers_with_ledger` injects a scripted `MockTransport`
  factory in tests) and exposes `vault.ledger_status` (Open, `{available,
  kind: "ledger"}`, presence probe) and `vault.ledger_import_evm_account`
  (`Requires(BiometricUnlocked)`, params `{path? (default m/44'/60'/0'/0/0),
  display? (default false), label?, network? (default ethereum, any EVM
  network)}`) which calls the Ledger Ethereum app `GET_PUBLIC_KEY` through
  `gullbur-ledger`, stores `Account {id: "hw:ledger:<address>", network,
  address, path, label: label or "Ledger <n>", watch_only: false,
  hardware: Some(...)}`, persists it in `accounts.json`, and lists it in
  `vault.status`. Duplicate address → `-32602 account already exists`;
  missing device/device error → `-32000` with the ledger error forwarded; bad
  path → `-32602`. Sending/signing from hardware accounts is explicitly **not
  implemented yet**: `vault.send_transaction`, `vault.sign_transaction`,
  `vault.send_token`, `vault.replace_transaction`, multisig build and host
  build/token/multisig guards reject hardware addresses with `-32000
  hardware-account signing is not implemented yet`. Balances read by address
  as usual. After that packet `AUTH_TABLE` had 31 entries (13 Open / 18
  BiometricUnlocked; the labels/address-book packet above brought it to 36);
  MCP `KNOWN_METHODS` / `PROTECTED_METHODS` and docs
  (`AGENT-API.md`, `ARCHITECTURE.md`, `LEDGER.md` support matrix: L2 done,
  L3 device signing requires physical-device testing) updated. Tests:
  `vault-core/tests/ledger_accounts.rs` with a `MockTransport` fake device
  (status absent/present, import metadata persisted + reload, defaults,
  duplicate `-32602`, locked `-32002`, params/bad-path mapping, NoDevice and
  status-word forwarding, send/sign/build/replace/token/multisig guards).
- **BTC P2WSH multisig in the vault (no UI)** — new `wallet-plugin` trait
  methods `create_multisig(network, m, pubkeys)`,
  `build_multisig_spend(spec, to, amount, fee, network)`,
  `sign_multisig_psbt(psbt, signer, key_index, network)` and
  `finalize_multisig_psbt(psbt)`. Packet 2 wires them
  through the vault: `PluginHost` proxies all four and stores a created
  descriptor as a watch-only account carrying optional `multisig` metadata
  (`MultisigInfo {m, n, pubkeys: [hex], witness_script: hex}`; omitted from
  JSON when absent so existing accounts are unchanged). New IPC methods:
  `vault.create_multisig {network, m, pubkeys: [hex33…], label?}`
  (`Requires(BiometricUnlocked)`, validates via the plugin, returns
  `{spec, account}` and lists the account in `vault.status`);
  `vault.build_multisig_spend {network, multisig_address, to, amount, fee}`
  (`Requires(BiometricUnlocked)`, recovers the spec from the stored address,
  `-32602` for an unknown/non-multisig address, returns `{psbt_hex}`);
  `vault.sign_multisig_psbt {network, psbt_hex, account_index?}`
  (`Requires(BiometricUnlocked)`, derives a `LocalSigner` from the seed at the
  key index, approval-gated when an extension `origin` is present, returns
  `{psbt_hex}`); and `vault.finalize_multisig_psbt {network, psbt_hex}`
  (pure PSBT→raw-tx, `AuthRule::Open`, returns `{tx_hex}` ready for
  `vault.broadcast_transaction`). `AUTH_TABLE` now has 29 methods (12 Open /
  17 BiometricUnlocked). MCP `KNOWN_METHODS` / `PROTECTED_METHODS` /
  `ORIGIN_METHODS` mirror the table. Tests: vault-core multisig IPC suite with
  a stub plugin (watch-only + metadata storage, status listing, spec recovery,
  unknown address `-32602`, PSBT hex passthrough, `LocalSigner` key index,
  origin approval denial/approval, locked `-32002`, Open finalize, 29-method
  registry), plus wallet-plugin Account metadata serde roundtrip.
- **ERC-20 tokens + read-only contract calls (EVM)** — new default-`Unsupported`
  `WalletPlugin` methods `token_metadata(token, network)`,
  `token_balance(token, owner, network)`, `build_token_transfer(token, from,
  to, amount, network)` and `eth_call(to, data, network)`; plugin-evm
  implements them with in-crate ABI helpers (`name()` 0x06fdde03, `symbol()`
  0x95d89b41, `decimals()` 0x313ce567, `balanceOf(address)` 0x70a08231,
  `transfer(address,uint256)` 0xa9059cbb), `eth_call`-based metadata and
  balances, and an unsigned EIP-1559 token transfer whose calldata carries
  `transfer(address,uint256)` with `value = 0`; it is signed/finalised by the
  existing signer path (which now strips long-list RLP headers correctly so
  calldata-bearing transactions sign like plain ones). New IPC methods:
  `vault.token_metadata` (Open), `vault.token_balance`
  (`Requires(BiometricUnlocked)`, mirrors `get_balance`), approval-gated
  `vault.send_token` (`Requires(BiometricUnlocked)`, `{network, token, from,
  to, amount, origin?, account_index?}` → `{txid, raw_tx_hex, network}`) and
  `vault.eth_call` (Open, returns `{result}` hex). `AUTH_TABLE` now has 25
  methods. Desktop capabilities page adds a Tokens card (add token by
  contract, per-account balances + refresh, hold-to-sign token send) and a
  Contract call card; `MockIpcClient` handles the four methods. Tests:
  plugin-evm mock-RPC token flow (decode final raw tx selector/args/recipient/
  value 0), ABI unit tests, vault-core token handler/approval/denial/
  watch-only/unsupported cases, and desktop vitest coverage.
- **Opt-in RBF and fee bump (BTC/LTC)** — BTC and LTC builders set input
  `nSequence = 0xfffffffd` (BIP-125 opt-in RBF, locktime 0). New
  `WalletPlugin::bump_fee(tx, signer, account_index, network, fee_rate?)`
  (default `Unsupported`) decodes a finalized tx, requires every input to
  signal RBF (`transaction does not signal replace-by-fee`), fetches prevout
  value/script from Esplora `GET /tx/{prev_txid}`, computes the higher target
  fee (`fee_rate × vsize`, or +25%/≥1 sat/vB when omitted), shrinks an output
  that stays ≥ dust (`no change output large enough to absorb fee bump`),
  rebuilds PSBT v0 with the original sequences, and re-signs/finalizes with
  the account signer. New approval-gated `vault.replace_transaction`
  (`Requires(BiometricUnlocked)`, params `{network, tx_hex, fee_rate?,
  account_index?, broadcast?}`) returns `{replacement_tx_hex, broadcasted}`;
  `broadcast: true` also relays via the plugin and returns `txid`.
  `AUTH_TABLE` now has 21 methods. Tests: mock-Esplora bump/reject cases for
  BTC+LTC, `vault.replace_transaction` approval/unsupported/auth cases, and
  ignored live `btc_regtest_rbf_flow` (original replaced in mempool, one block
  mined, only replacement confirmed); the local regtest Esplora shim now serves
  `GET /tx/{txid}` with `scriptpubkey`.
- **Seed export and watch-only accounts** — new `vault.export_seed`
  (`Requires(BiometricUnlocked)` + capability token) returns
  `{mnemonic, seed_hex}` for the 64-byte BIP-39 seed (`-32000` before
  initialization; never logs secret values); new
  `vault.add_watch_only_account` validates the network and address through
  the routed plugin (`-32602` when invalid), persists an address-only account
  (`watch_only: true` in `accounts.json`), and is included by `vault.status`;
  all send/sign/build paths refuse a watch-only source with `-32000
  watch-only account cannot send`. `AUTH_TABLE` now has 20 methods. Desktop:
  "Backup & export" card on Capabilities (1.5 s hold-to-reveal, 30 s
  auto-hide, 30 s clipboard clear, loud warning, unlock-needed error) and
  "Watch-only accounts" card (network + address + optional label, Watch-only
  badge), plus a send-flow block when the source is watch-only.
- **x402 payments in the vault** — new approval-gated `vault.x402_pay` IPC
  method (AUTH_TABLE, requires `BiometricUnlocked` + capability
  token): fetches an http(s) URL, parses a `402` challenge (v2
  `PAYMENT-REQUIRED` or v1 body), always queues an approval request
  (`origin = x402:<host>`, method `vault.x402_pay`, summary with url/amount/
  asset/network/payTo/description, digest over the selected terms), derives
  the EVM key at `m/44'/60'/0'/0/0` after approval, signs the EIP-3009
  authorization, retries once with `PAYMENT-SIGNATURE` / `X-PAYMENT`, and
  returns `{status, body, paid, payment, settlement_header, url}`. Non-402
  responses return `paid: false`; workspace `plugin-evm` now supports
  `base-sepolia` (chain id 84532, RPC `https://sepolia.base.org`, testnet).
- **Beta gate for mainnet** — the IPC dispatch guard refuses any call whose
  `network` resolves to a mainnet `NetworkSpec` (`is_testnet == false`) with
  `-32001` (`data.beta_gate = "mainnet_locked"`, message = shared notice +
  mainnet confirmation hint) until the user acknowledges the beta warning.
  Testnet/regtest networks and unknown ids pass through. State is persisted
  in `<home>/.gullbur/beta-gate.json` (`{"mainnet_acknowledged": false}`,
  atomic 0600; missing/invalid -> false). New IPC methods
  `vault.get_beta_gate` (Open) and `vault.set_beta_gate` (Requires
  BiometricUnlocked) bring `AUTH_TABLE` to 17 methods; test-only seam
  `GULLBUR_BETA_GATE_BYPASS=1|true`. Desktop UI: Beta gate card on
  Capabilities, separate `/beta-gate` confirmation page, and a blocking
  mainnet warning dialog with "Do not warn me again" leading to that page.
- **UI rebuilt from scratch** on SvelteKit + adapter-static: lock screen,
  onboarding/seed confirmation, wallet home, receive, send with hold-to-sign
  confirm, capability-matrix surface, and a static web demo target
  (527 component tests; design-token lint).
- **Trust evidence chain** — four `TrustEvidence` emitters and the trust-fact
  contract (`vault-trust` crate, core's trust module in `vault-core`).
- **Per-call capability tokens** — a 32-byte token minted at unlock, checked by
  the dispatch guard on every protected call (constant-time compare, max 8
  live, revoked on lock); default-deny `AUTH_TABLE` with a registry test; IPC
  over a unix socket in a 0700 directory with `SO_PEERCRED` uid check.
- **One encrypted store** with migrations and legacy-KDF reseal.
- **`SignerHandle`** (`crypto-core`): secp256k1 plus the Monero family
  (`monero_keys`, `monero_clsag_sign`, `monero_view_key`); legacy seed-based
  plugin trait methods removed.
- **Capability matrix** — 24 cells (4 chains × 6 capabilities).
- **External binary plugins** (`fpi-jsonrpc-1`): `plugin-manifest`
  `[binary]` spec (relative executable, sha256 pin), `plugin-remote`
  `RemotePlugin` over line-delimited JSON-RPC on stdio (balance, history, fee
  estimate, address validation; opt-in `broadcast`; detached ed25519
  `plugin.toml.sig` + `trusted-keys.txt` trust chain; fail-closed host-call
  channel).
- **Plugin management surface + approval-gated external-plugin signing** —
  `vault.list_plugins` and `vault.set_plugin_enabled` (atomic 0600
  `plugins/disabled.txt`, per-plugin signature status), and the vault-side
  `host.sign_request` handler that builds, signs and finalises with the
  built-in plugin only after explicit user approval (no seed or signer bytes
  leave the vault).
- **Legacy data-dir migration** — on first start, if `~/.gullbur` does not
  exist, the pre-rename legacy dot-directory is copied once via `~/.gullbur.migrating` + rename
  (file/dir modes preserved, symlinks skipped); the legacy directory is left
  in place and an existing `~/.gullbur` is never overwritten or merged.
- **Dev and agent MCP servers** (`GULLBUR_DEV_MCP=1`, `GULLBUR_AGENT_MCP=1`)
  with 0600 capability files and approval watcher/grant flow.
- **Monero sendable end to end without monero-wallet-rpc**: own transaction
  builder (Bulletproofs+, RCT type-6, CLSAG, real one-time keys), local
  view-key scanner, own LWS backend (`crates/lws-server`, `gullbur-lws`),
  device-key-encrypted scan state (`xmr-scan-state.enc`, atomic 0600), gamma
  recent-output decoy selection, daemon failover with retries and max-tip
  height across alternates.
- **Modularization**: `vault-approval`, `vault-store`, `vault-trust`,
  `session-policy`, `vault-capability`, `xmr-host`, `plugin-remote` crates;
  `ipc_handlers` split per feature; `vault-core` re-exports keep all
  `vault_core::*` paths working.
- **Test system**: tiered checks covering formatting, workspace tests,
  dependency policy/SBOM, ignored-test hygiene and all-variants release gates.

### Changed
- IPC WebSocket requests are dispatched concurrently per connection, so a slow
  chain scan no longer blocks other requests on the same socket.
- Approval: hard timeout (120 s default, typed `-32003 approval_timeout`),
  pending approvals cancelled on lock, one shared approval path and a single
  digest rule for transactions, typed data and messages.
- XMR: ring size 16 (HF v15 `min_mixin`), broadcast via
  `POST /send_raw_transaction`, txid derived locally when the daemon omits it.
- Workspace version `1.0.0-beta.1`; version agreement is checked across
  Cargo/package.json/tauri.conf.json/Cargo.lock.

### Fixed
- **`vault.initialize` now persists the sealed seed.** The IPC handler
  seals `{seed, mnemonic}` with the vault's device-key provider and writes the
  atomic 0600 `keystore` like `Vault::initialize`; a fresh vault on the same
  data dir restores, unlocks with the same mnemonic+passphrase, and sees the
  accounts. Test: `vault-core/tests/initialize_persistence.rs`.
- **Approval is mandatory for capability-authenticated value-moving
  calls.** `sign_transaction`, `send_transaction`, `replace_transaction`,
  `send_token` and `sign_multisig_psbt` require approval whenever `origin` is
  present or the request carries a validated capability token (synthetic
  origin `ipc:capability`); omitting `origin` no longer bypasses the prompt.
  Tests: `approval_capability.rs`, plus capability-without-origin cases in
  `tokens.rs`, `multisig.rs`, `replace_transaction.rs`.
- **`vault.x402_pay` SSRF egress policy.** HTTPS required (HTTP loopback
  only when `GULLBUR_X402_ALLOW_LOOPBACK=1` for tests), DNS resolution checks
  every address and rejects loopback/private/link-local/multicast/broadcast/
  unspecified (literal IPs and IPv4-mapped IPv6 included), and redirects are
  disabled. Tests: `x402_ssrf.rs` and `x402_pay.rs`.
- **XMR binary downloader fails closed.** Empty platform SHA-256 pins
  are rejected (`no pinned SHA-256 for this platform`) before any download;
  an existing cached binary is re-hashed before reuse and a mismatch deletes
  the cache and errors. `x86_64-linux` is currently the only pinned platform,
  so Android/macOS refuse to download until their pins are filled. Tests:
  `downloader.rs` `empty_pin_is_rejected_before_any_download`,
  `cached_binary_with_mismatched_hash_is_rejected_and_removed`.
- XMR stagenet sends: daemon RPC retries with backoff, 100k-block output
  distribution window, legacy URI endpoints for `get_outs`/`get_transactions`,
  decoy selection that passes monerod's `tx_sanity_check`.
- Integration tests bounded so they never wait on live chain scans.

---

## [0.0.2] — 2026-08-17 (pre-release)

> Pre-beta snapshot. Not published. Reclassifies all earlier dev releases as
> pre-release; public cadence reserved for 0.1.0-beta onward.

### Added
- **Litecoin testnet3/testnet4 split** — `litecoin-testnet` now exposes explicit
  `litecoin-testnet3` and `litecoin-testnet4` network specs (plus a backward-
  compatible alias). Testnet3 → `/testnet/api` (Esplora), testnet4 →
  `/testnet4/api`. Both derive the same legacy P2PKH `m/n` address.
- **LTC regtest E2E test** — proves sign → broadcast → confirm on a local
  `litecoind` regtest node (real consensus validation, txid `56992f8c…`).
- **LTC live-testnet3 broadcast test** — ignored-by-default test for the public
  testnet chain.
- **XMR configurable daemon endpoints + failover** — per-network ordered list of
  daemon JSON-RPC URLs (defaults to verified live `node.monerodevs.org`), with
  automatic failover on the next endpoint when one is unreachable. Applies to
  broadcast, fee estimation, and decoy selection.

### Fixed
- LTC address helpers now accept the split testnet3/testnet4 network ids (they
  previously only matched the old `litecoin-testnet` alias).

### Changed
- `cargo fmt` applied across the workspace; `STATE.md` refreshed to current HEAD.
- Documented that `monero-wallet-rpc` needs a **P2P** daemon (not JSON-RPC), and
  that public stagenet/testnet P2P nodes are not reliably available (2026-08);
  mainnet P2P verified live. Override via `with_daemon` or a local
  `monerod --stagenet`.

### Known limitations (honest status)
- **LTC public testnet relay is NOT yet proven.** Signing + broadcast are
  verified on a **local regtest** node; we have not yet received a testnet LTC
  payout that lands on the public testnet3/4 chain. Community testnet sends to
  the address in `TESTING.md` will help close this.
- **XMR stagenet balance/history** requires a P2P stagenet daemon; verification
  via a local pruned `monerod --stagenet` is in progress.
- CypherFaucet tLTC does **not** propagate to the public testnet chain (its
  explorer is a `.onion`); avoid it for public testing.

### Security / licensing
- Source-available under BSL-1.1 during beta; converts to Apache-2.0 at the
  Change Date (target v1.0). See `LICENSE`.

---

## [0.1.0-beta.1] — 2026-08-13 (public staging)

Initial staging build. Core crypto across Bitcoin, Ethereum, Monero, Litecoin.
E2EE IPC, WASM key isolation, Argon2id encrypted seed/accounts, biometric +
FIDO2 seams, Tor SOCKS5, accent-theme UI. 314+ workspace unit tests, 248
frontend Svelte tests, full 13-layer sweep, Linux AppImage/.deb + Android
APK/AAB.

See `STATE.md` for the detailed feature/batch history.

---

<!-- Release compare template (fill in at first public release):
[0.1.0-beta.2]: https://github.com/MarcusBrammeier/gullbur-enclave/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/MarcusBrammeier/gullbur-enclave/releases/tag/v0.1.0-beta.1
-->