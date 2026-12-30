# Security

> **Beta software (`v1.0.0-beta.8`).** Gullbúr Enclave has not been externally
> audited and mainnet flows are not live-proven. Use testnets and local regtest
> chains.

## Threat model summary

The design treats the local user account as the primary trust boundary: another
process running as the same user may reach the IPC socket (subject to
`SO_PEERCRED` UID equality, `0700` dir confinement, and token auth), but must
not be able to read the seed, widen its own capability scope, or sign/mutate
sensitive state without explicit human consent.

### Key boundaries

- **Seed at rest (`GBKF` v3):** `keystore` is sealed with Argon2id (bounded
  `m_cost`, `t_cost`, `p_cost`) and a device key (OS keychain; `keystore.key`
  mode `0600` fallback created via write + fsync + `hard_link`). The `GBKF` v3
  envelope binds the 14-byte header (`magic || version || m_cost || t_cost ||
  p_cost`) into AES-GCM AAD. Legacy `GBKF` v2 blobs remain readable and
  auto-upgrade to v3 on re-seal (`maybe_reseal_legacy_envelope`).
- **Seed in use:** the seed never leaves the vault process. Plugins receive
  `&dyn SignerHandle` and key paths only. `LocalSigner` zeroizes its seed on
  drop, uses single-use `OsRng` nonces in a bounded `NonceTable` (256 entries,
  64-byte label cap), rejects non-canonical scalars, and verifies returned
  signatures.
- **Seed wiped while locked:** `Vault::lock_and_wipe` and auto-lock zeroize
  and clear plaintext `seed` and `mnemonic` from memory, keeping only the
  sealed blob on disk. `vault.export_seed` never falls back to unsealing disk
  after a lock event (fails closed with `-32002`).
- **Non-seed state (`GBAF` v2):** `vault-store` (`store.enc`) binds the
  17-byte header (`magic || version || nonce`) into AES-GCM AAD, runs
  gap-checked transactional migrations on a cloned document, and serializes
  atomic saves with an OS advisory lock (`flock`, kernel-released on crash).
- **Seed export & watch-only accounts:** `vault.export_seed` requires an
  unlocked vault, scoped capability token, and unconditional human approval.
  Watch-only accounts hold addresses only; every send/sign/build path rejects
  them (case-insensitive Bech32 & EVM matching).
- **Monero scan state:** encrypted at `xmr-scan-state.enc` (`0600`, AES-256-GCM
  with AAD). In default local-scan mode, view keys stay in process. Opt-in LWS
  mode (`gullbur-lws`) verifies `view_key * G == address.public_view_key`, uses
  constant-time view-key comparison, enforces scan/proxy rate limits, and
  supports `socks5h://` daemon proxying.

### Authentication & authorization

- **Fail-closed authenticators:** production builds wire `UnavailableEngine`
  and `UnavailableFido2Authenticator` (no mock engines in release, no
  unauthenticated `SoftwareAuth` fallback).
- **Passphrase & unlock throttling:** `vault.initialize` requires an ≥8-char
  passphrase and refuses to overwrite an existing on-disk keystore.
  `vault.unlock` rejects empty passphrases for protected wallets and applies
  exponential backoff (3 failures → 1 s doubling to 30 s cap).
- **Default-deny `AUTH_TABLE`:** 43 permitted `vault.*` methods — **16 Open /
  27 BiometricUnlocked** (`crates/vault-core/src/ipc_handlers/auth.rs`).
  Unlisted methods are refused with `-32002`. Locked `vault.status` returns
  only `{initialized, version, locked}`; `vault.list_labels` and
  `vault.address_book_list` require unlock + capability.
- **Method-scoped capability tokens (`vault-capability`):** 32 random bytes,
  constant-time compare, max 8 live, 12-hour TTL, revoked on lock/auto-lock.
  Every token carries an explicit method allow-list enforced via
  `verify_for_method` (`issue()` defaults to `DEFAULT_SESSION_METHODS`;
  `issue_scoped()` narrows grants; agent grants are read-only scoped).
- **Approval queue (`vault-approval`):** value-moving and security-policy
  methods (`send_transaction`, `sign_transaction`, `replace_transaction`,
  `send_token`, `sign_multisig_psbt`, `broadcast_transaction`, `create_account`,
  `export_seed`, `x402_pay`, `set_beta_gate`, `set_tor_enabled`,
  `set_plugin_enabled`, `address_book_add`, `address_book_remove`) require
  human approval with a canonical SHA-256 digest over `{method, params}` and a
  hard 120 s timeout. `respond_verified` checks `expected_digest`; auto-lock
  cancels pending requests; `wait_for_approval` re-checks auth *after* approval
  resolves before returning `Approved`.
- **Session keys (`H-13`):** `SessionKeyModule` verifies strict Ed25519
  signatures (`verify_strict`) over canonical `signing_payload`, validates
  decimal/expiry/destination/selector bounds, and tracks nonces against replay.

### Transport & egress

- **Encrypted local IPC:** JSON-RPC 2.0 over WebSocket (Origin allowlist, 64
  connection cap, 8 MiB message cap, bounded dispatch permits) and UID-scoped
  Unix socket (`0700` dir, `SO_PEERCRED` UID match, `0600` `create_new` token
  files). Session encryption uses AES-256-GCM with AAD-capable
  `crypto-isolation` / `crypto-wasm` (keys/plaintexts zeroized). The plaintext
  IPC path is compile-gated behind the non-default `plaintext-dev` feature.
- **Browser extension (`v0.2.0`) & `extension-relay`:** validates sender origin
  in `background.js`, enforces same-window/origin `postMessage`, echoes caller
  `id` with a 180 s timeout, validates browser `argv` origin against a
  fail-closed `--allowed-ids` list, mutex-serializes Native Messaging framing,
  and encrypts/decrypts vault IPC `session_key` frames.
- **`x402` egress policy:** HTTPS only (loopback HTTP test-only in debug/test
  builds), blocks private/loopback/link-local/multicast/reserved IPv4 & IPv6
  ranges, pins resolved DNS addresses (`resolve_to_addrs`), disables redirects,
  routes via `socks5h://` when Tor is on, bounds 402 bodies, never implicitly
  falls back to mainnet, and requires human approval.
- **Beta gate:** mainnet calls fail with `-32001` unless `beta-gate.json` is
  acknowledged (fails closed on contention; `GULLBUR_BETA_GATE_BYPASS` is
  debug/test-only).
- **Tor (`socks5h://`):** applied across all 4 chain plugins, fiat pricing,
  `x402_pay`, `update-checker`, Tauri `simulate_transfer`, `lws-server`, and
  `xmr-host`, with live loopback `daemon_running` probes.

### External plugins (`H-10`)

- Plugins run as separate processes speaking `fpi-jsonrpc-1` over stdio from
  `~/.gullbur/plugins/`.
- **Re-verification on every spawn:** `verify_before_spawn` rejects symlinks
  and path escapes and re-hashes the executable, raw `plugin.toml`, and
  optional detached Ed25519 signature (`plugin.toml.sig` + `trusted-keys.txt`)
  before every lazy launch or respawn.
- **Environment & namespace isolation:** child env is cleared
  (`env_clear()`, `PATH` allowlist only). Built-in plugin IDs and network
  namespaces are reserved so external plugins cannot shadow built-in chains.
- **Host-call bridge:** `HostCallSlot` fails closed (`-32601`), caps calls at 8
  per request / 1 MiB response lines, and `host.sign_request` enforces both the
  approval queue and the mainnet beta gate.

### Supply chain & updates

- Workspace-wide `clippy::unwrap_used = "deny"` and `unsafe_code = "warn"`
  inherited across workspace crates. The remaining `unsafe` uses are scoped,
  documented `#[allow(unsafe_code)]` FFI points (`tor-daemon` process
  signalling, `ipc-core` socket peer-credential lookup) and test-only
  environment overrides.
- `cargo deny check` (`deny.toml`) enforces strict advisory, license, source,
  and wildcard policies.
- **Signed update metadata (`H-22`):** `/releases/latest` only locates the
  immutable `release.json` + `release.json.sig` release assets (URLs checked
  against the GitHub allowlist); `update-checker` verifies the detached
  Ed25519 signature over the exact `release.json` bytes against
  `EMBEDDED_RELEASE_PUBKEY_HEX` before parsing anything, and validates
  `sha256:` asset digests. `GULLBUR_UPDATE_PUBKEY` overrides the key in
  debug/test builds only (release builds always use the embedded key).
  Missing/invalid metadata or signature fails closed.

## Known beta caveats

- No third-party security audit has been performed yet.
- Mainnet behavior (BTC, LTC, EVM, XMR broadcasts) is not live-proven; treat
  beta builds as testnet/regtest software.
- Ledger support is currently L2 (EVM address import with pubkey-to-address
  verification); device signing (L3) is not yet implemented.
- External plugin trust depends on keys in `trusted-keys.txt` and pinned
  SHA-256 hashes.
- The beta gate is a safety notice and speed bump, not a cryptographic barrier.

## Reporting a vulnerability

Report security issues **privately** via GitHub Private Vulnerability
Reporting:

<https://github.com/MarcusBrammeier/gullbur-enclave/security/advisories/new>

Do **not** open a public issue for an unfixed vulnerability. Please include the
version (`v1.0.0-beta.8`), reproduction steps, and impact.