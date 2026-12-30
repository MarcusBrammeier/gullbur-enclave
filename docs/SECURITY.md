# Security

> **Beta software.** Gullbúr Enclave has not been externally audited and
> mainnet flows are not live-proven. Use testnets and local regtest chains.

## Threat model summary

The design assumes the local user account is the trust boundary: malware
running as the same user can talk to the IPC socket (subject to
`SO_PEERCRED` uid equality and token auth), but must not be able to read the
seed or sign without consent.

### Key boundaries

- **Seed at rest:** `keystore` is sealed with Argon2id and a device key
  (OS keychain; `keystore.key`, mode 0600, is the file fallback), written
  atomically (temp + fsync + rename, 0600 from creation). The current `GBKF`
  v3 envelope binds the 14-byte Argon2id header (`magic || version || m_cost
  || t_cost || p_cost`) into the AES-GCM AAD; legacy `GBKF` v2 (no header AAD)
  and pre-v2 HKDF blobs remain readable and are upgraded on re-seal/migration.
  Both the vault lifecycle and the `vault.initialize` IPC handler persist the
  same sealed `{seed, mnemonic}` payload, so IPC wallet creation survives
  restart. On Android a hardware KeyStore-backed provider is injected.
- **Seed in use:** the seed lives only in the vault process. Plugins receive
  `&dyn SignerHandle` and key paths; they never see seed bytes or a raw
  private key. `LocalSigner` zeroizes its seed on drop, and plugins verify
  signatures returned through the handle.
- **Non-seed state:** one encrypted store (`vault-store` → `store.enc`,
  AES-256-GCM `GBAF` v2 envelope binding the 17-byte header
  (`magic || version || nonce`) into the AAD; legacy `GBAF` v1 blobs still
  open and are rewritten as v2 on the next save; `schema_version` +
  transactional migrations; a future version is refused rather than
  rewritten).
- **Seed export & watch-only accounts:** `vault.export_seed` requires an
  unlocked vault + capability token and returns the mnemonic and seed hex to
  the caller only (never logged). Watch-only accounts hold an address only
  (`watch_only: true` in encrypted `accounts.json`); every send/sign/build
  path rejects a watch-only source with `-32000 watch-only account cannot
  send`.
- **Monero scan state:** device-key-encrypted at `xmr-scan-state.enc`; the
  view secret stays in process in the default local-scan mode. The opt-in LWS
  mode and `gullbur-lws` server hold view keys — that trade-off is explicit
  and the server defaults to loopback.

### IPC

- JSON-RPC 2.0 over WebSocket and a unix socket. The socket directory is
  forced to `0700` (existing looser modes are refused), and connections are
  checked with `SO_PEERCRED` (uid must equal the server's) on Linux/Android.
- Client discovery uses short-lived token files under the runtime dir or
  `~/.gullbur/ipc-tokens`.
- **Plaintext path is compile-gated:** the unencrypted IPC transport is only
  built with the non-default `plaintext-dev` cargo feature (or
  `debug_assertions` for tests); release library builds refuse
  `with_encryption(false)`. Only the headless CLI enables
  `ipc-core/plaintext-dev`.
- **Default-deny `AUTH_TABLE`:** the dispatch guard refuses any method absent
  from the 43-entry table (`16` Open / `27` Protected; `-32002`). Protected
  methods require both an unlocked vault and a per-call capability token in
  `params.__capability` (32 random bytes, constant-time compare, at most 8
  live, default 12-hour per-token TTL checked on every validation, revoked on
  lock or auto-lock). Holding an old token does not survive a lock. Each token
  also carries an **explicit method allow-list**: the guard uses
  `verify_for_method` and rejects a valid token presented for a method outside
  its scope exactly like an invalid token (`-32002`, `capability: invalid`).
  `issue()`/`issue_with_ttl()` default to `DEFAULT_SESSION_METHODS` (the
  protected methods the interactive session calls), `issue_scoped()` mints a
  narrower grant, and agent grants are read-only scoped
  (`get_balance`/`get_transaction_history`/`token_balance`).
- **Approval queue:** every state-changing operation goes through
  `request_and_wait` with a hard 120 s timeout and a digest over the canonical
  `{method, params}` actually executed. Value-moving handlers require approval
  whenever `origin` is present or the call is authenticated by a capability
  token; a capability-token call that omits `origin` is gated under
  `ipc:capability` (omitting `origin` cannot skip consent). Denial, timeout and
  lock-cancellation are distinct typed errors; nothing is signed on denial or
  timeout.
- **x402 egress policy:** `vault.x402_pay` requires HTTPS (HTTP only for
  loopback with the test-only `GULLBUR_X402_ALLOW_LOOPBACK=1` env opt-in),
  resolves the host and refuses loopback/private/link-local/multicast targets
  (including literal IPs and IPv4-mapped IPv6), and disables redirects so a
  signed payment header cannot be replayed to another host.
- **Beta gate:** a call whose `network` resolves to a mainnet `NetworkSpec`
  is refused with `-32001` until the beta warning is acknowledged
  (`beta-gate.json`, default locked, atomic 0600). Testnet/regtest and unknown
  ids pass through. A test-only env bypass (`GULLBUR_BETA_GATE_BYPASS`) exists
  and is never set by production code.

### External plugins

- Plugins run as separate processes speaking `fpi-jsonrpc-1` over stdio; they
  are loaded from `~/.gullbur/plugins/`.
- **Pin + confinement:** manifest validation requires a relative executable
  path (no absolute, no `..`) and a 64-hex SHA-256 pin; loading canonicalizes
  the plugin directory and executable, rejects symlink/path escapes and
  non-regular files, and refuses a hash mismatch.
- **Manifest signature:** optional detached Ed25519 `plugin.toml.sig` (128
  hex chars) over the raw manifest bytes, verified against
  `trusted-keys.txt`. A signature that is malformed, tampered, or signed with
  a key not in the trust list is a hard load error (never downgraded to
  unverified). An absent signature loads as `Unverified` and is surfaced on
  the approval prompt.
- **Host-call channel fails closed:** `HostCallSlot` refuses calls with
  `-32601` while empty; calls are bounded by 30 s per socket operation, 150 s
  per handler await, at most 8 host calls per plugin request, and a 1 MiB
  response-line cap.
- **Signing bridge:** `host.sign_request` is implemented in `vault-core` and
  unconditionally approval-gated; the prompt shows the plugin id and manifest
  signature status, and the plugin receives only finalised signed transaction
  bytes — never seed or signer access.

### Supply chain

- Crypto/hash crates must resolve to a single version (dual `sha2` is the one
  deliberate exception, for keystore HKDF); no git sources; every crate
  licensed; no wildcard requirements. Checks run through `cargo deny check`
  (`deny.toml`) for advisories, licences and sources.
- **Signed update metadata:** `update-checker` accepts release metadata only
  with a detached Ed25519 signature (`release.json.sig`, 128 hex or 64 raw
  bytes) over the exact metadata bytes. The key is the embedded
  `EMBEDDED_RELEASE_PUBKEY_HEX` (32-byte key); `GULLBUR_UPDATE_PUBKEY`
  overrides it at runtime. Missing/unparseable key, missing signature or a
  failed verification fails closed (`MissingPublicKey` / `MissingSignature` /
  `InvalidSignature`) before any version or URL is trusted. Asset `digest`
  fields (`sha256:<64 hex>`) are validated and, being inside the metadata,
  covered by the signature. The private signing seed lives only in the
  `GULLBUR_UPDATE_SIGNING_KEY` GitHub secret (see
  [`RELEASING.md`](RELEASING.md)).

## Known beta caveats

- No third-party security audit has been performed.
- Mainnet behaviour (including Bitcoin, EVM and Monero mainnet broadcasts) is
  not live-proven; treat beta builds as testnet/regtest software.
- External plugin trust is only as strong as the keys in `trusted-keys.txt`;
  an unsigned plugin loads with a warning.
- The beta gate is a speed bump and a notice, not a security control.
- Mobile builds inject a platform key provider; desktop relies on the OS
  keychain with a 0600 file fallback.

## Reporting a vulnerability

Please report security issues **privately** through GitHub private
vulnerability reporting:
<https://github.com/MarcusBrammeier/gullbur-enclave/security/advisories/new>
(do not open a public issue for an unfixed vulnerability). Include the version
or commit, reproduction steps, and impact.
