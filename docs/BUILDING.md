# Building

## Prerequisites

- **Rust stable** (workspace uses edition 2024) and Cargo.
- **wasm-pack** plus the `wasm32` target — required before any frontend build
  because the UI ships a prebuilt WASM crypto blob
  (`apps/desktop/src/lib/wasm/crypto_wasm_bg.wasm`).
- **Node.js + npm** (SvelteKit 5, Vite 6, Tauri CLI 2).
- **Tauri v2 Linux system dependencies** (Debian/Ubuntu names):
  `libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev
  libayatana-appindicator3-dev librsvg2-dev libglib2.0-dev libgtk-3-dev
  libsoup-3.0-dev libjavascriptcoregtk-4.1-dev libgdk-pixbuf-2.0-dev pkg-config`.
  `patchelf` is needed to bundle the AppImage.
- **Optional:** `cargo +nightly` for fuzzing, and `cargo-deny` for licence and
  advisory checks.

## Commands

```bash
# 1. WASM crypto (rebuild only when crates/crypto-isolation or crypto-wasm change)
wasm-pack build crates/crypto-wasm

# 2. Frontend
cd apps/desktop
npm ci
npm run build            # vite build -> apps/desktop/dist

# 3. Rust workspace — always --locked
cargo build --locked
cargo build --locked --release -p gullbur-desktop

# 4. Desktop dev / bundle
npx tauri dev            # or: npm run tauri:dev (uses xvfb-run only on headless Linux)
npx tauri build          # or: npm run tauri:build
```

## Version rule (`--locked` is not optional)

- `cargo build --locked`, `cargo check --locked`, `cargo test --locked` — pass
  `--locked` everywhere.
- After bumping the workspace version, **never** run a plain `cargo check` /
  `cargo build`: it re-resolves `Cargo.lock` and collapses the deliberate dual
  `sha2` (0.10 / 0.11) resolution, which breaks the keystore HKDF. Update the
  workspace-member `version` entries in `Cargo.lock` by hand (and bump
  `apps/desktop/package.json` + `apps/desktop/src-tauri/tauri.conf.json` in
  the same commit), then verify:

```bash
cargo check --locked -p crypto-core -p keystore-core -p vault-core
grep -A1 'name = "sha2"' Cargo.lock | grep version | sort | uniq -c   # both 0.10.x and 0.11.x
```

The workspace version must agree across `Cargo.toml`, `Cargo.lock`,
`apps/desktop/package.json` and `apps/desktop/src-tauri/tauri.conf.json`.

## Workspace layout

```
apps/desktop            SvelteKit UI + Tauri shell (src-tauri)
apps/browser-extension  EIP-6963 browser extension
crates/vault-core       vault engine (PluginHost, IPC, approval, beta gate)
crates/plugins/{btc,ltc,evm,xmr}   chain plugins
crates/wallet-plugin    WalletPlugin trait
crates/crypto-core      derivation, Monero primitives, SignerHandle
crates/crypto-isolation / crypto-wasm   AES-256-GCM isolation crypto
crates/keystore-core    Argon2id envelopes + device key
crates/ipc-core / ipc-protocol   JSON-RPC server/client types
crates/auth-core, vault-approval, vault-store, vault-trust,
       vault-capability, session-policy, xmr-host   supporting crates
crates/plugin-manifest, plugin-remote   external binary plugin system
crates/bitcoin          in-house Bitcoin primitives (in flight)
crates/x402             x402 HTTP 402 payments
crates/lws-server       gullbur-lws light-wallet-server
crates/mcp-server       gullbur-mcp MCP server
crates/extension-relay  gullbur-relay EIP-6963 native messaging host
crates/tor-daemon, update-checker
fuzz
```

## Cargo features

- `vault-core --features plugins` — links the built-in BTC/LTC/EVM/XMR plugins
  (the desktop `src-tauri` crate enables it).
- `mcp-server` run modes are selected at runtime by `GULLBUR_DEV_MCP=1` or
  `GULLBUR_AGENT_MCP=1`, not at compile time.

## Packaging

Run `npx tauri build` in `apps/desktop` (or `npm run tauri:build`) to produce
the desktop bundle (`.deb` / AppImage on Linux). Android builds use the Tauri
CLI's Android targets.
