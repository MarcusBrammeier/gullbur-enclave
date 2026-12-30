# Testing

Tests are plain Cargo and Vitest suites; a skip is never quietly green.
Everything runs `--locked` so the lockfile is never re-resolved.

## Rust workspace

```bash
cargo check --workspace --locked
cargo test --locked --workspace --lib
cargo test --locked --workspace --tests --no-fail-fast
```

IPC and engine e2e suites live in `crates/vault-core/tests/` and need the
built-in plugins feature:

```bash
cargo test --locked -p vault-core --features plugins --test e2e_ipc_flow
cargo test --locked -p vault-core --features plugins --test e2e_disconnect_reconnect
cargo test --locked -p vault-core --features plugins --test e2e_full_lifecycle
cargo test --locked -p vault-core --features plugins --test e2e_ipc_encrypted
cargo test --locked -p vault-core --features plugins --test engine_security
```

Some vault tests touch the shared `~/.gullbur` state directory; run them with
`--test-threads=1` when a real vault is present on the machine.

## Frontend

```bash
cd apps/desktop
npm ci
npm test                 # vitest run
npx vitest run src/lib/wasm/crypto_wasm.test.ts   # packaged WASM blob round-trip
```

## Fuzz

Nightly toolchain required:

```bash
cargo +nightly fuzz build --fuzz-dir fuzz
cargo +nightly fuzz run --fuzz-dir fuzz fuzz_json_rpc -- -max_total_time=30
```

## Ignored-test policy

- Every `#[ignore]` carries a reason string.
- No `#[test]` is attached to an `async fn` (it would never be polled); use
  `#[tokio::test]`.
- Run a sanctioned ignored test by hand:
  `cargo test --locked -p <crate> -- --ignored <fn>`.

## Static gates

```bash
cargo fmt --check
cargo clippy --workspace --lib -- -D clippy::unwrap_used -A warnings
cargo deny check
```

## Other suites

- **Regtest e2e:** four `#[ignore]`d tests drive the plugins' real product path
  against local `bitcoind`, `litecoind`, `anvil` and `monerod --regtest`
  nodes. Point the plugins at your nodes with the `GULLBUR_*_OVERRIDE`
  endpoint variables (see [`NETWORKS.md`](NETWORKS.md)) and run e.g.
  `cargo test --locked -p plugin-btc --test regtest_devnet -- --ignored --nocapture`
  (likewise `plugin-ltc`, `plugin-evm`, `plugin-xmr`).
- **Ignored live tests** (network/funds/env-dependent): `BTC_TESTNET_SEED`
  (BTC testnet4), `SEPOLIA_PRIVATE_KEY` (Sepolia), `LTC_TESTNET_SEED` (LTC
  testnet3), `XMR_STAGENET_SEED` (XMR stagenet), public-RPC/daemon tests, live
  `xmr_wallet_rpc`, Tor circuit and x402 Base Sepolia settle tests.
