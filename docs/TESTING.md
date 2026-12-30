# Testing

All tests are plain Cargo and Vitest suites; skips are never silently green.
Rust commands always run `--locked` so `Cargo.lock` is never re-resolved.

## Verified `v1.0.0-beta.9` test surface

| Layer | Count / Target | Command |
|---|---|---|
| Rust unit + integration tests | **1,584** `#[test]` / `#[tokio::test]` across 34 crates | `cargo test --locked --workspace` |
| Desktop frontend (Vitest + fast-check) | **1,255** `it()` / `test()` cases | `cd apps/desktop && npm test` |
| **Total automated tests** | **2,839** | — |
| Fuzz harnesses (`cargo-fuzz`) | **8** (`fuzz_aes_gcm`, `fuzz_bip39`, `fuzz_json_rpc`, `fuzz_psbt`, `fuzz_validate_address`, `fuzz_monero_tx`, `fuzz_evm_rlp`, `fuzz_gbkf`) | `cargo +nightly fuzz build --fuzz-dir fuzz` |
| Design-token & motion a11y gates | `lint-tokens.mjs` (`R1–R4 = 0`) + `motion-a11y.test.ts` | `cd apps/desktop && npm run lint:tokens` |
| Supply-chain & lint gates | `cargo fmt`, `clippy::unwrap_used = "deny"`, `cargo deny check` | see below |

## Rust workspace

```bash
cargo check --workspace --locked
cargo test --locked --workspace --lib
cargo test --locked --workspace --tests --no-fail-fast
```

Key security & regression integration suites in `crates/vault-core/tests/` (enable built-in plugins with `--features plugins`):

```bash
cargo test --locked -p vault-core --features plugins --test auth_table
cargo test --locked -p vault-core --features plugins --test split_brain
cargo test --locked -p vault-core --features plugins --test initialize_persistence
cargo test --locked -p vault-core --features plugins --test seed_export_watch_only
cargo test --locked -p vault-core --features plugins --test store
cargo test --locked -p vault-core --features plugins --test capability
cargo test --locked -p vault-core --features plugins --test external_sign_host_call
cargo test --locked -p vault-core --features plugins --test x402_ssrf
cargo test --locked -p vault-core --features plugins --test tor_proxy
cargo test --locked -p vault-core --features plugins --test e2e_ipc_flow
cargo test --locked -p vault-core --features plugins --test e2e_full_lifecycle
cargo test --locked -p vault-core --features plugins --test engine_security
```

Some vault tests touch `~/.gullbur`; pass `--test-threads=1` when a real vault exists on the machine.

## Frontend

```bash
cd apps/desktop
npm ci
npm test                                          # vitest run (1,255 tests)
npm run lint:tokens                               # design-token gate (R1–R4 = 0)
npx vitest run src/lib/motion-a11y.test.ts        # reduced-motion & GPU compositor gate
npx vitest run src/lib/wasm/crypto_wasm.test.ts   # packaged WASM round-trip
```

## Fuzzing

Requires a nightly toolchain:

```bash
cargo +nightly fuzz build --fuzz-dir fuzz
cargo +nightly fuzz run --fuzz-dir fuzz fuzz_json_rpc -- -max_total_time=30
```

## Static gates

```bash
cargo fmt --check
cargo clippy --workspace --lib -- -D clippy::unwrap_used -A warnings
cargo deny check
```

## Ignored-test policy

- Every `#[ignore]` carries an explicit reason string.
- Never attach `#[test]` to an `async fn`; always use `#[tokio::test]`.
- **Regtest e2e:** four `#[ignore]`d suites drive `plugin-btc`, `plugin-ltc`, `plugin-evm`, and `plugin-xmr` against local `bitcoind`, `litecoind`, `anvil`, and `monerod --regtest` nodes via `GULLBUR_*_OVERRIDE` (see [`NETWORKS.md`](NETWORKS.md)).
- **Live tests (env/funds-dependent):** `BTC_TESTNET_SEED`, `SEPOLIA_PRIVATE_KEY`, `LTC_TESTNET_SEED`, `XMR_STAGENET_SEED`, Tor circuit, Ledger hardware, and x402 Base Sepolia settle tests.