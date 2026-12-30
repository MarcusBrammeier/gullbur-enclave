# Ledger hardware wallets — packet layer (`gullbur-ledger`)

`crates/ledger` (`gullbur-ledger`, lib `gullbur_ledger`) is the L1 foundation
for hardware-wallet support: it speaks the Ledger HID/APDU wire protocol over
Linux `/dev/hidraw`, implements the stateless commands of the Ledger Bitcoin
and Ethereum apps, and ships a mock transport with scripted tests. It holds no
keys.

Vault integration is at **L2** (see the support matrix): `vault-core` probes
device presence (`vault.ledger_status`) and imports Ethereum addresses from the
Ledger Ethereum app into hardware accounts (`vault.ledger_import_evm_account`,
stored with `Account.hardware` metadata). **Signing through the device is not
implemented yet** — any send/sign path refuses a hardware account with
`hardware-account signing is not implemented yet`. The `SignerHandle`/device
signing layer is L3 and requires physical-device testing.

No physical Ledger was attached to the build machine. Everything here is
covered by protocol/vector/mock tests; the only hardware-touching test is
`#[ignore]`d.

## Sources used

All accessed 2026-12-29.

| Source | Used for |
|---|---|
| [`LedgerHQ/app-bitcoin/doc/bitcoin.md`](https://github.com/LedgerHQ/app-bitcoin/blob/develop/doc/bitcoin.md) | Bitcoin app protocol since v2.1.0 (CLA `0xE1`, `P2` = protocol version 1, `GET_EXTENDED_PUBKEY`, `GET_WALLET_ADDRESS`, `SIGN_PSBT`, `GET_MASTER_FINGERPRINT`, status words) |
| [`LedgerHQ/app-bitcoin/doc/wallet.md`](https://github.com/LedgerHQ/app-bitcoin/blob/develop/doc/wallet.md) | BIP-388 wallet policies, default wallets, wallet-policy id serialization |
| [`LedgerHQ/app-bitcoin/doc/v0/bitcoin.md`](https://github.com/LedgerHQ/app-bitcoin/blob/develop/doc/v0/bitcoin.md) | app 2.0.x protocol (`CLA 0xE1`, `P2 = 0`), deprecated |
| [`LedgerHQ/app-ethereum/doc/ethapp.asc`](https://github.com/LedgerHQ/app-ethereum/blob/master/doc/ethapp.asc) | Ethereum app APDUs, transport description, APDU/response payload encoding |
| [`LedgerHQ/app-ethereum/src/apdu_constants.h`](https://github.com/LedgerHQ/app-ethereum/blob/87fa9203262efbd17e2f9b9bdd0ced6d6e53fdc3/src/apdu_constants.h) | `CLA 0xE0`, `INS_*`, `P1_*`, `P2_*` values |
| [`LedgerHQ/ledgerjs/packages/devices/src/hid-framing.ts`](https://github.com/LedgerHQ/ledgerjs/blob/master/packages/devices/src/hid-framing.ts) | HID framing: 5-byte header, 59-byte blocks, response length in first frame |
| [`LedgerHQ/ledger-live/.../hw-app-eth/src/Eth.ts`](https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledgerjs/packages/hw-app-eth/src/Eth.ts) and [`utils.ts`](https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledgerjs/packages/hw-app-eth/src/utils.ts) | `GET_PUBLIC_KEY` response layout, `SIGN_TRANSACTION` chunking, `getV`/`getParity` |
| [`ethereum/go-ethereum/accounts/usbwallet/ledger.go`](https://github.com/ethereum/go-ethereum/blob/master/accounts/usbwallet/ledger.go) | APDU framing, `GET_PUBLIC_KEY`/`SIGN_TRANSACTION`/`GET_APP_CONFIGURATION`, 65-byte `V||R||S` response |
| [`LedgerHQ/ledgercomm/ledgercomm/interfaces/hid_device.py`](https://github.com/LedgerHQ/ledgercomm/blob/master/ledgercomm/interfaces/hid_device.py) | HID request framing and channel/tag constants |
| [`Linux kernel hidraw documentation`](https://docs.kernel.org/hid/hidraw.html) | `write()` takes a leading report-number byte; `read()` returns report data directly for unnumbered reports |
| [`wizardsardine/bhwi/bhwi/src/ledger/command.rs`](https://github.com/wizardsardine/bhwi/blob/main/bhwi/src/ledger/command.rs) | Bitcoin app `GET_EXTENDED_PUBKEY` data layout confirmation |

## Wire protocol

### HID reports (verified)

Every report is 64 bytes:

```text
request:  [01 01] [05] [seq_hi seq_lo] [payload ...]              header 5 bytes, up to 59 payload
response: [01 01] [05] [seq_hi seq_lo] [len_hi len_lo] [payload]  first report: 57 payload bytes
          [01 01] [05] [seq_hi seq_lo] [payload ...]              later reports: 59 payload bytes
```

* Channel `0x0101` (big endian), APDU tag `0x05`, sequence `u16` big endian
  starting at 0 per message.
* The byte stream is prefixed with a 2-byte big-endian length:
  * request stream = `len(apdu) || apdu`, split into 59-byte chunks, last
    report zero-padded;
  * response stream = `len(data + sw) || data || sw`; the length lives in
    bytes 5..7 of the first report.
* No 57/59 asymmetry on requests: even the first request report carries 59
  payload bytes. (The asymmetry belongs to responses, where the first report
  spends 2 bytes on the length.)
* On Linux, `hidraw` `write()` expects a leading report-number byte before the
  64-byte report (`0x00` for unnumbered reports), while `read()` returns the 64
  report bytes directly. `LinuxHidraw` writes 65 bytes and reads 64.

### APDU (verified)

Short APDU only (data ≤ 255 bytes):

```text
CLA | INS | P1 | P2 | Lc | data...
```

No `Le` is sent. The response carries `data || SW1 SW2`; `SW = 0x9000` means
success. Any other status word becomes `LedgerError::Status(sw)`. `0x6985`
(`SW_DENY`) means the user rejected the request on the device screen.

Status words mapped (Bitcoin app doc): `0x6982`, `0x6985`, `0x6A80`, `0x6A82`,
`0x6A86`, `0x6A87`, `0x6B00`, `0x6D00`, `0x6E00`, `0xB000`, `0xB007`,
`0xB008`, `0xE000`, `0x9000`.

### Transport

* `LinuxHidraw::open()` scans `/sys/class/hidraw/hidraw*/device/uevent` for a
  `HID_ID=` line containing `:00002C97:` (Ledger vendor id `0x2c97`, matched
  case-insensitively), sorts candidates, and opens `/dev/<name>` read+write.
* Reads are blocking. `std::fs::File` has no timeout and `std` exposes no
  `poll`; `LedgerError::Timeout` exists for transports that can impose one
  (the mock can script one; `LinuxHidraw` never returns it). Callers that need
  a deadline should run device I/O on a worker thread.
* Permissions: the user running the vault needs read/write on the hidraw node
  (udev rule or root). Close Ledger Live while testing: only one process can
  own the device conversation.

## Support matrix

| App | Command | Status |
|---|---|---|
| Bitcoin | `GET_EXTENDED_PUBKEY` (INS `0x00`) | implemented: request encoding (display flag, path), 78-byte BIP-32 xpub parse, depth check |
| Bitcoin | `GET_MASTER_FINGERPRINT` (INS `0x05`) | implemented |
| Bitcoin | `GET_WALLET_ADDRESS` (INS `0x03`) / `REGISTER_WALLET` (`0x02`) | not implemented: needs BIP-388 wallet policy + interactive client commands |
| Bitcoin | `SIGN_PSBT` (INS `0x04`) | stub: `Unsupported("BTC PSBT signing protocol not implemented yet")` |
| Ethereum | `GET_PUBLIC_KEY` (INS `0x02`) | implemented, including optional chain code (`P2 = 0x01`) |
| Ethereum | `GET_APP_CONFIGURATION` (INS `0x06`) | implemented (4-byte flags+version) |
| Ethereum | `SIGN_TRANSACTION` (INS `0x04`) | payload chunk framing + response parsing implemented (65-byte `V||R||S`, legacy DER+parity fallback); not exercised on hardware |
| — | `LinuxHidraw`, HID framing, APDU exchange, `MockTransport` | implemented |
| Vault | L2: `vault.ledger_status`, `vault.ledger_import_evm_account` (ETH `GET_PUBLIC_KEY` → `Account.hardware` metadata) | implemented, mock-tested only (no physical device attached); address import works, signing does not |
| Vault | L3: signing through the device for EVM/BTC (`SignerHandle`, device confirmation/approval flow) | **not implemented** — requires physical-device testing; send/sign/build paths currently reject hardware accounts with `-32000 hardware-account signing is not implemented yet` |

`btc::get_extended_pubkey_or_address` returns `BtcPubkeyResult { pubkey, address }`
with `address: None`. The Bitcoin app has no "address for a raw BIP-32 path"
command: addresses go through `GET_WALLET_ADDRESS`, which takes a wallet policy
id computed from a BIP-388 serialized policy and requires the client to answer
interactive `SW 0xE000` requests (`GET_PREIMAGE`, `GET_MERKLE_LEAF_PROOF`,
`GET_MERKLE_LEAF_INDEX`, `GET_MORE_ELEMENTS`). Returning a locally computed
address instead would defeat the point of the trusted screen, so the field
stays `None` until that layer exists.

## Bitcoin app details

Current protocol is app-bitcoin **≥ 2.1.0**:

* `CLA = 0xE1`, `P1 = 0x00` (reserved), `P2 = 0x01` (protocol version 1).
* `GET_EXTENDED_PUBKEY`: data = `display (1 byte: 0/1) || n (1 byte, max 8) ||
  path components (4-byte big endian, hardened bit 0x80000000)`. Response is
  the 78-byte BIP-32 serialization:
  `version(4) || depth(1) || parent_fingerprint(4) || child_number(4) ||
  chain_code(32) || compressed_pubkey(33)`.
* With `display = 0` the app rejects non-standard paths (BIP-44/48/49/84/86/87).
  With `display = 1` it shows path + xpub and waits for confirmation.
* `GET_MASTER_FINGERPRINT`: no data; 4-byte response.
* Version nuance: the deprecated **app 2.0.x** protocol docs still use
  `CLA = 0xE1` but require `P2 = 0x00`. The older, separate "legacy Bitcoin
  app" used `CLA = 0xE0` (documented in the app-bitcoin doc as the reason for
  the E1 change). This crate always sends `P2 = 0x01` and does not implement
  either legacy variant.
* Address derivation (`GET_WALLET_ADDRESS`) data layout (documented, not
  implemented): `display(1) || wallet_id(32) || wallet_hmac(32, zeroed for
  default wallets) || change(1) || address_index(4 BE)`. Default wallet
  templates are `pkh(@0/**)`, `sh(wpkh(@0/**))`, `wpkh(@0/**)`, `tr(@0/**)`;
  the wallet policy id is `SHA-256(serialized wallet policy)`.
* `SIGN_PSBT` data layout (documented, not implemented): Merkle roots of the
  PSBTv2 global/input/output maps + wallet_id + hmac; signatures arrive via
  the interactive `YIELD` client command.

## Ethereum app details

* `CLA = 0xE0`.
* `GET_PUBLIC_KEY` (INS `0x02`): `P1 = 0x00` return / `0x01` display;
  `P2 = 0x00` no chain code / `0x01` chain code. Data = `n (1) || path
  components (4-byte BE each)`, max 10 components. Response =
  `pubkey_len (1, = 65) || uncompressed pubkey (65, 0x04 || X || Y) ||
  addr_len (1, = 40) || ASCII hex address (40, no 0x prefix) || chain_code (32
  if P2=0x01)`.
* `SIGN_TRANSACTION` (INS `0x04`): `P1 = 0x00` first chunk / `0x80` later
  chunks, `P2 = 0x00`. First data = `n || path components || raw_tx_chunk`;
  later data = `raw_tx_chunk`. Chunks are ≤ 255 bytes of data. `raw_tx` is the
  unsigned transaction bytes (legacy RLP or typed `0x01`/`0x02`/... prefix).
  Response (current firmware) = `v (1) || r (32) || s (32)`.
  * `v` semantics (ledger-live `getV`/`getParity`): typed transactions send
    the y-parity `0/1`; legacy EIP-155 sends the low byte of
    `chain_id * 2 + 35 + parity`, so the host reconstructs the full `v` from
    the chain id.
  * Chunking quirk: ledger-live's `safeChunkTransaction` avoids splitting a
    legacy transaction right before its final `v, r, s` RLP fields. This crate
    uses plain 255-byte chunking; typed transactions are unaffected, and the
    edge case only matters for a legacy payload whose length lands exactly
    there.
  * Intermediate chunks answer with `SW 0x9000` and no data; the signature is
    in the last chunk's response.
* `GET_APP_CONFIGURATION` (INS `0x06`): no data. Response = `flags (1) ||
  major (1) || minor (1) || patch (1)`. `flags` bit 0 = arbitrary-data
    (blind) signing enabled, bit 1 = ERC-20 provisioning, bit 2 = Stark, bit 3
    = Stark v2.

## Verified vs assumed

**Verified against the sources above**

* 64-byte HID reports, channel `0x0101`, tag `0x05`, 2-byte sequence, 5-byte
  header, 59-byte request payload, response length in bytes 5..7 of the first
  response report, 57-byte first response payload / 59-byte later payloads.
* Linux hidraw `write()` report-number byte convention.
* Short APDU encoding, `Lc` limit 255, status-word termination.
* Bitcoin app `CLA 0xE1`, `P2 0x01`, `P1 0`, `GET_EXTENDED_PUBKEY` INS `0x00`
  data layout and 78-byte xpub response, `GET_MASTER_FINGERPRINT` INS `0x05`,
  path-hardened bit, status words, wallet-policy/wallet-id requirements.
* Ethereum app `CLA 0xE0`, `GET_PUBLIC_KEY` INS `0x02` flags/data/response,
  `SIGN_TRANSACTION` INS `0x04` `P1`/`P2`/data layout and 65-byte `V||R||S`
  response, `GET_APP_CONFIGURATION` INS `0x06` response, `v` byte semantics
  for legacy vs typed transactions.

**Assumed / best effort (documented, not hardware-verified)**

* Legacy Ethereum firmware signature format: DER `SEQUENCE { INTEGER r,
  INTEGER s }` followed by a one-byte parity (and the SDK's `0x31` odd-`y`
  SEQUENCE tag variant). Parsed by `eth::parse_signature_response` only when
  the response is not 65 bytes and starts with `0x30`/`0x31`. Modern firmware
  returns the 65-byte form, so this path is unlikely to trigger.
* `LinuxHidraw` interface selection: the first sorted `hidrawN` whose
  `HID_ID` has vendor `0x2c97` is used. Devices exposing more than one HID
  interface with that vendor id (or a future composite device) may need
  usage-page filtering (`0xFFA0`).
* BTC `Xpub::parse` accepts any 4-byte version but requires a compressed key
  prefix (`0x02`/`0x03`) and checks `depth == path length`. Unknown version
  bytes are exposed for the caller to inspect (`is_mainnet`/`is_testnet`).
* BTC PSBT/interactive-flow details are transcribed from the docs but not
  implemented here.

## How it plugs into the vault

**L2 (done): hardware accounts via address import.** Stored account metadata
carries `hardware: Option<HardwareInfo { kind: "ledger", path, pubkey }>`
(serde-defaulted and omitted when absent). `vault.ledger_status` is an Open
presence probe (`{available, kind: "ledger"}`) backed by a `LedgerManager`
transport factory (real `LinuxHidraw::open()` in production, a scripted
`MockTransport` in tests). `vault.ledger_import_evm_account`
(`Requires(BiometricUnlocked)`, params `{path?, display?, label?, network?}`,
defaults `m/44'/60'/0'/0/0` / `false` / `"Ledger <n>"` / `"ethereum"`) reads
the address through the Ethereum app, stores an
`hw:ledger:<address>` account with `watch_only: false` and the hardware
metadata, persists it in `accounts.json`, and lists it in `vault.status`.
Duplicate addresses return `-32602 account already exists`; a missing device
or device error returns `-32000` with the ledger error forwarded. Reading
balances works by address like any other account. **Sending/signing from a
hardware account is not implemented yet:** `vault.send_transaction`,
`vault.sign_transaction`, `vault.send_token`, `vault.replace_transaction` and
the multisig build paths reject hardware addresses with
`-32000 hardware-account signing is not implemented yet`.

**L3 (next): signing through the device.** A `LedgerSigner` holds a transport
(serialized behind a mutex, because APDU exchange is one conversation at a
time) and implements `SignerHandle` for the paths it owns: public keys come
from `GET_EXTENDED_PUBKEY`/`GET_PUBLIC_KEY`; ETH signing uses
`SIGN_TRANSACTION`; BTC signing waits for the wallet-policy/PSBT layer.
Signatures returned by the device must still be verified against the
device-supplied public key by the caller, like `LocalSigner`. This needs
physical-device verification.
* **Approval flow.** For hardware accounts the device screen is the consent
  surface; the vault's 120 s approval queue and digest rule still gate the
  request and record what was asked. Address/xpub confirmation at account
  creation must use `display = true`. Never enable or rely on blind signing:
  `GET_APP_CONFIGURATION` flags are exposed so the vault can warn.
* **Transport lifecycle.** Device discovery, blocking-read worker thread,
  hot-unplug (`Io`/`NoDevice`) to account state `disconnected`, and ledger
  app-open check (`openApp` APDU or status-word detection) are caller
  concerns. UI/CLI/desktop all reach the crate through vault-core, never
  directly.

## Testing

```bash
# protocol + framing + mock tests (no device)
cargo test --locked -p gullbur-ledger

# live device test (ignored by default; set LEDGER_LIVE=1)
LEDGER_LIVE=1 cargo test --locked -p gullbur-ledger -- --ignored live_ledger_reads_btc_and_eth_addresses
```

The live test opens the first Ledger, reads the Ethereum address for
`m/44'/60'/0'/0/0` (the Ethereum app must be open), pauses so you can open the
Bitcoin app, reads the Bitcoin BIP-84 account xpub for `m/84'/0'/0'`
(expecting `address == None`), and probes an unsupported INS for a non-`0x9000`
status word. It is ignored by default with an explicit reason.
Without `LEDGER_LIVE=1` the test prints a skip message and returns `Ok`.

On Linux, grant the user access to the hidraw node, for example:

```text
# /etc/udev/rules.d/20-gullbur-ledger.rules
KERNEL=="hidraw*", ATTRS{idVendor}=="2c97", MODE="0660", TAG+="uaccess"
```

Then reload udev and replug. Make sure the matching Ledger app (Bitcoin or
Ethereum) is open on the device and Ledger Live is closed.

## TODO

* **BTC wallet-policy layer:** BIP-388 policy serialization + SHA-256 wallet
  id, key-information Merkle tree, `GET_WALLET_ADDRESS`, `REGISTER_WALLET`,
  `SIGN_PSBT` with interactive `0xE000` handlers (`GET_PREIMAGE`,
  `GET_MERKLE_LEAF_PROOF`, `GET_MERKLE_LEAF_INDEX`, `GET_MORE_ELEMENTS`,
  `YIELD`). Then `BtcPubkeyResult.address` can be filled from the device.
* **Legacy BTC apps:** app 2.0.x (`P2 = 0`) fallback and legacy `CLA 0xE0`
  detection; nice-to-have only.
* **ETH extras:** `safeChunkTransaction` legacy split quirk, EIP-712 /
  `personal_sign` (`INS 0x08`, `0x0C`), chain-id display byte in
  `GET_PUBLIC_KEY`, batch signing.
* **Transport hardening:** read timeout without extra crates is not possible
  with blocking `std::fs::File` (would need `poll`/`O_NONBLOCK` FFI or a
  worker thread); usage-page filtering for multi-interface devices; macOS /
  Windows backends; Android USB permission + `FileDescriptor` transport.
* **Vault integration:** L2 address import is done (see above); L3
  `SignerHandle` device signing for EVM/BTC, UI, approval wording, disconnect
  handling remain — they require physical-device testing.
* **Trezor** (and other wallets) behind the same `Transport`/command boundary.
