# Gullbúr Enclave — Extension Store Listing (`v0.2.0`)

## Chrome Web Store / Firefox Add-ons Listing

### Name
Gullbúr Enclave — Self-Custody Multi-Chain Vault (Beta)

### Short Description (128 chars)
Self-custody multi-chain wallet companion (BTC, LTC, EVM, XMR). EIP-6963 relay, encrypted native messaging, keys stay in vault.

### Full Description

**Gullbúr Enclave** is an open-source (`Apache-2.0 OR GPL-3.0-or-later`), self-custody cryptocurrency wallet companion. The browser extension connects dApps to your local Gullbúr Enclave desktop vault via encrypted native messaging — your seed phrase and private keys never enter the browser.

> **Public beta software (`v1.0.0-beta.7` / extension `v0.2.0`).** Unaudited. Testnets and regtest chains are enabled by default; mainnet is locked behind an explicit beta-gate warning inside the desktop app. Do not use with personal funds.

**Supported Chains (via desktop companion)**
- **Bitcoin** (BIP-84 SegWit, PSBT, opt-in RBF, P2WSH m-of-n multisig)
- **Litecoin** (BIP-84 mainnet / P2PKH testnet, PSBT, opt-in RBF)
- **Ethereum & EVM chains** (Ethereum, Arbitrum, Optimism, Base, Polygon, BNB, Sepolia, Base Sepolia — EIP-1559, ERC-20, `eth_call`, `x402` USDC on Base/Base Sepolia)
- **Monero** (pure-Rust Bulletproofs+ / CLSAG, log-gamma decoys, local scanner & self-hosted `gullbur-lws` — no `monero-wallet-rpc` required)

**Security Architecture**
- Seed material stays isolated inside the local desktop vault process (`SignerHandle`), never exposed to the browser
- AES-256-GCM encrypted session IPC negotiated between `extension-relay` and the vault
- Strict sender-origin validation in the extension service worker + browser `argv` origin allow-list in `extension-relay`
- Same-window / same-origin `postMessage` boundaries and 180 s request timeouts
- Digest-bound human approval prompts in the desktop app before signing or sensitive changes
- Optional `socks5h://` Tor proxy wiring across outbound RPC traffic

**How it works**
1. Install and launch the Gullbúr Enclave desktop companion (`v1.0.0-beta.7` or newer).
2. Create or restore a wallet (protected by an ≥8-character passphrase; seed wiped from RAM while locked).
3. dApps discover Gullbúr Enclave via EIP-6963 and send requests over encrypted native messaging.
4. Review and approve (hold-to-sign) each sensitive request inside the desktop enclave.

**Privacy & Permissions**
- `nativeMessaging` — communicates exclusively with the local `com.gullbur.wallet.relay` companion binary.
- `storage` — stores local extension preferences only (never seed phrases or private keys).
- Zero telemetry, zero analytics, zero third-party cloud custody.

**Source & Support**
- Repository: <https://github.com/MarcusBrammeier/gullbur-enclave>
- Security advisories: <https://github.com/MarcusBrammeier/gullbur-enclave/security/advisories/new>
- License: Dual-licensed `Apache-2.0 OR GPL-3.0-or-later`