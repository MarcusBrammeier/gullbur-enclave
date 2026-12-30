# Networks

Every network id below comes from the plugins' `supported_networks` tables
(`crates/plugins/*/src/plugin.rs`, `crates/plugins/xmr/src/lib.rs`).
`is_testnet = true` networks bypass the mainnet beta gate; `false` networks
are refused by the dispatch guard until the beta warning is acknowledged.

Watch-only accounts (`vault.add_watch_only_account`) are address-only: the
address is validated against the selected network's rules before being
persisted with `watch_only: true`, they can show balances/history, and every
send/sign/build path refuses them (`-32000 watch-only account cannot send`).

## Bitcoin (`plugin-btc`)

| Network id | Symbol | is_testnet | Default Esplora base |
|---|---|---|---|
| `bitcoin` | BTC | false | `https://blockstream.info/api` |
| `bitcoin-testnet` | tBTC | true | `https://mempool.space/testnet4/api` (BIP-84 coin type 1, testnet4) |
| `bitcoin-signet` | sBTC | true | `https://mempool.space/testnet/api` |
| `bitcoin-regtest` | BTC | true | `https://mempool.space/testnet4/api` (normally overridden for local regtest) |

Derivation: BIP-84 `m/84'/0'/0'/0/i` mainnet, `m/84'/1'/0'/0/i` testnet-family;
P2WPKH (`bc1…` / `tb1…` / `bcrt1…`). Native SegWit P2WSH m-of-n multisig
(`1 <= m <= n <= 16` compressed keys, BIP-67 sorted) is supported through
`vault.create_multisig`; created descriptors are stored as watch-only accounts
with `multisig` metadata and listed by `vault.status`.

## Litecoin (`plugin-ltc`)

| Network id | Symbol | is_testnet | Default Esplora base |
|---|---|---|---|
| `litecoin` | LTC | false | `https://litecoin.mempool.space/api` |
| `litecoin-testnet3` | tLTC | true | `https://litecoin.mempool.space/testnet/api` |
| `litecoin-testnet4` | tLTC | true | `https://litecoin.mempool.space/testnet4/api` |
| `litecoin-testnet` | tLTC | true | alias → testnet3 (`…/testnet/api`) |

Derivation: BIP-84 `m/84'/2'/0'/0/i`. Mainnet outputs P2WPKH (`ltc1…`);
testnet3 / testnet4 / alias output legacy P2PKH (`m…`/`n…`) for faucet
compatibility.

## EVM (`plugin-evm`)

| Network id | Symbol | is_testnet | Default JSON-RPC |
|---|---|---|---|
| `ethereum` | ETH | false | `https://ethereum-rpc.publicnode.com` |
| `arbitrum` | ETH | false | `https://arbitrum-one-rpc.publicnode.com` |
| `optimism` | ETH | false | `https://optimism-rpc.publicnode.com` |
| `base` | ETH | false | `https://base-rpc.publicnode.com` |
| `polygon` | POL | false | `https://polygon-bor-rpc.publicnode.com` |
| `bnb` | BNB | false | `https://bsc-rpc.publicnode.com` |
| `sepolia` | ETH | true | `https://ethereum-sepolia-rpc.publicnode.com` |
| `base-sepolia` | ETH | true | `https://sepolia.base.org` (chain id 84532) |

Derivation: BIP-44 `m/44'/60'/0'/0/i`. Transactions are EIP-1559 (type-2).
`base` (`eip155:8453`) and `base-sepolia` (`eip155:84532`) are the x402 USDC
networks.

## Monero (`plugin-xmr`)

| Network id | Symbol | is_testnet | Default daemon JSON-RPC |
|---|---|---|---|
| `monero` | XMR | false | `http://node.monerodevs.org:18089/json_rpc` |
| `monero-stagenet` | XMR | true | `http://node.monerodevs.org:38089/json_rpc`, `http://stagenet.xmr-tw.org:38081/json_rpc` |
| `monero-testnet` | XMR | true | `http://node.monerodevs.org:28089/json_rpc` |
| `monero-regtest` | XMR | true | `http://127.0.0.1:18081/json_rpc` |

Daemon endpoints are tried in order (failover). `monero-regtest` uses the
mainnet address format (`4…`) because `monerod --regtest` does.

## Endpoint overrides

| Plugin | Environment variable | Effect |
|---|---|---|
| BTC | `GULLBUR_BTC_ESPLORA_OVERRIDE` | Replaces the Esplora base for every BTC network |
| BTC (legacy) | `GULLBUR_ESPLORA_OVERRIDE` | Fallback when the variable above is unset/empty |
| LTC | `GULLBUR_LTC_ESPLORA_OVERRIDE` | Replaces the Esplora base for every LTC network |
| EVM | `GULLBUR_EVM_RPC_OVERRIDE` | Replaces the JSON-RPC endpoint for every EVM network (network name, chain-id and derivation still come from the chosen network id) |
| XMR | `GULLBUR_XMR_DAEMON_OVERRIDE` | Replaces the whole daemon list with one URL |

Empty values are ignored. These variables point the wallet or the tests at
a local regtest stack.

