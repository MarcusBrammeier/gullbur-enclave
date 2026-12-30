/**
 * JSON-RPC response shapes for vault IPC methods.
 * Mirrors the Rust backend types exposed over the WebSocket bridge.
 */

/**
 * A supported blockchain network specification.
 * Mirrors `wallet_plugin::NetworkSpec` — the backend sends exactly
 * `{id, name, symbol, decimals, is_testnet}`. `unit` and `active` are
 * client-side conveniences only and are never required from the backend.
 */
export interface NetworkSpec {
  id: string;
  name: string;
  symbol: string;
  decimals: number;
  /** Display unit (e.g. BTC, ETH, XMR); falls back to `symbol` */
  unit?: string;
  /** Whether the network is active and available (client-side hint only) */
  active?: boolean;
  /** Whether this is a testnet */
  is_testnet?: boolean;
}

/** Balance info for a single account (`wallet_plugin::Balance`) */
export interface Balance {
  confirmed: string;
  unconfirmed?: string;
  /** Display/unit label reported by the chain plugin (e.g. BTC, ETH, sats) */
  unit: string;
}

/**
 * Stored metadata for a hardware-wallet account (`wallet_plugin::HardwareInfo`).
 * The account has no local key material: signing must go through the device.
 */
export interface HardwareInfo {
  /** Hardware wallet kind (currently only "ledger") */
  kind: 'ledger';
  /** BIP-32 path used on the device, e.g. "m/44'/60'/0'/0/0" */
  path: string;
  /** Uncompressed public key as lowercase hex */
  pubkey: string;
}

/** Stored descriptor for a P2WSH m-of-n multisig account */
export interface MultisigInfo {
  /** Number of signatures required (1 <= m <= n) */
  m: number;
  /** Total number of public keys (1 <= n <= 16) */
  n: number;
  /** Compressed public keys in canonical BIP-67 order, lowercase hex */
  pubkeys: string[];
  /** Serialized witness script, lowercase hex */
  witness_script: string;
}

/** A wallet account derived from the seed phrase */
export interface Account {
  id: string;
  network: string;
  address: string;
  index: number;
  balance: Balance | null;
  /** Populated when the most recent balance fetch failed */
  balanceError?: string | null;
  /** BIP44 derivation path, e.g. "m/84'/0'/0'/0/0" (backend serialises null) */
  path?: string | null;
  /** Display label for the account (backend serialises null) */
  label?: string | null;
  /** True for address-only (watch-only) accounts that cannot send or sign */
  watch_only?: boolean;
  /** Multisig descriptor metadata for a P2WSH watch-only account */
  multisig?: MultisigInfo | null;
  /** Hardware-wallet metadata for a device-backed account (Ledger L2) */
  hardware?: HardwareInfo | null;
}

/** Fee estimate from the vault */
export interface FeeEstimate {
  level: 'fast' | 'medium' | 'slow';
  fee: number | string;
  estimatedTime?: string;
}

/** Response from vault.status */
export interface VaultStatusResponse {
  initialized: boolean;
  /** Minimal locked status carries only these fields; rich fields are unlocked-only. */
  locked?: boolean;
  version?: string;
  networks: NetworkSpec[];
  accounts: Account[];
  /** Optional human-readable status string */
  status?: string;
  /** Plugin ids loaded in the host (e.g. ["btc", "evm", "ltc", "xmr"]) */
  plugin_ids?: string[];
  /** Whether the host-level mainnet block is enabled (default true) */
  testnet_only?: boolean;
  /** Per-call capability token returned by the unlock commands */
  capability?: string;
}

/**
 * Honest Tor proxy status returned by `vault.get_tor_status` and
 * `vault.set_tor_enabled` (crates/vault-core/src/tor.rs `TorStatus`).
 */
export interface TorStatusResponse {
  /** Persisted user preference: Tor routing requested. */
  enabled: boolean;
  /** Build capability: true when plugin HTTP clients accept the SOCKS5 proxy. */
  wired: boolean;
  /** Active SOCKS5 proxy URL applied to plugins (`null` when disabled). */
  proxy: string | null;
  /** Whether the configured SOCKS port currently accepts connections. */
  daemon_running: boolean;
  /** Last daemon supervision error, if any (omitted when absent). */
  last_error?: string;
}

/** Response from vault.get_fiat_settings / vault.set_fiat_enabled */
export interface FiatSettingsResponse {
  /** Persisted opt-in preference; false means no price is ever fetched. */
  enabled: boolean;
  /** Quote currency (currently always `"usd"`). */
  currency: string;
}

/** Fiat price quote keyed by chain symbol (`vault.get_fiat_prices` prices) */
export interface FiatPriceQuote {
  btc_usd?: number;
  ltc_usd?: number;
  eth_usd?: number;
  xmr_usd?: number;
}

/**
 * Response from vault.get_fiat_prices — cached CoinGecko prices with
 * provenance (`source`, `fetched_at` unix seconds) and a `stale` flag after
 * the 5-minute TTL. Fetch failures are non-fatal: stale/empty is returned.
 */
export interface FiatPricesResponse {
  enabled: boolean;
  currency: string;
  /** Unix seconds when the snapshot was fetched; 0 = never fetched. */
  fetched_at: number;
  /** Source label (e.g. `"CoinGecko"`), empty when no cache exists. */
  source: string;
  stale: boolean;
  prices: FiatPriceQuote;
}

/** Response from vault.initialize */
export interface VaultInitializeResponse {
  success: boolean;
  /** True once the vault seed is stored and the vault is initialized */
  initialized?: boolean;
  /** Master key handle derived during initialization */
  master_key?: KeyHandle;
  /** Optional mnemonic phrase returned after generation */
  mnemonic?: string;
}

/** Response from vault.get_balance — the plugin `Balance` serialized directly */
export type VaultGetBalanceResponse = Balance;

/** Response from vault.clear_staged */
export interface VaultClearStagedResponse {
  success: boolean;
}

/** Response shape for the removed network-list call (kept for the demo mock) */
export interface VaultListNetworksResponse {
  networks: NetworkSpec[];
}

/** Response from vault.stage_mnemonic */
export interface VaultGenerateMnemonicResponse {
  mnemonic: string;
}

/** Response from vault.export_seed (requires an unlocked vault) */
export interface VaultExportSeedResponse {
  /** BIP-39 phrase; null when the vault was initialized without one stored */
  mnemonic: string | null;
  /** Hex of the 64-byte BIP-39 seed */
  seed_hex: string;
}

/**
 * A transaction record for history display.
 *
 * `vault.get_transaction_history` returns `{txid, from, to, amount,
 * blockHeight, timestamp, status}`; the vault store enriches each row with a
 * client-derived `direction` and `unit` before handing it to the UI, so those
 * two fields are optional here.
 */
export interface TxRecord {
  txid: string;
  from: string;
  to: string;
  amount: string;
  /** Client-derived display unit; not sent by the backend */
  unit?: string;
  /** Client-derived direction; not sent by the backend */
  direction?: 'sent' | 'received';
  status: 'pending' | 'confirmed' | 'failed';
  timestamp?: number | null;
  blockHeight?: number | null;
}

/** Key handle reported by vault.initialize (`crypto_core::KeyHandle`) */
export interface KeyHandle {
  key_id: string;
  key_type: string;
  public_key: number[];
}

/** Response from vault.validate_address */
export interface VaultValidateAddressResponse {
  valid: boolean;
}

/** Response from vault.estimate_fee (`wallet_plugin::FeeEstimate`) */
export interface VaultEstimateFeeResponse {
  fast: string;
  medium: string;
  slow: string;
  unit: string;
}

/** Response from vault.sign_transaction */
export interface VaultSignTransactionResponse {
  signed_tx_hex: string;
}

/** Response from vault.ledger_status */
export interface VaultLedgerStatusResponse {
  available: boolean;
  kind: 'ledger';
}

/** One loaded plugin as reported by vault.list_plugins */
export interface PluginInfo {
  id: string;
  name: string;
  plugin_version: string;
  fpi_version: string;
  external: boolean;
  /** Built-ins report null; external plugins report their manifest signature */
  signature: 'verified' | 'unverified' | null;
  capabilities: (string | Record<string, unknown>)[];
  builds_transactions: boolean;
  /** Network ids supported by the plugin */
  networks: string[];
}

/** Response from vault.list_plugins */
export interface VaultListPluginsResponse {
  plugins: PluginInfo[];
  /** External plugin ids disabled in disabled.txt */
  disabled_external: string[];
}

/** Response from vault.set_plugin_enabled */
export interface VaultSetPluginEnabledResponse {
  id: string;
  enabled: boolean;
  /** Plugin state changes apply on the next vault start */
  effective: 'next_start';
}

/** Response from vault.simulate_transfer */
export interface VaultSimulateTransferResponse {
  success: boolean;
  gasUsed: number;
  gasEstimate: string;
  returnData: string;
  revertReason: string | null;
}

/** Response from vault.broadcast_transaction */
export interface VaultBroadcastTransactionResponse {
  txid: string;
}

/** Response from vault.get_transaction_history */
export interface VaultGetTransactionHistoryResponse {
  transactions: TxRecord[];
}

/** How a tracked pending transaction was produced (`vault_store::PendingTxKind`). */
export type PendingTxKind = 'native' | 'token' | 'multisig' | 'replace';

/** Lifecycle status of a tracked broadcast transaction. */
export type PendingTxStatus = 'pending' | 'confirmed' | 'dropped';

/**
 * One tracked broadcast transaction (`vault_store::PendingTxEntry`).
 *
 * `vault.list_pending_transactions` reconciles `pending` entries against the
 * plugin's transaction history on every read (matching txid confirmed →
 * `confirmed`, failed → `dropped`); entries stay for a 7-day TTL and can be
 * dismissed with `vault.remove_pending_transaction`.
 */
export interface PendingTransactionEntry {
  txid: string;
  network: string;
  /** Owner address the transaction was sent from (may be empty for raw broadcasts). */
  address: string;
  kind: PendingTxKind;
  /** Raw base-unit amount string when known. */
  amount?: string;
  /** Token contract address for `kind === 'token'` when known. */
  asset?: string;
  /** Unix seconds when the entry was recorded. */
  created_at: number;
  status: PendingTxStatus;
  /** Unix seconds of the last reconciliation attempt; null until checked. */
  last_checked?: number | null;
}

/** Response from vault.list_pending_transactions */
export interface VaultListPendingTransactionsResponse {
  entries: PendingTransactionEntry[];
}

/** Response from vault.remove_pending_transaction */
export interface VaultRemovePendingTransactionResponse {
  success: boolean;
  txid: string;
}

/** One encrypted address-book recipient (`vault_store::AddressBookEntry`) */
export interface AddressBookEntry {
  /** Deterministic 16-hex id derived from (network, address) */
  id: string;
  /** Network id the address belongs to */
  network: string;
  /** Validated recipient address */
  address: string;
  /** Recipient name (1..=64 chars) */
  name: string;
  /** Unix seconds when the entry was first stored */
  created_at: number;
}

/** Response from vault.set_account_label */
export interface VaultSetAccountLabelResponse {
  account_id: string;
  /** Trimmed label; empty string means the override was cleared */
  label: string;
}

/** Response from vault.list_labels */
export interface VaultListLabelsResponse {
  /** Map of account id → label */
  labels: Record<string, string>;
}

/** Response from vault.address_book_list */
export interface VaultAddressBookListResponse {
  entries: AddressBookEntry[];
}

/** Response from vault.address_book_remove */
export interface VaultAddressBookRemoveResponse {
  success: boolean;
  id: string;
}

/** Metadata for an ERC-20 token contract (vault.token_metadata) */
export interface TokenMetadata {
  name: string;
  symbol: string;
  decimals: number;
  address: string;
}

/** Response from vault.token_balance */
export interface VaultTokenBalanceResponse {
  /** Raw base-unit balance as a decimal string */
  balance: string;
}

/** Response from vault.send_token */
export interface VaultSendTokenResponse {
  txid: string;
  raw_tx_hex: string;
  network: string;
}

/** Response from vault.eth_call */
export interface VaultEthCallResponse {
  result: string;
}

/** Payment terms echoed back once an x402 challenge is paid */
export interface X402Payment {
  /** CAIP-2 network id, e.g. "eip155:84532" */
  network: string;
  /** Token contract address (USDC) */
  asset: string;
  /** Amount in the asset's base units */
  amount: string;
  /** Recipient address of the payment authorization */
  pay_to: string;
  /** Authorization expiry (unix seconds) */
  valid_before?: number | string;
}

/** Response from vault.x402_pay */
export interface VaultX402PayResponse {
  /** HTTP status of the final response */
  status: number;
  /** Response body (utf-8, capped by the vault) */
  body: string;
  /** True when a 402 challenge was paid and the request retried */
  paid: boolean;
  /** Present when paid is true */
  payment?: X402Payment;
  /** Raw PAYMENT-RESPONSE settlement header when the resource sent one */
  settlement_header?: string | null;
  /** Final request URL */
  url: string;
}

/**
 * Canonical P2WSH multisig descriptor returned by vault.create_multisig.
 *
 * Wire shape (crates/wallet-plugin/src/types.rs `MultisigSpec`, pinned by
 * crates/vault-core/tests/multisig.rs): `pubkeys` is `Vec<Vec<u8>>` and
 * `witness_script` is `Vec<u8>`, so serde serialises both as JSON arrays of
 * byte numbers — NOT hex strings. The stored account's `multisig` metadata
 * (`MultisigInfo`) is the hex-string form.
 */
export interface MultisigSpec {
  m: number;
  n: number;
  /** Compressed public keys in canonical BIP-67 order, raw 33-byte arrays */
  pubkeys: number[][];
  /** Serialized witness script bytes */
  witness_script: number[];
  /** P2WSH bech32 address for the network */
  address: string;
  /** Network id the descriptor was created for */
  network: string;
}

/** Response from vault.create_multisig */
export interface VaultCreateMultisigResponse {
  spec: MultisigSpec;
  /** Stored watch-only account carrying the multisig metadata */
  account: Account;
}

/** Response from vault.build_multisig_spend and vault.sign_multisig_psbt */
export interface VaultMultisigPsbtResponse {
  /** PSBT bytes, hex encoded (no 0x prefix) */
  psbt_hex: string;
}

/** Response from vault.finalize_multisig_psbt */
export interface VaultMultisigFinalizeResponse {
  /** Raw transaction bytes, hex encoded (no 0x prefix) */
  tx_hex: string;
}

/** Response from vault.replace_transaction (RBF fee bump) */
export interface VaultReplaceTransactionResponse {
  /** Signed replacement transaction, hex encoded (no 0x prefix) */
  replacement_tx_hex: string;
  /** True when the vault broadcast the replacement */
  broadcasted: boolean;
  /** Replacement txid, only when broadcasted */
  txid?: string;
  /** Network the replacement belongs to */
  network?: string;
}