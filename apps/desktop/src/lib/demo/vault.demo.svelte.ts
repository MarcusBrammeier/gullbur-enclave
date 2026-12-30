/**
 * Demo-build replacement for src/lib/vault.svelte.ts.
 *
 * vite.demo.config.ts maps every import of the real vault store (static,
 * dynamic and relative) to this module, so IpcClient, ipcWorker and
 * crypto_wasm never enter the demo bundle. State is sample data only: nothing
 * connects to a backend, derives keys, signs or broadcasts.
 */
import type {
  Account,
  AddressBookEntry,
  FeeEstimate,
  NetworkSpec,
  TokenMetadata,
  VaultCreateMultisigResponse,
  VaultExportSeedResponse,
  VaultMultisigFinalizeResponse,
  VaultMultisigPsbtResponse,
  VaultReplaceTransactionResponse,
  VaultSendTokenResponse,
  VaultX402PayResponse,
  VaultLedgerStatusResponse,
  VaultListPluginsResponse,
  VaultSetPluginEnabledResponse,
  PluginInfo,
  TorStatusResponse,
  FiatSettingsResponse,
  FiatPricesResponse,
  TxRecord,
  PendingTransactionEntry,
} from '../types';

export type AccentTheme = 'emerald' | 'violet' | 'amber' | 'cyan' | 'rose';

/** Public example addresses/balances — sample data only, no keys behind them. */
const DEMO_NETWORKS: NetworkSpec[] = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true },
  { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true },
  { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', unit: 'LTC', decimals: 8, active: true },
  { id: 'monero', name: 'Monero', symbol: 'XMR', unit: 'XMR', decimals: 12, active: true },
];

const DEMO_ACCOUNTS: Account[] = [
  {
    id: 'bitcoin-0',
    network: 'bitcoin',
    address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
    index: 0,
    balance: { confirmed: '0.345', unconfirmed: '0', unit: 'BTC' },
  },
  {
    id: 'ethereum-0',
    network: 'ethereum',
    address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
    index: 0,
    balance: { confirmed: '12.452', unconfirmed: '0', unit: 'ETH' },
  },
  {
    id: 'litecoin-0',
    network: 'litecoin',
    address: 'ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p',
    index: 0,
    balance: { confirmed: '42.1', unconfirmed: '0', unit: 'LTC' },
  },
  {
    id: 'monero-0',
    network: 'monero',
    address: '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A',
    index: 0,
    balance: { confirmed: '8.52', unconfirmed: '0', unit: 'XMR' },
  },
];

export const vault = $state({
  connected: false,
  initialized: false,
  isDemo: true,
  vaultStatus: 'Disconnected' as string,
  networks: [] as NetworkSpec[],
  accounts: [] as Account[],
  selectedNetwork: '' as string,
  error: null as string | null,
  torEnabled: false,
  fiatEnabled: false,
  fiatPrices: null as FiatPricesResponse | null,
  testnetOnly: true,
  authStatus: 'unauthenticated' as
    | 'unauthenticated'
    | 'biometric_unlocked'
    | 'password_unlocked'
    | 'hardware_required',
  capability: null as string | null,
  authTimeout: 30,
  authStartedAt: 0,
  theme: 'dark' as 'light' | 'dark' | 'system',
  accent: 'emerald' as AccentTheme,
  showBetaWarning: false,
  labels: {} as Record<string, string>,
  addressBook: [] as AddressBookEntry[],
  pendingTransactions: [] as PendingTransactionEntry[],
});

function demoUnavailable(action: string): Error {
  return new Error(`${action} is not available in this demo build — sample data only.`);
}

/** In-memory sample labels / address book (no backend, resets on reload). */
let demoLabels: Record<string, string> = {};
const DEMO_ADDRESS_BOOK: AddressBookEntry[] = [
  {
    id: 'a1b2c3d4e5f60718',
    network: 'bitcoin',
    address: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh',
    name: 'Alice',
    created_at: 1735689600,
  },
  {
    id: 'b2c3d4e5f6071829',
    network: 'ethereum',
    address: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
    name: 'Bob',
    created_at: 1735689600,
  },
];
let demoAddressBook: AddressBookEntry[] = DEMO_ADDRESS_BOOK.map((entry) => ({ ...entry }));

function sortDemoBook(entries: AddressBookEntry[]): AddressBookEntry[] {
  return [...entries].sort((a, b) => {
    const an = a.name.toLowerCase();
    const bn = b.name.toLowerCase();
    if (an !== bn) return an < bn ? -1 : 1;
    if (a.name !== b.name) return a.name < b.name ? -1 : 1;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
}

function demoBookId(network: string, address: string): string {
  const input = `${network}\n${address}`;
  let hash = 0x811c9dc5;
  let out = '';
  let counter = 0;
  while (out.length < 16) {
    hash = 0x811c9dc5;
    for (const ch of `${counter}:${input}`) {
      hash ^= ch.charCodeAt(0);
      hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    out += hash.toString(16).padStart(8, '0');
    counter += 1;
  }
  return out.slice(0, 16);
}

/** Sample pending-tx entries covering every kind and status chip. */
const demoPendingNow = Math.floor(Date.now() / 1000);
let demoPendingTransactions: PendingTransactionEntry[] = [
  {
    txid: '0x' + 'a1'.repeat(32),
    network: 'ethereum',
    address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
    kind: 'token',
    amount: '25000000',
    asset: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    created_at: demoPendingNow - 90,
    status: 'pending',
    last_checked: null,
  },
  {
    txid: 'bb'.repeat(32),
    network: 'bitcoin',
    address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
    kind: 'native',
    amount: '150000',
    created_at: demoPendingNow - 600,
    status: 'pending',
    last_checked: demoPendingNow - 60,
  },
  {
    txid: 'cc'.repeat(32),
    network: 'litecoin',
    address: 'ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p',
    kind: 'replace',
    amount: '100000',
    created_at: demoPendingNow - 1800,
    status: 'dropped',
    last_checked: demoPendingNow - 120,
  },
  {
    txid: 'dd'.repeat(32),
    network: 'bitcoin',
    address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
    kind: 'multisig',
    amount: '20000',
    created_at: demoPendingNow - 7200,
    status: 'confirmed',
    last_checked: demoPendingNow - 300,
  },
];

function sortDemoPending(entries: PendingTransactionEntry[]): PendingTransactionEntry[] {
  return [...entries].sort((a, b) =>
    b.created_at !== a.created_at ? b.created_at - a.created_at : a.txid.localeCompare(b.txid),
  );
}

function loadSampleState(): void {
  vault.connected = true;
  vault.initialized = true;
  vault.vaultStatus = 'Connected';
  vault.networks = DEMO_NETWORKS;
  vault.accounts = DEMO_ACCOUNTS;
  vault.labels = { ...demoLabels };
  vault.addressBook = sortDemoBook(demoAddressBook);
  vault.pendingTransactions = sortDemoPending(demoPendingTransactions);
  if (!vault.selectedNetwork) vault.selectedNetwork = DEMO_NETWORKS[0].id;
  vault.error = null;
}

export function setVaultError(msg: string | unknown): void {
  vault.error = msg instanceof Error ? msg.message : String(msg ?? '');
}

export async function connect(): Promise<void> {
  loadSampleState();
}

export async function refreshBalances(): Promise<void> {
  loadSampleState();
}

export async function refreshNetworkBalance(_network: string): Promise<void> {
  vault.connected = true;
  vault.error = null;
}

export async function validateAddress(address: string, _network: string): Promise<boolean> {
  return address.trim().length > 0;
}

export async function estimateFee(
  _network: string,
  _recipient: string,
  _amount: string,
): Promise<FeeEstimate[]> {
  return [
    { level: 'slow', fee: '0.000005', estimatedTime: '~60 min' },
    { level: 'medium', fee: '0.00001', estimatedTime: '~30 min' },
    { level: 'fast', fee: '0.00002', estimatedTime: '~10 min' },
  ];
}

export async function sendTransaction(_params: {
  from: string;
  to: string;
  amount: string;
  network: string;
  feeLevel: 'fast' | 'medium' | 'slow';
  accountIndex?: number;
}): Promise<{ txid: string; raw_tx_hex: string; network: string }> {
  throw demoUnavailable('Signing');
}

export async function generateMnemonic(): Promise<string> {
  throw demoUnavailable('Key generation');
}

export async function initialize(_seedPhrase: string, _passphrase?: string): Promise<string | null> {
  throw demoUnavailable('Vault initialization');
}

export async function initializeFromStaged(_passphrase?: string): Promise<string | null> {
  throw demoUnavailable('Vault initialization');
}

export async function clearStagedMnemonic(): Promise<void> {
  // Nothing is ever staged in the demo build; backing out is a no-op.
}

export function disconnect(): void {
  vault.connected = false;
  vault.vaultStatus = 'Disconnected';
  vault.networks = [];
  vault.accounts = [];
  vault.selectedNetwork = '';
  vault.error = null;
}

export function setSelectedNetwork(value: string): void {
  vault.selectedNetwork = value;
}

export function getNetworkSpec(networkId: string): NetworkSpec | undefined {
  return vault.networks.find((network: NetworkSpec) => network.id === networkId);
}

export function getNetworkUnit(networkId: string): string {
  const network = getNetworkSpec(networkId);
  return network?.unit ?? network?.symbol ?? networkId.toUpperCase();
}

export const accountCount = (): number => vault.accounts.length;
export const networkCount = (): number => vault.networks.length;
export const isReady = (): boolean => vault.connected && vault.initialized;

export function setCapability(token: string | null | undefined): void {
  vault.capability = token ?? null;
}

export function clearCapability(): void {
  vault.capability = null;
}

/** Demo build has no native event bridge; security-lock is a no-op. */
export function applySecurityLock(): void {
  vault.capability = null;
  vault.authStatus = 'unauthenticated';
}

export async function installSecurityLockListener(): Promise<() => void> {
  return () => {};
}

/** Demo-build post-unlock refresh (sample state; nothing to migrate). */
export async function completeUnlock(): Promise<void> {
  if (!vault.capability || !vault.connected) return;
  try {
    await refreshLabels();
  } catch { /* non-fatal */ }
  try {
    await migrateLegacyLabels();
  } catch { /* non-fatal */ }
}

// In-memory demo beta-gate state (never persisted; sample surface only).
let demoBetaGateAcknowledged = false;
const DEMO_BETA_NOTICE =
  'Gullbúr Enclave is beta software under active development. Do not use it for your personal funds or for live transactions — it is provided for testing purposes only until it is further proven. Test networks and the local regtest devnet are always available.';

export async function getBetaGate(): Promise<{ mainnet_acknowledged: boolean; notice: string }> {
  return { mainnet_acknowledged: demoBetaGateAcknowledged, notice: DEMO_BETA_NOTICE };
}

export async function setBetaGate(acknowledged: boolean): Promise<{
  mainnet_acknowledged: boolean;
  notice: string;
}> {
  demoBetaGateAcknowledged = acknowledged;
  return { mainnet_acknowledged: demoBetaGateAcknowledged, notice: DEMO_BETA_NOTICE };
}

// ── Capability-card surfaces (stubbed: compile-time demo has no IPC/signing) ──

export async function refreshAccounts(_network?: string): Promise<void> {
  // Sample state only — nothing to refresh in the demo build.
}

export async function exportSeed(): Promise<VaultExportSeedResponse> {
  throw demoUnavailable('Seed export');
}

export async function addWatchOnlyAccount(_params: {
  network: string;
  address: string;
  label?: string;
}): Promise<Account> {
  throw demoUnavailable('Watch-only accounts');
}

export async function createMultisig(_params: {
  network: string;
  m: number;
  pubkeys: string[];
  label?: string;
}): Promise<VaultCreateMultisigResponse> {
  throw demoUnavailable('Multisig');
}

export async function buildMultisigSpend(_params: {
  network: string;
  multisig_address: string;
  to: string;
  amount: string;
  fee: string;
}): Promise<VaultMultisigPsbtResponse> {
  throw demoUnavailable('Multisig');
}

export async function signMultisigPsbt(_params: {
  network: string;
  psbt_hex: string;
  account_index?: number;
}): Promise<VaultMultisigPsbtResponse> {
  throw demoUnavailable('Multisig signing');
}

export async function finalizeMultisigPsbt(_params: {
  network: string;
  psbt_hex: string;
}): Promise<VaultMultisigFinalizeResponse> {
  throw demoUnavailable('Multisig');
}

export async function broadcastTransaction(_params: {
  network: string;
  tx_hex: string;
}): Promise<{ txid: string }> {
  throw demoUnavailable('Broadcast');
}

export async function tokenMetadata(_network: string, _token: string): Promise<TokenMetadata> {
  throw demoUnavailable('Token metadata');
}

export async function tokenBalance(
  _network: string,
  _token: string,
  _owner: string,
): Promise<string> {
  // Sample balance only (42 USDC at 6 decimals) so a seeded watch list renders.
  return '42000000';
}

export async function sendToken(_params: {
  network: string;
  token: string;
  from: string;
  to: string;
  amount: string;
  accountIndex?: number;
}): Promise<VaultSendTokenResponse> {
  throw demoUnavailable('Token sending');
}

export async function ethCall(_network: string, _to: string, _data?: string): Promise<string> {
  throw demoUnavailable('Contract calls');
}

export async function x402Pay(_params: {
  url: string;
  method?: 'GET' | 'POST';
  body?: string;
  headers?: Record<string, string>;
  network?: 'base-sepolia' | 'base';
}): Promise<VaultX402PayResponse> {
  throw demoUnavailable('x402 payments');
}

export async function replaceTransaction(_params: {
  network: string;
  tx_hex: string;
  fee_rate?: number;
  account_index?: number;
  broadcast?: boolean;
}): Promise<VaultReplaceTransactionResponse> {
  throw demoUnavailable('Fee bumps');
}

// ── P1b surfaces: Home grouping, account detail, Add Account dialog ─────────

export async function createAccount(_network: string, _index: number): Promise<Account> {
  throw demoUnavailable('Account derivation');
}

export async function ledgerStatus(): Promise<VaultLedgerStatusResponse> {
  // No hardware surface in the sample build — honest "not detected" probe.
  return { available: false, kind: 'ledger' };
}

export async function ledgerImportEvmAccount(_params: {
  path?: string;
  display?: boolean;
  label?: string;
  network?: string;
}): Promise<Account> {
  throw demoUnavailable('Ledger import');
}

// ── Settings surfaces (sample plugin list only; no backend in the demo) ─────

const DEMO_PLUGINS: PluginInfo[] = [
  {
    id: 'btc',
    name: 'Bitcoin',
    plugin_version: '1.0.0-beta.1',
    fpi_version: '1.0',
    external: false,
    signature: null,
    capabilities: ['balance', 'fee_estimate', 'validate_address', 'build_transaction'],
    builds_transactions: true,
    networks: ['bitcoin', 'bitcoin-testnet'],
  },
  {
    id: 'evm',
    name: 'EVM',
    plugin_version: '1.0.0-beta.1',
    fpi_version: '1.0',
    external: false,
    signature: null,
    capabilities: ['balance', 'fee_estimate', 'validate_address', 'build_transaction', 'token'],
    builds_transactions: true,
    networks: ['ethereum', 'sepolia'],
  },
  {
    id: 'ltc',
    name: 'Litecoin',
    plugin_version: '1.0.0-beta.1',
    fpi_version: '1.0',
    external: false,
    signature: null,
    capabilities: ['balance', 'fee_estimate', 'validate_address', 'build_transaction'],
    builds_transactions: true,
    networks: ['litecoin'],
  },
  {
    id: 'xmr',
    name: 'Monero',
    plugin_version: '1.0.0-beta.1',
    fpi_version: '1.0',
    external: false,
    signature: null,
    capabilities: ['balance', 'validate_address'],
    builds_transactions: false,
    networks: ['monero'],
  },
];

export async function listPlugins(): Promise<VaultListPluginsResponse> {
  return { plugins: DEMO_PLUGINS, disabled_external: [] };
}

export async function setPluginEnabled(
  _id: string,
  _enabled: boolean,
): Promise<VaultSetPluginEnabledResponse> {
  throw demoUnavailable('Plugin management');
}

// ── Tor proxy status (sample build has no backend or Tor daemon) ──────────

export async function getTorStatus(): Promise<TorStatusResponse> {
  return {
    enabled: false,
    wired: false,
    proxy: null,
    daemon_running: false,
    last_error: 'Tor proxy is not available in the demo build.',
  };
}

export async function setTorEnabled(_enabled: boolean): Promise<TorStatusResponse> {
  throw demoUnavailable('Tor proxy');
}

// ── Opt-in fiat price display (deterministic sample prices, no network) ────

let demoFiatEnabled = false;
let demoFiatFetchedAt = 0;

function demoFiatSettings(): FiatSettingsResponse {
  return { enabled: demoFiatEnabled, currency: 'usd' };
}

export async function getFiatSettings(): Promise<FiatSettingsResponse> {
  vault.fiatEnabled = demoFiatEnabled;
  return demoFiatSettings();
}

export async function setFiatEnabled(enabled: boolean): Promise<FiatSettingsResponse> {
  demoFiatEnabled = enabled;
  vault.fiatEnabled = enabled;
  if (enabled && demoFiatFetchedAt === 0) {
    demoFiatFetchedAt = Math.floor(Date.now() / 1000);
  }
  if (!enabled) {
    demoFiatFetchedAt = 0;
    vault.fiatPrices = null;
  }
  return demoFiatSettings();
}

export async function getFiatPrices(_force = false): Promise<FiatPricesResponse> {
  const now = Math.floor(Date.now() / 1000);
  if (demoFiatEnabled && demoFiatFetchedAt === 0) demoFiatFetchedAt = now;
  const stale = demoFiatFetchedAt === 0 || now - demoFiatFetchedAt >= 300;
  const response: FiatPricesResponse = {
    enabled: demoFiatEnabled,
    currency: 'usd',
    fetched_at: demoFiatFetchedAt,
    source: demoFiatFetchedAt > 0 ? 'CoinGecko' : '',
    stale,
    prices:
      demoFiatFetchedAt > 0
        ? { btc_usd: 65000, ltc_usd: 80, eth_usd: 3200, xmr_usd: 160 }
        : {},
  };
  vault.fiatEnabled = response.enabled;
  vault.fiatPrices = response;
  return response;
}

/** Sample history so the account Activity tab renders in the demo build. */
export async function getTransactionHistory(
  address: string,
  network: string,
  limit = 50,
): Promise<TxRecord[]> {
  const unit = getNetworkUnit(network);
  const now = Math.floor(Date.now() / 1000);
  const rows: TxRecord[] = [
    {
      txid: '0x' + 'ab'.repeat(32),
      from: address,
      to: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      amount: '0.05',
      unit,
      direction: 'sent',
      status: 'confirmed',
      blockHeight: 11234567,
      timestamp: now - 3600,
    },
    {
      txid: '0x' + 'cd'.repeat(32),
      from: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
      to: address,
      amount: '0.12',
      unit,
      direction: 'received',
      status: 'confirmed',
      blockHeight: 11234500,
      timestamp: now - 7200,
    },
  ];
  return rows.slice(0, Math.max(0, limit));
}

// ── Encrypted labels + address book (in-memory sample state) ───────────────

export async function listLabels(): Promise<Record<string, string>> {
  vault.labels = { ...demoLabels };
  return vault.labels;
}

export async function refreshLabels(): Promise<Record<string, string>> {
  return listLabels();
}

export async function setAccountLabel(
  accountId: string,
  label: string,
): Promise<{ account_id: string; label: string }> {
  const value = label.trim();
  if (value) demoLabels[accountId] = value;
  else delete demoLabels[accountId];
  vault.labels = { ...demoLabels };
  return { account_id: accountId, label: value };
}

export async function migrateLegacyLabels(): Promise<number> {
  // Sample state only — nothing to migrate in the demo build.
  return 0;
}

export async function addressBookList(): Promise<AddressBookEntry[]> {
  vault.addressBook = sortDemoBook(demoAddressBook);
  return vault.addressBook;
}

export async function refreshAddressBook(): Promise<AddressBookEntry[]> {
  return addressBookList();
}

export async function addressBookAdd(params: {
  network: string;
  address: string;
  name: string;
}): Promise<AddressBookEntry> {
  const network = params.network.trim();
  const address = params.address.trim();
  const name = params.name.trim();
  if (!network) throw new Error('network must be a non-empty string');
  if (!address) throw new Error('address must be a non-empty string');
  const nameChars = [...name].length;
  if (nameChars === 0 || nameChars > 64) throw new Error('name must be 1 to 64 characters');
  const existing = demoAddressBook.find(
    (entry) => entry.network === network && entry.address === address,
  );
  const entry: AddressBookEntry = existing
    ? { ...existing, name }
    : {
        id: demoBookId(network, address),
        network,
        address,
        name,
        created_at: Math.floor(Date.now() / 1000),
      };
  demoAddressBook = [
    ...demoAddressBook.filter((item) => item.id !== entry.id),
    entry,
  ];
  vault.addressBook = sortDemoBook(demoAddressBook);
  return entry;
}

export async function addressBookRemove(
  id: string,
): Promise<{ success: boolean; id: string }> {
  const trimmed = id.trim();
  if (!trimmed) throw new Error('id must be a non-empty string');
  if (!demoAddressBook.some((entry) => entry.id === trimmed)) {
    throw new Error(`unknown address book entry: ${trimmed}`);
  }
  demoAddressBook = demoAddressBook.filter((entry) => entry.id !== trimmed);
  vault.addressBook = sortDemoBook(demoAddressBook);
  return { success: true, id: trimmed };
}

// ── Pending transactions (in-memory sample state; mirrors pending.rs) ──────

export async function listPendingTransactions(): Promise<PendingTransactionEntry[]> {
  const now = Math.floor(Date.now() / 1000);
  demoPendingTransactions = demoPendingTransactions.map((entry) =>
    entry.status === 'pending' ? { ...entry, last_checked: now } : { ...entry },
  );
  vault.pendingTransactions = sortDemoPending(demoPendingTransactions);
  return vault.pendingTransactions;
}

export async function refreshPendingTransactions(): Promise<PendingTransactionEntry[]> {
  return listPendingTransactions();
}

export async function removePendingTransaction(
  txid: string,
): Promise<{ success: boolean; txid: string }> {
  const trimmed = txid.trim();
  if (!trimmed) throw new Error('txid must be a non-empty string');
  if (!demoPendingTransactions.some((entry) => entry.txid === trimmed)) {
    throw new Error(`unknown pending transaction: ${trimmed}`);
  }
  demoPendingTransactions = demoPendingTransactions.filter((entry) => entry.txid !== trimmed);
  vault.pendingTransactions = sortDemoPending(demoPendingTransactions);
  return { success: true, txid: trimmed };
}
