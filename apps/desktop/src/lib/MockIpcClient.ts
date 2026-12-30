/**
 * MockIpcClient — in-memory fixture for vault-core IPC.
 *
 * Dev/Vitest only: `vault.svelte.ts` imports this lazily only when
 * `import.meta.env.DEV && IS_DEMO`, so production bundles never contain it.
 * The shipped web demo is the separate compile-time `build:demo` target
 * (`lib/demo/vault.demo.svelte.ts`); this mock exists so tests and local dev
 * can exercise every handler without a running Rust vault.
 *
 * All 43 `AUTH_TABLE` methods are implemented with the exact JSON shapes the
 * Rust handlers serialise (`crates/vault-core/src/ipc_handlers/*`). Latency is
 * configurable so tests can run with `{ latencyMs: 0, jitterMs: 0 }`.
 */
import { BETA_NOTICE } from './beta/notice';
import type {
  Account,
  AddressBookEntry,
  Balance,
  MultisigInfo,
  MultisigSpec,
  NetworkSpec,
  PendingTransactionEntry,
  PendingTxKind,
  PluginInfo,
  TorStatusResponse,
  FiatSettingsResponse,
  FiatPricesResponse,
  VaultClearStagedResponse,
  VaultEstimateFeeResponse,
  VaultExportSeedResponse,
  VaultGetTransactionHistoryResponse,
  VaultInitializeResponse,
  VaultLedgerStatusResponse,
  VaultListPendingTransactionsResponse,
  VaultListPluginsResponse,
  VaultRemovePendingTransactionResponse,
  VaultReplaceTransactionResponse,
  VaultSetPluginEnabledResponse,
  VaultSignTransactionResponse,
  VaultStatusResponse,
  VaultValidateAddressResponse,
  VaultX402PayResponse,
} from './types';

export interface MockIpcClientOptions {
  /** Base delay per call in ms (default 200, matching the old demo latency). */
  latencyMs?: number;
  /** Additional random jitter in ms (default 300). */
  jitterMs?: number;
}

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const DEMO_MNEMONIC =
  'abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual';
const DEMO_SEED_HEX =
  '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4';
const DEMO_MULTISIG_PUBKEY_A = '02' + '11'.repeat(32);
const DEMO_MULTISIG_PUBKEY_B = '03' + '22'.repeat(32);
const DEMO_MULTISIG_WITNESS =
  '52' + '21' + DEMO_MULTISIG_PUBKEY_A + '21' + DEMO_MULTISIG_PUBKEY_B + '52ae';
const DEMO_CAPABILITY = 'demo-capability-token';
const EVM_NETWORKS = new Set([
  'ethereum',
  'arbitrum',
  'optimism',
  'base',
  'polygon',
  'bnb',
  'sepolia',
  'base-sepolia',
]);

/** All 20 networks from the four built-in plugins (docs/NETWORKS.md). */
const NETWORKS: NetworkSpec[] = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', decimals: 8, is_testnet: false },
  { id: 'bitcoin-testnet', name: 'Bitcoin Testnet', symbol: 'tBTC', decimals: 8, is_testnet: true },
  { id: 'bitcoin-signet', name: 'Bitcoin Signet', symbol: 'sBTC', decimals: 8, is_testnet: true },
  { id: 'bitcoin-regtest', name: 'Bitcoin Regtest', symbol: 'BTC', decimals: 8, is_testnet: true },
  { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', decimals: 18, is_testnet: false },
  { id: 'arbitrum', name: 'Arbitrum One', symbol: 'ETH', decimals: 18, is_testnet: false },
  { id: 'optimism', name: 'OP Mainnet', symbol: 'ETH', decimals: 18, is_testnet: false },
  { id: 'base', name: 'Base', symbol: 'ETH', decimals: 18, is_testnet: false },
  { id: 'polygon', name: 'Polygon', symbol: 'POL', decimals: 18, is_testnet: false },
  { id: 'bnb', name: 'BNB Chain', symbol: 'BNB', decimals: 18, is_testnet: false },
  { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', decimals: 18, is_testnet: true },
  { id: 'base-sepolia', name: 'Base Sepolia', symbol: 'ETH', decimals: 18, is_testnet: true },
  { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', decimals: 8, is_testnet: false },
  { id: 'litecoin-testnet3', name: 'Litecoin Testnet3', symbol: 'tLTC', decimals: 8, is_testnet: true },
  { id: 'litecoin-testnet4', name: 'Litecoin Testnet4', symbol: 'tLTC', decimals: 8, is_testnet: true },
  { id: 'litecoin-testnet', name: 'Litecoin Testnet', symbol: 'tLTC', decimals: 8, is_testnet: true },
  { id: 'monero', name: 'Monero Mainnet', symbol: 'XMR', decimals: 12, is_testnet: false },
  { id: 'monero-stagenet', name: 'Monero Stagenet', symbol: 'XMR', decimals: 12, is_testnet: true },
  { id: 'monero-testnet', name: 'Monero Testnet', symbol: 'XMR', decimals: 12, is_testnet: true },
  { id: 'monero-regtest', name: 'Monero Regtest', symbol: 'XMR', decimals: 12, is_testnet: true },
];

const BUILTIN_PLUGIN_IDS = ['btc', 'evm', 'ltc', 'xmr'];
const EXTERNAL_DEMO_PLUGIN_ID = 'demo-external';

const PLUGINS: PluginInfo[] = [
  {
    id: 'btc',
    name: 'Bitcoin',
    plugin_version: '0.1.0',
    fpi_version: '0.1.0',
    external: false,
    signature: null,
    capabilities: [
      'Signing',
      'Broadcast',
      'Balance',
      'History',
      'FeeEstimation',
      'AddressValidation',
      'AccountCreation',
      'PsbtParsing',
    ],
    builds_transactions: true,
    networks: ['bitcoin', 'bitcoin-testnet', 'bitcoin-signet', 'bitcoin-regtest'],
  },
  {
    id: 'evm',
    name: 'EVM (Ethereum + L2s)',
    plugin_version: '0.1.0',
    fpi_version: '0.1.0',
    external: false,
    signature: null,
    capabilities: [
      'Signing',
      'Broadcast',
      'Balance',
      'History',
      'FeeEstimation',
      'AddressValidation',
      'AccountCreation',
    ],
    builds_transactions: true,
    networks: [
      'ethereum',
      'arbitrum',
      'optimism',
      'base',
      'polygon',
      'bnb',
      'sepolia',
      'base-sepolia',
    ],
  },
  {
    id: 'ltc',
    name: 'Litecoin',
    plugin_version: '0.1.0',
    fpi_version: '0.1.0',
    external: false,
    signature: null,
    capabilities: [
      'Signing',
      'Broadcast',
      'Balance',
      'History',
      'FeeEstimation',
      'AddressValidation',
      'AccountCreation',
    ],
    builds_transactions: true,
    networks: ['litecoin', 'litecoin-testnet3', 'litecoin-testnet4', 'litecoin-testnet'],
  },
  {
    id: 'xmr',
    name: 'Monero',
    plugin_version: '0.1.0',
    fpi_version: '0.1.0',
    external: false,
    signature: null,
    capabilities: [
      'Signing',
      'Broadcast',
      'Balance',
      'History',
      'FeeEstimation',
      'AddressValidation',
      'AccountCreation',
    ],
    builds_transactions: true,
    networks: ['monero', 'monero-stagenet', 'monero-testnet', 'monero-regtest'],
  },
  {
    id: EXTERNAL_DEMO_PLUGIN_ID,
    name: 'Demo External Plugin',
    plugin_version: '0.1.0',
    fpi_version: '0.1.0',
    external: true,
    signature: 'unverified',
    capabilities: ['Balance'],
    builds_transactions: false,
    networks: ['bitcoin-testnet'],
  },
];

/** Wire Account JSON: the backend serialises `Account` without `balance`. */
type WireAccount = Omit<Account, 'balance'>;

function chainFamily(network: string): 'btc' | 'evm' | 'ltc' | 'xmr' {
  if (network.startsWith('bitcoin')) return 'btc';
  if (network.startsWith('litecoin')) return 'ltc';
  if (network.startsWith('monero')) return 'xmr';
  return 'evm';
}

function fnv1a(input: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

function deterministicHex(input: string, length: number): string {
  let out = '';
  let counter = 0;
  while (out.length < length) {
    out += fnv1a(`${counter}:${input}`).toString(16).padStart(8, '0');
    counter += 1;
  }
  return out.slice(0, length);
}

function randomHex(length: number): string {
  let out = '';
  while (out.length < length) out += Math.floor(Math.random() * 16).toString(16);
  return out;
}

function hexToBytes(hex: string): number[] {
  const bytes: number[] = [];
  for (let i = 0; i + 1 < hex.length; i += 2) {
    bytes.push(parseInt(hex.slice(i, i + 2), 16));
  }
  return bytes;
}

function networkUnit(network: string): string {
  return NETWORKS.find((n) => n.id === network)?.symbol ?? network.toUpperCase();
}

function derivationPath(network: string, index: number): string {
  switch (chainFamily(network)) {
    case 'btc':
      return `m/84'/0'/${index}'/0/0`;
    case 'ltc':
      return `m/84'/2'/${index}'/0/0`;
    case 'xmr':
      return `m/44'/128'/${index}'/0/0`;
    default:
      return `m/44'/60'/${index}'/0/0`;
  }
}

function accountId(network: string, index: number): string {
  const family = chainFamily(network);
  return family === 'evm' ? `${network}-${index}` : `${family}-${network}-${index}`;
}

function bech32Body(input: string): string {
  return deterministicHex(input, 58)
    .split('')
    .map((ch) => BECH32_CHARSET[parseInt(ch, 16) % BECH32_CHARSET.length])
    .join('');
}

function derivedAddress(network: string, index: number): string {
  const family = chainFamily(network);
  const seed = `${network}:${index}`;
  if (family === 'evm') return `0x${deterministicHex(seed, 40)}`;
  if (family === 'btc') {
    const hrp = network === 'bitcoin' ? 'bc1q' : network === 'bitcoin-regtest' ? 'bcrt1q' : 'tb1q';
    return `${hrp}${bech32Body(seed)}`;
  }
  if (family === 'ltc') {
    const hrp = network === 'litecoin' ? 'ltc1q' : 'tltc1q';
    return `${hrp}${bech32Body(seed)}`;
  }
  // Monero: 95-char standard address shape (sample data only, not validated).
  return `4${deterministicHex(seed, 94)}`;
}

function demoMultisigAddress(network: string, witnessScript: string): string {
  const hrp = network === 'bitcoin' ? 'bc1q' : network === 'bitcoin-regtest' ? 'bcrt1q' : 'tb1q';
  return `${hrp}${bech32Body(witnessScript)}`;
}

/** Lightweight per-network shape check mirroring the plugin validation. */
function addressValidForNetwork(network: string, address: string): boolean {
  if (!address) return false;
  if (EVM_NETWORKS.has(network)) return /^0x[0-9a-fA-F]{40}$/.test(address);
  if (network.startsWith('bitcoin')) {
    return /^(bc1|tb1|bcrt1)[a-z0-9]{6,}$/i.test(address) || /^[13mn2][a-zA-Z0-9]{25,34}$/.test(address);
  }
  if (network.startsWith('litecoin')) {
    return /^(ltc1|tltc1)[a-z0-9]{6,}$/i.test(address) || /^[LM3mn2][a-zA-Z0-9]{25,34}$/.test(address);
  }
  if (network.startsWith('monero')) return /^[48][0-9A-Za-z]{90,}$/.test(address);
  return true;
}

function demoMultisigAccount(): WireAccount {
  const address = demoMultisigAddress('bitcoin-regtest', DEMO_MULTISIG_WITNESS);
  return {
    id: `watch-only:bitcoin-regtest:${address}`,
    network: 'bitcoin-regtest',
    address,
    path: null,
    label: 'Demo 2-of-2 treasury',
    index: 0,
    watch_only: true,
    multisig: {
      m: 2,
      n: 2,
      pubkeys: [DEMO_MULTISIG_PUBKEY_A, DEMO_MULTISIG_PUBKEY_B],
      witness_script: DEMO_MULTISIG_WITNESS,
    },
  };
}

function baseAccounts(): WireAccount[] {
  return [
    {
      id: 'ethereum-0',
      network: 'ethereum',
      address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
      path: "m/44'/60'/0'/0/0",
      label: null,
      index: 0,
    },
    {
      id: 'ethereum-1',
      network: 'ethereum',
      address: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      path: "m/44'/60'/0'/0/1",
      label: null,
      index: 1,
    },
    {
      id: 'bitcoin-0',
      network: 'bitcoin',
      address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
      path: "m/84'/0'/0'/0/0",
      label: null,
      index: 0,
    },
    {
      id: 'monero-0',
      network: 'monero',
      address: '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A',
      path: "m/44'/128'/0'/0/0",
      label: null,
      index: 0,
    },
    {
      id: 'litecoin-0',
      network: 'litecoin',
      address: 'ltc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
      path: "m/84'/2'/0'/0/0",
      label: null,
      index: 0,
    },
    {
      id: 'polygon-0',
      network: 'polygon',
      address: '0x4838B106FCe9647Bdf1E7877BF73cE8B0BAD5f97',
      path: "m/44'/60'/0'/0/0",
      label: null,
      index: 0,
    },
    {
      id: 'sepolia-0',
      network: 'sepolia',
      address: '0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B',
      path: "m/44'/60'/0'/0/0",
      label: null,
      index: 0,
    },
    demoMultisigAccount(),
  ];
}

interface PendingCall {
  resolve: (v: unknown) => void;
  reject: (e: Error) => void;
}

export class MockIpcClient {
  private nextId = 1;
  private pending = new Map<number, PendingCall>();
  private connected = false;
  private initialized = true;
  private betaGateAcknowledged = false;
  private stagedMnemonic: string | null = null;
  private accounts: WireAccount[] = baseAccounts();
  private disabledExternal: string[] = [];
  private labels: Record<string, string> = {};
  private addressBook: AddressBookEntry[] = [];
  private pendingTxs: PendingTransactionEntry[] = [];
  private torEnabled = false;
  private fiatEnabled = false;
  private fiatFetchedAt = 0;
  /** Simulated user approvals for every approval-gated mutator (dev/test). */
  readonly simulatedApprovals: Array<{ method: string; summary: Record<string, string> }> = [];
  private readonly minLatency: number;
  private readonly jitter: number;
  onAuthRequired?: () => void;

  constructor(options: MockIpcClientOptions = {}) {
    this.minLatency = Math.max(0, options.latencyMs ?? 200);
    this.jitter = Math.max(0, options.jitterMs ?? 300);
  }

  /**
   * Auto-simulate an interactive approval for approval-gated handlers.
   * The real engine blocks until the desktop approval window answers; the
   * mock approves immediately so UI tests need no approval queue fixture.
   */
  private autoApprove(method: string, summary: Record<string, string> = {}): void {
    this.simulatedApprovals.push({ method, summary });
  }

  /**
   * Mirror the backend's best-effort pending-tx recorder: broadcast paths add
   * an entry with optional owner/amount/asset metadata. Unknown fields fall
   * back exactly like `ipc_handlers/pending.rs`.
   */
  private recordPending(
    request: Record<string, unknown>,
    txid: string,
    fallbackKind: PendingTxKind,
  ): void {
    const network = String(request.network ?? 'bitcoin');
    const addressRaw = request.from ?? request.address ?? request.owner;
    const address = typeof addressRaw === 'string' ? addressRaw.trim() : '';
    const assetRaw = request.asset ?? request.token;
    const asset = typeof assetRaw === 'string' && assetRaw.trim() ? assetRaw.trim() : undefined;
    const amountRaw = request.amount;
    const amount =
      typeof amountRaw === 'string' && amountRaw.trim()
        ? amountRaw.trim()
        : typeof amountRaw === 'number'
          ? String(amountRaw)
          : undefined;
    const requestedKind = request.kind;
    const kind: PendingTxKind =
      requestedKind === 'native' ||
      requestedKind === 'token' ||
      requestedKind === 'multisig' ||
      requestedKind === 'replace'
        ? requestedKind
        : fallbackKind;
    const entry: PendingTransactionEntry = {
      txid,
      network,
      address,
      kind,
      ...(amount !== undefined ? { amount } : {}),
      ...(asset !== undefined ? { asset } : {}),
      created_at: Math.floor(Date.now() / 1000),
      status: 'pending',
      last_checked: null,
    };
    this.pendingTxs = [entry, ...this.pendingTxs.filter((item) => item.txid !== txid)];
  }

  private sortedPending(): PendingTransactionEntry[] {
    return [...this.pendingTxs].sort((a, b) =>
      b.created_at !== a.created_at ? b.created_at - a.created_at : a.txid.localeCompare(b.txid),
    );
  }

  /** Honest Tor status snapshot: no daemon is probed in the mock. */
  private torStatus(): TorStatusResponse {
    return {
      enabled: this.torEnabled,
      wired: true,
      proxy: this.torEnabled ? 'socks5h://127.0.0.1:9050' : null,
      daemon_running: false,
    };
  }

  /** Opt-in fiat settings snapshot (`vault.get_fiat_settings` shape). */
  private fiatSettings(): FiatSettingsResponse {
    return { enabled: this.fiatEnabled, currency: 'usd' };
  }

  /**
   * Deterministic fake CoinGecko prices (`vault.get_fiat_prices` shape).
   * Mirrors the Rust service: no fetch while disabled; on-demand fetch when
   * enabled and the cache is empty/stale or `force` is set; 5-minute TTL.
   */
  private fiatPricesSnapshot(force = false): FiatPricesResponse {
    const now = Math.floor(Date.now() / 1000);
    if (this.fiatEnabled && (force || this.fiatFetchedAt === 0)) {
      this.fiatFetchedAt = now;
    }
    const stale = this.fiatFetchedAt === 0 || now - this.fiatFetchedAt >= 300;
    const hasCache = this.fiatFetchedAt > 0;
    return {
      enabled: this.fiatEnabled,
      currency: 'usd',
      fetched_at: this.fiatFetchedAt,
      source: hasCache ? 'CoinGecko' : '',
      stale,
      prices: hasCache
        ? { btc_usd: 65000, ltc_usd: 80, eth_usd: 3200, xmr_usd: 160 }
        : {},
    };
  }

  async connect(_port?: number, _authToken?: string): Promise<void> {
    this.connected = true;
    if (this.minLatency > 0) await new Promise((r) => setTimeout(r, this.minLatency));
  }

  disconnect(): void {
    this.connected = false;
    for (const [, p] of this.pending) {
      p.reject(new Error('Connection closed'));
    }
    this.pending.clear();
  }

  async call(method: string, params: unknown = {}): Promise<unknown> {
    const id = this.nextId++;
    if (!this.connected) throw new Error('Not connected');

    // Simulate network delay (configurable to 0 for tests).
    const delay = this.minLatency + Math.random() * this.jitter;
    if (delay > 0) await new Promise((r) => setTimeout(r, delay));

    return this.handleMethod(method, params, id);
  }

  private handleMethod(method: string, params: unknown, _id: number): unknown {
    const request = (params ?? {}) as Record<string, unknown>;

    switch (method) {
      case 'vault.status': {
        const status: VaultStatusResponse = {
          initialized: this.initialized,
          status: this.initialized ? 'Initialized' : 'Connected',
          plugin_ids: [...BUILTIN_PLUGIN_IDS],
          networks: NETWORKS,
          accounts: this.accounts as unknown as Account[],
          testnet_only: true,
        };
        return status;
      }

      case 'vault.initialize': {
        const seedPhrase = typeof request.seed_phrase === 'string' ? request.seed_phrase : '';
        const passphrase = typeof request.passphrase === 'string' ? request.passphrase : '';
        if (passphrase.length < 8) {
          throw new Error('passphrase too short');
        }
        const useStaged = seedPhrase === '' && this.stagedMnemonic !== null;
        const phrase = seedPhrase || (useStaged ? this.stagedMnemonic! : DEMO_MNEMONIC);
        this.initialized = true;
        this.stagedMnemonic = null;
        const response: VaultInitializeResponse = {
          success: true,
          initialized: true,
          master_key: {
            key_id: 'bip44-eth-0',
            key_type: 'Secp256k1',
            public_key: hexToBytes('02' + deterministicHex(phrase, 64)),
          },
        };
        // Rust only returns the mnemonic when it generated / used a staged phrase.
        if (seedPhrase === '') response.mnemonic = phrase;
        return response;
      }

      case 'vault.stage_mnemonic': {
        this.stagedMnemonic = DEMO_MNEMONIC;
        return { mnemonic: this.stagedMnemonic };
      }

      case 'vault.clear_staged': {
        this.stagedMnemonic = null;
        const response: VaultClearStagedResponse = { success: true };
        return response;
      }

      case 'vault.create_account': {
        this.autoApprove('vault.create_account');
        const network = String(request.network ?? 'bitcoin');
        if (!NETWORKS.some((n) => n.id === network)) {
          throw new Error(`unknown network '${network}'`);
        }
        const index = Number.isFinite(Number(request.index)) ? Number(request.index) : 0;
        const account: WireAccount = {
          id: accountId(network, index),
          network,
          address: derivedAddress(network, index),
          path: derivationPath(network, index),
          label: null,
          index,
        };
        this.accounts.push(account);
        return account;
      }

      case 'vault.add_watch_only_account': {
        const network = String(request.network ?? 'bitcoin');
        const address = String(request.address ?? '').trim();
        const label =
          typeof request.label === 'string' && request.label.trim() ? request.label.trim() : null;
        if (!NETWORKS.some((n) => n.id === network)) {
          throw new Error(`unknown network '${network}'`);
        }
        if (!address) throw new Error('invalid address');
        if (this.accounts.some((acct) => acct.network === network && acct.address === address)) {
          throw new Error('account already exists for this network and address');
        }
        const account: WireAccount = {
          id: `watch-only:${network}:${address}`,
          network,
          address,
          path: null,
          label,
          index: 0,
          watch_only: true,
        };
        this.accounts.push(account);
        return account;
      }

      case 'vault.export_seed': {
        const response: VaultExportSeedResponse = {
          mnemonic: DEMO_MNEMONIC,
          seed_hex: DEMO_SEED_HEX,
        };
        return response;
      }

      case 'vault.get_balance': {
        const network = String(request.network ?? 'bitcoin');
        const balance: Balance = {
          confirmed: (Math.random() * 10).toFixed(3),
          unconfirmed: '0',
          unit: networkUnit(network),
        };
        return balance;
      }

      case 'vault.sign_transaction': {
        const response: VaultSignTransactionResponse = {
          signed_tx_hex: '02f86b010285' + randomHex(40),
        };
        return response;
      }

      case 'vault.send_transaction': {
        this.autoApprove('vault.send_transaction');
        const network = String(request.network ?? 'bitcoin');
        const txid = randomHex(64);
        this.recordPending(request, txid, 'native');
        return {
          txid,
          raw_tx_hex: '02f86b' + randomHex(40),
          network,
        };
      }

      case 'vault.broadcast_transaction': {
        this.autoApprove('vault.broadcast_transaction');
        const txid = randomHex(64);
        const hasAsset = Boolean(request.asset ?? request.token);
        this.recordPending(request, txid, hasAsset ? 'token' : 'native');
        return { txid };
      }

      case 'vault.create_multisig': {
        const network = String(request.network ?? 'bitcoin');
        const m = Number(request.m ?? 2);
        const rawPubkeys = Array.isArray(request.pubkeys)
          ? request.pubkeys.map((key) => String(key).toLowerCase())
          : [];
        const pubkeys = [...rawPubkeys].sort();
        const n = pubkeys.length;
        if (n === 0 || n > 16) {
          throw new Error('pubkeys must contain between 1 and 16 compressed public keys');
        }
        if (!Number.isInteger(m) || m < 1 || m > n) {
          throw new Error('m must be between 1 and the number of pubkeys supplied');
        }
        const witnessScript =
          (0x50 + m).toString(16) +
          pubkeys.map((key) => `21${key}`).join('') +
          (0x50 + n).toString(16) +
          'ae';
        const address = demoMultisigAddress(network, witnessScript);
        if (this.accounts.some((acct) => acct.network === network && acct.address === address)) {
          throw new Error('account already exists for this network and address');
        }
        const label =
          typeof request.label === 'string' && request.label.trim() ? request.label.trim() : null;
        const multisig: MultisigInfo = { m, n, pubkeys, witness_script: witnessScript };
        const account: WireAccount = {
          id: `watch-only:${network}:${address}`,
          network,
          address,
          path: null,
          label,
          index: 0,
          watch_only: true,
          multisig,
        };
        this.accounts.push(account);
        const spec: MultisigSpec = {
          m,
          n,
          pubkeys: pubkeys.map(hexToBytes),
          witness_script: hexToBytes(witnessScript),
          address,
          network,
        };
        return { spec, account };
      }

      case 'vault.build_multisig_spend': {
        const network = String(request.network ?? 'bitcoin');
        const address = String(request.multisig_address ?? '');
        if (
          !this.accounts.some(
            (acct) =>
              acct.network === network &&
              acct.address === address &&
              acct.multisig !== undefined &&
              acct.multisig !== null,
          )
        ) {
          throw new Error(`unknown multisig account for ${network}`);
        }
        return { psbt_hex: `70736274ff01${randomHex(80)}` };
      }

      case 'vault.sign_multisig_psbt': {
        const psbt = String(request.psbt_hex ?? '');
        if (!psbt) throw new Error('missing psbt_hex');
        const index = Number(request.account_index ?? 0);
        const sig = Number.isFinite(index)
          ? Math.max(0, Math.floor(index)).toString(16).padStart(2, '0')
          : '00';
        return { psbt_hex: `${psbt}534947${sig}` };
      }

      case 'vault.finalize_multisig_psbt': {
        const psbt = String(request.psbt_hex ?? '');
        if (!psbt) throw new Error('missing psbt_hex');
        return { tx_hex: `020000000001${randomHex(140)}` };
      }

      case 'vault.token_metadata': {
        const token = String(request.token ?? '0x0000000000000000000000000000000000000000');
        return { name: 'USD Coin', symbol: 'USDC', decimals: 6, address: token };
      }

      case 'vault.token_balance':
        return { balance: '42000000' };

      case 'vault.send_token': {
        this.autoApprove('vault.send_token');
        const network = String(request.network ?? 'ethereum');
        const txid = randomHex(64);
        this.recordPending(request, txid, 'token');
        return {
          txid,
          raw_tx_hex: '02f8b001808477359400' + randomHex(20),
          network,
        };
      }

      case 'vault.eth_call': {
        if (typeof request.data === 'string' && request.data.length > 2) {
          return { result: '0x' + '00'.repeat(31) + '01' };
        }
        return { result: '0x' };
      }

      case 'vault.x402_pay': {
        const url = String(request.url ?? 'https://example.com/paid');
        const requestedNetwork = request.network;
        if (
          requestedNetwork !== undefined &&
          requestedNetwork !== 'base' &&
          requestedNetwork !== 'base-sepolia' &&
          requestedNetwork !== 'eip155:8453' &&
          requestedNetwork !== 'eip155:84532'
        ) {
          throw new Error('network must be "base-sepolia" or "base"');
        }
        const mainnet = requestedNetwork === 'base' || requestedNetwork === 'eip155:8453';
        const network = mainnet ? 'eip155:8453' : 'eip155:84532';
        const asset = mainnet
          ? '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'
          : '0x036CbD53842c5426634e7929541eC2318f3dCF7e';
        // Demo shortcut: a URL containing "free" answers 200 without a challenge.
        if (url.toLowerCase().includes('free')) {
          const unpaid: VaultX402PayResponse = {
            status: 200,
            body: JSON.stringify({ ok: true, note: 'demo resource: no payment required' }),
            paid: false,
            url,
          };
          return unpaid;
        }
        const paid: VaultX402PayResponse = {
          status: 200,
          body: JSON.stringify({ ok: true, paid: true, resource: url }),
          paid: true,
          payment: {
            network,
            asset,
            amount: '10000',
            pay_to: '0x209693Bc6afc0C5328bA36FaF03C514EF312287C',
            valid_before: Math.floor(Date.now() / 1000) + 3600,
          },
          settlement_header: 'eyJzdW...IifQ==',
          url,
        };
        return paid;
      }

      case 'vault.replace_transaction': {
        const network = String(request.network ?? 'bitcoin');
        const replacement = '020000000001' + randomHex(60);
        if (Boolean(request.broadcast)) {
          const txid = randomHex(64);
          this.recordPending(request, txid, 'replace');
          const response: VaultReplaceTransactionResponse = {
            replacement_tx_hex: replacement,
            broadcasted: true,
            txid,
            network,
          };
          return response;
        }
        const response: VaultReplaceTransactionResponse = {
          replacement_tx_hex: replacement,
          broadcasted: false,
          network,
        };
        return response;
      }

      case 'vault.list_pending_transactions': {
        // Mirrors the backend reconcile: pending rows get last_checked set on
        // every read; confirmed/dropped rows keep their previous check time.
        const now = Math.floor(Date.now() / 1000);
        this.pendingTxs = this.pendingTxs.map((entry) =>
          entry.status === 'pending' ? { ...entry, last_checked: now } : { ...entry },
        );
        const response: VaultListPendingTransactionsResponse = {
          entries: this.sortedPending(),
        };
        return response;
      }

      case 'vault.remove_pending_transaction': {
        const txid = typeof request.txid === 'string' ? request.txid.trim() : '';
        if (!txid) throw new Error('txid must be a non-empty string');
        if (!this.pendingTxs.some((entry) => entry.txid === txid)) {
          throw new Error(`unknown pending transaction: ${txid}`);
        }
        this.pendingTxs = this.pendingTxs.filter((entry) => entry.txid !== txid);
        const response: VaultRemovePendingTransactionResponse = { success: true, txid };
        return response;
      }

      case 'vault.get_transaction_history': {
        // Rust shape: {txid, from, to, amount, blockHeight, timestamp, status}
        // — no unit/direction (the store derives those client-side).
        const response: VaultGetTransactionHistoryResponse = {
          transactions: [
            {
              txid: '0x' + randomHex(64),
              from: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
              to: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
              amount: '0.05',
              status: 'confirmed',
              blockHeight: 11234567,
              timestamp: Math.floor(Date.now() / 1000 - 3600),
            },
            {
              txid: '0x' + randomHex(64),
              from: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
              to: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
              amount: '0.12',
              status: 'confirmed',
              blockHeight: 11234500,
              timestamp: Math.floor(Date.now() / 1000 - 7200),
            },
            {
              txid: '0x' + randomHex(64),
              from: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
              to: '0x4838B106FCe9647Bdf1E7877BF73cE8B0BAD5f97',
              amount: '1.0',
              status: 'confirmed',
              blockHeight: 11234400,
              timestamp: Math.floor(Date.now() / 1000 - 14400),
            },
            {
              txid: '0x' + randomHex(64),
              from: '',
              to: '0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B',
              amount: '0.5',
              status: 'pending',
              blockHeight: null,
              timestamp: Math.floor(Date.now() / 1000 - 300),
            },
          ],
        };
        return response;
      }

      case 'vault.estimate_fee': {
        const network = String(request.network ?? 'bitcoin');
        const family = chainFamily(network);
        const response: VaultEstimateFeeResponse = {
          fast: family === 'evm' ? '15.2' : '15',
          medium: family === 'evm' ? '12.8' : '12',
          slow: family === 'evm' ? '10.1' : '10',
          unit: family === 'evm' ? 'gwei' : 'sat/vB',
        };
        return response;
      }

      case 'vault.validate_address': {
        const address = String(request.address ?? '').trim();
        const response: VaultValidateAddressResponse = { valid: address.length > 0 };
        return response;
      }

      case 'vault.get_beta_gate':
        return { mainnet_acknowledged: this.betaGateAcknowledged, notice: BETA_NOTICE };

      case 'vault.set_beta_gate': {
        this.autoApprove('vault.set_beta_gate', { acknowledged: String(Boolean(request.acknowledged)) });
        this.betaGateAcknowledged = Boolean(request.acknowledged);
        return { mainnet_acknowledged: this.betaGateAcknowledged, notice: BETA_NOTICE };
      }

      // ── Tor SOCKS5 proxy (mirrors crates/vault-core/src/tor.rs) ─────────

      case 'vault.get_tor_status':
        return this.torStatus();

      case 'vault.set_tor_enabled': {
        if (typeof request.enabled !== 'boolean') {
          throw new Error('enabled must be a boolean');
        }
        this.autoApprove('vault.set_tor_enabled', { enabled: String(request.enabled) });
        this.torEnabled = request.enabled;
        return this.torStatus();
      }

      // ── Opt-in fiat price display (mirrors crates/vault-core/src/fiat.rs) ──

      case 'vault.get_fiat_settings':
        return this.fiatSettings();

      case 'vault.set_fiat_enabled': {
        if (typeof request.enabled !== 'boolean') {
          throw new Error('enabled must be a boolean');
        }
        this.fiatEnabled = request.enabled;
        return this.fiatSettings();
      }

      case 'vault.get_fiat_prices': {
        if (request.force !== undefined && typeof request.force !== 'boolean') {
          throw new Error('force must be a boolean');
        }
        return this.fiatPricesSnapshot(Boolean(request.force));
      }

      // ── Encrypted labels & address book ─────────────────────────────────

      case 'vault.set_account_label': {
        const accountId =
          typeof request.account_id === 'string' ? request.account_id.trim() : '';
        if (!accountId) throw new Error('account_id must be a non-empty string');
        if (typeof request.label !== 'string') throw new Error('label must be a string');
        const label = request.label.trim();
        if ([...label].length > 64) throw new Error('label must be at most 64 characters');
        if (label) this.labels[accountId] = label;
        else delete this.labels[accountId];
        return { account_id: accountId, label };
      }

      case 'vault.list_labels':
        return { labels: { ...this.labels } };

      case 'vault.address_book_add': {
        const network = typeof request.network === 'string' ? request.network.trim() : '';
        if (!network) throw new Error('network must be a non-empty string');
        if (!NETWORKS.some((n) => n.id === network)) {
          throw new Error(`unknown network '${network}'`);
        }
        const address = typeof request.address === 'string' ? request.address.trim() : '';
        if (!address) throw new Error('address must be a non-empty string');
        if (!addressValidForNetwork(network, address)) {
          throw new Error(`address is not valid for network '${network}'`);
        }
        const name = typeof request.name === 'string' ? request.name.trim() : '';
        const nameChars = [...name].length;
        if (nameChars === 0 || nameChars > 64) {
          throw new Error('name must be 1 to 64 characters');
        }
        const existing = this.addressBook.find(
          (entry) => entry.network === network && entry.address === address,
        );
        this.autoApprove('vault.address_book_add', { network, address, name });
        const entry: AddressBookEntry = existing
          ? { ...existing, name }
          : {
              id: deterministicHex(`${network}\n${address}`, 16),
              network,
              address,
              name,
              created_at: Math.floor(Date.now() / 1000),
            };
        this.addressBook = [
          ...this.addressBook.filter((item) => item.id !== entry.id),
          entry,
        ];
        return entry;
      }

      case 'vault.address_book_list': {
        const entries = [...this.addressBook].sort((a, b) => {
          const an = a.name.toLowerCase();
          const bn = b.name.toLowerCase();
          if (an !== bn) return an < bn ? -1 : 1;
          if (a.name !== b.name) return a.name < b.name ? -1 : 1;
          return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
        });
        return { entries };
      }

      case 'vault.address_book_remove': {
        const id = typeof request.id === 'string' ? request.id.trim() : '';
        if (!id) throw new Error('id must be a non-empty string');
        const found = this.addressBook.some((entry) => entry.id === id);
        if (!found) throw new Error(`unknown address book entry: ${id}`);
        this.autoApprove('vault.address_book_remove', { id });
        this.addressBook = this.addressBook.filter((entry) => entry.id !== id);
        return { success: true, id };
      }

      // ── Ledger (L2: presence probe + EVM address import) ────────────────

      case 'vault.ledger_status': {
        const status: VaultLedgerStatusResponse = { available: true, kind: 'ledger' };
        return status;
      }

      case 'vault.ledger_import_evm_account': {
        const path =
          typeof request.path === 'string' && request.path.trim()
            ? request.path.trim()
            : "m/44'/60'/0'/0/0";
        const network =
          typeof request.network === 'string' && request.network.trim()
            ? request.network.trim()
            : 'sepolia';
        if (!EVM_NETWORKS.has(network)) {
          throw new Error(`network '${network}' is not an EVM network`);
        }
        const pubkey = '04' + deterministicHex(`ledger:${path}`, 128);
        const address = '0x' + deterministicHex(`ledger-address:${pubkey}`, 40);
        if (this.accounts.some((acct) => acct.address.toLowerCase() === address.toLowerCase())) {
          throw new Error('account already exists');
        }
        const hardwareCount = this.accounts.filter((acct) => acct.hardware).length;
        const requestedLabel =
          typeof request.label === 'string' && request.label.trim() ? request.label.trim() : null;
        const account: WireAccount = {
          id: `hw:ledger:${address}`,
          network,
          address,
          path,
          label: requestedLabel ?? `Ledger ${hardwareCount + 1}`,
          index: 0,
          hardware: { kind: 'ledger', path, pubkey },
        };
        this.accounts.push(account);
        return account;
      }

      // ── Plugin management ───────────────────────────────────────────────

      case 'vault.list_plugins': {
        const response: VaultListPluginsResponse = {
          plugins: PLUGINS,
          disabled_external: [...this.disabledExternal],
        };
        return response;
      }

      case 'vault.set_plugin_enabled': {
        const id = typeof request.id === 'string' ? request.id : '';
        const enabled = Boolean(request.enabled);
        const plugin = PLUGINS.find((entry) => entry.id === id && entry.external);
        if (!plugin) throw new Error(`unknown external plugin: ${id}`);
        this.autoApprove('vault.set_plugin_enabled', { id, enabled: String(enabled) });
        this.disabledExternal = this.disabledExternal.filter((entry) => entry !== id);
        if (!enabled) this.disabledExternal.push(id);
        const response: VaultSetPluginEnabledResponse = {
          id,
          enabled,
          effective: 'next_start',
        };
        return response;
      }

      // ── Unlock / non-IPC Tauri-command surface ──────────────────────────

      case 'lock_vault':
        return { success: true };

      // Demo-mode unlock surface: returns a fake capability so the store's
      // F8 plumbing has a token to carry (real backend mints real tokens).
      case 'vault.unlock':
        return { unlocked: true, capability: DEMO_CAPABILITY };

      case 'password_unlock_vault':
      case 'biometric_unlock_vault':
        return {
          initialized: true,
          connected: true,
          tor_enabled: false,
          active_plugins: [...BUILTIN_PLUGIN_IDS],
          capability: DEMO_CAPABILITY,
        };

      case 'confirm_hardware':
        return { confirmed: true, capability: DEMO_CAPABILITY };

      case 'get_security_stats':
        return {
          auth_status: 'biometric_unlocked',
          auto_lock_remaining: 28,
          failed_attempts: 0,
          biometry_enabled: true,
        };

      case 'toggle_tor':
        return { tor_enabled: Boolean(request.enabled ?? true) };

      default:
        throw new Error(`Unknown method: ${method}`);
    }
  }
}
