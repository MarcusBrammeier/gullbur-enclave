/**
 * Wallet home model (U7). Pure and testable: turns the legacy vault store's
 * networks/accounts into the four chain rows the home screen renders, and
 * derives the send chip for every chain from the CI capability matrix.
 */
import type { Account, NetworkSpec, TxRecord } from '../types';
import { MATRIX, cellFact, cellFor } from '../capabilities/matrix';
import type { TrustFact } from '../trust/types';
import type { FiatChain } from '../fiat';

export type ChainId = 'btc' | 'evm' | 'ltc' | 'xmr';
export type RowState = 'ok' | 'empty' | 'loading' | 'error';
export type SendMode = 'enabled' | 'disabled' | 'read_only' | 'failed';

/** One network's own balance inside a chain family (ETH ≠ POL ≠ testnet). */
export interface ChainNetworkBalance {
  network: string;
  name: string;
  unit: string;
  balance: string;
  state: RowState;
  error?: string;
  isTestnet: boolean;
  /** Canonical fiat price bucket; null for L2s/testnets (never eth_usd). */
  priceChain: FiatChain | null;
}

export interface ChainRow {
  chain: ChainId;
  name: string;
  balance: string;
  unit: string;
  lastUpdated: string | null;
  state: RowState;
  error?: string;
  send: SendMode;
  /** Per-network breakdown; the row total is the primary network only. */
  networks: ChainNetworkBalance[];
  /** Fiat price bucket for the primary network (null = don't price it). */
  fiatChain: FiatChain | null;
}

export const EMPTY_STATE_TEXT = 'No funds yet. Check Capabilities before depositing.';
export const BALANCE_ERROR_TEXT = "Couldn't read balance";

const CHAIN_ORDER: ChainId[] = ['btc', 'evm', 'ltc', 'xmr'];

const CHAIN_META: Record<ChainId, { name: string; unit: string }> = {
  btc: { name: 'Bitcoin', unit: 'BTC' },
  evm: { name: 'Ethereum', unit: 'ETH' },
  ltc: { name: 'Litecoin', unit: 'LTC' },
  xmr: { name: 'Monero', unit: 'XMR' },
};

/** Map a vault network id to its chain family. EVM L2s fold into 'evm'. */
export function chainFamily(network: string): ChainId | null {
  const id = network.trim().toLowerCase();
  if (!id) return null;
  if (id === 'btc' || id.startsWith('bitcoin')) return 'btc';
  if (id === 'ltc' || id.startsWith('litecoin')) return 'ltc';
  if (id === 'xmr' || id.startsWith('monero')) return 'xmr';
  if (id === 'eth' || id.startsWith('evm')) return 'evm';
  for (const prefix of ['ethereum', 'sepolia', 'polygon', 'arbitrum', 'optimism', 'base', 'bnb']) {
    if (id === prefix || id.startsWith(`${prefix}-`) || id.startsWith(`${prefix}_`)) return 'evm';
  }
  return null;
}

/**
 * Send trust fact for a chain: the broadcast cell from the CI capability
 * matrix, with its evidence test. No chain is special-cased.
 */
export function sendChipFor(chain: string): TrustFact {
  const cell = cellFor(MATRIX, chain, 'broadcast');
  return cellFact(chain, 'broadcast', cell);
}

/** The Send control is shown only when the chain's broadcast fact is verified. */
export function sendControlVisible(chain: string): boolean {
  return sendChipFor(chain).state === 'verified';
}

function sendModeFor(chain: ChainId): SendMode {
  const fact = sendChipFor(chain);
  if (fact.state === 'failed') return 'failed';
  if (fact.state === 'unverified') return 'disabled';
  return 'enabled';
}

const SCALE = 12;

function networkDecimals(network: string, networks: readonly NetworkSpec[]): number {
  const spec = networks.find((n) => n.id === network);
  if (typeof spec?.decimals === 'number' && Number.isFinite(spec.decimals) && spec.decimals >= 0) {
    return Math.min(36, Math.floor(spec.decimals));
  }
  const family = chainFamily(network);
  if (family === 'btc' || family === 'ltc') return 8;
  if (family === 'xmr') return 12;
  return 18;
}

function parseUnits(value: string, decimals = SCALE): bigint | null {
  const trimmed = value.trim();
  if (!/^-?\d+(?:\.\d+)?$/.test(trimmed)) return null;
  const places = Math.max(0, Math.min(36, Math.floor(decimals)));
  const negative = trimmed.startsWith('-');
  const [whole, frac = ''] = trimmed.replace('-', '').split('.');
  if (frac.length > places) {
    // Backend balances should fit; reject precision we cannot represent
    // exactly instead of silently rounding.
    return null;
  }
  const padded = frac.padEnd(places, '0');
  const factor = 10n ** BigInt(places);
  const units = BigInt(whole || '0') * factor + (padded ? BigInt(padded) : 0n);
  return negative ? -units : units;
}

function formatUnits(units: bigint, decimals = SCALE): string {
  const places = Math.max(0, Math.min(36, Math.floor(decimals)));
  const negative = units < 0n;
  const abs = negative ? -units : units;
  const factor = 10n ** BigInt(places);
  const whole = abs / factor;
  const frac =
    places === 0 ? '' : (abs % factor).toString().padStart(places, '0').replace(/0+$/, '');
  return `${negative ? '-' : ''}${whole.toString()}${frac ? `.${frac}` : ''}`;
}

/**
 * The legacy Account carries `balance: { confirmed, unconfirmed? } | null`;
 * accept a plain numeric string too so callers/tests can feed either shape.
 */
function confirmedString(account: Account): string | null {
  const raw = account.balance as unknown;
  if (typeof raw === 'string') return raw;
  if (raw && typeof raw === 'object') {
    const confirmed = (raw as { confirmed?: unknown }).confirmed;
    if (typeof confirmed === 'string') return confirmed;
    if (typeof confirmed === 'number') return String(confirmed);
  }
  return null;
}

function sendError(account: Account): string | null {
  const err = account.balanceError;
  return typeof err === 'string' && err.trim() ? err : null;
}

function canonicalPriceChain(network: string, family: ChainId | null): FiatChain | null {
  if (network === 'bitcoin') return 'btc';
  if (network === 'ethereum') return 'evm';
  if (network === 'litecoin') return 'ltc';
  if (network === 'monero') return 'xmr';
  // L2s and testnets must never borrow their family's mainnet price (e.g.
  // POL/BNB/Sepolia are not ETH and are not priced by eth_usd).
  return null;
}

function networkBalanceEntry(
  network: string,
  accounts: Account[],
  networks: readonly NetworkSpec[],
): ChainNetworkBalance {
  const spec = networks.find((n) => n.id === network);
  const family = chainFamily(network);
  const unit =
    spec?.unit ?? spec?.symbol ?? (family ? CHAIN_META[family].unit : network.toUpperCase());
  const isTestnet = spec?.is_testnet === true;
  const priceChain = isTestnet ? null : canonicalPriceChain(network, family);
  const base = {
    network,
    name: spec?.name ?? network,
    unit,
    isTestnet,
    priceChain,
  };
  const errors = accounts.map(sendError).filter((e): e is string => e !== null);
  if (accounts.length > 0 && errors.length === accounts.length) {
    return { ...base, balance: '0', state: 'error', error: errors[0] };
  }
  const decimals = networkDecimals(network, networks);
  let total = 0n;
  let parsedAny = false;
  for (const account of accounts) {
    if (sendError(account)) continue;
    const raw = confirmedString(account);
    if (raw === null) continue;
    const units = parseUnits(raw, decimals);
    if (units === null) continue;
    total += units;
    parsedAny = true;
  }
  if (!parsedAny) return { ...base, balance: '0', state: 'empty' };
  const balance = formatUnits(total, decimals);
  return { ...base, balance, state: total === 0n ? 'empty' : 'ok' };
}

function orderedNetworkIds(accounts: Account[], networks: readonly NetworkSpec[]): string[] {
  const present = new Set(accounts.map((account) => account.network));
  const ordered: string[] = [];
  for (const spec of networks) {
    if (present.has(spec.id)) {
      ordered.push(spec.id);
      present.delete(spec.id);
    }
  }
  for (const account of accounts) {
    if (present.has(account.network)) {
      ordered.push(account.network);
      present.delete(account.network);
    }
  }
  return ordered;
}

/**
 * Four chain rows in btc, evm, ltc, xmr order. Accounts are grouped per exact
 * network so ETH, POL, BNB and testnets stay separate; the row total is the
 * primary network only (canonical mainnet, else first mainnet, else first
 * testnet) and `networks` carries the complete per-network breakdown.
 * A family with no account, or a zero total, is the empty state; a family
 * whose primary network accounts all failed to read is the per-row error state.
 */
export function chainRowsFromVault(
  networks: NetworkSpec[],
  accounts: Account[],
  lastUpdated: string | null = null,
): ChainRow[] {
  return CHAIN_ORDER.map((chain) => {
    const meta = CHAIN_META[chain];
    const familyAccounts = accounts.filter((a) => chainFamily(a.network) === chain);
    const base = {
      chain,
      name: meta.name,
      lastUpdated,
      send: sendModeFor(chain),
    };
    if (familyAccounts.length === 0) {
      const network = networks.find((n) => chainFamily(n.id) === chain);
      const unit = network?.unit ?? network?.symbol ?? meta.unit;
      return {
        ...base,
        unit,
        balance: '0',
        state: 'empty' as const,
        networks: [],
        fiatChain: null,
      };
    }

    const breakdown = orderedNetworkIds(familyAccounts, networks).map((network) =>
      networkBalanceEntry(
        network,
        familyAccounts.filter((account) => account.network === network),
        networks,
      ),
    );
    const canonical = CHAIN_NETWORK_BY_CHAIN[chain];
    const primary =
      breakdown.find((entry) => entry.network === canonical) ??
      breakdown.find((entry) => !entry.isTestnet) ??
      breakdown[0]!;
    return {
      ...base,
      unit: primary.unit,
      balance: primary.balance,
      state: primary.state,
      ...(primary.error !== undefined ? { error: primary.error } : {}),
      networks: breakdown,
      fiatChain: primary.priceChain,
    };
  });
}

const CHAIN_NETWORK_BY_CHAIN: Record<ChainId, string> = {
  btc: 'bitcoin',
  evm: 'ethereum',
  ltc: 'litecoin',
  xmr: 'monero',
};

/** Deterministic sample data for the screenshot harness and component demos. */
export function sampleChainRows(lastUpdated: string | null = '14:02'): ChainRow[] {
  const networks: NetworkSpec[] = [
    { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true },
    { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true },
    { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', unit: 'LTC', decimals: 8, active: true },
    { id: 'monero', name: 'Monero', symbol: 'XMR', unit: 'XMR', decimals: 12, active: true },
  ];
  const accounts: Account[] = [
    {
      id: 'bitcoin-0',
      network: 'bitcoin',
      address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
      index: 0,
      balance: { confirmed: '0.345' },
    },
    {
      id: 'ethereum-0',
      network: 'ethereum',
      address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
      index: 0,
      balance: { confirmed: '12.452' },
    },
    {
      id: 'ethereum-1',
      network: 'ethereum',
      address: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      index: 1,
      balance: { confirmed: '0.08' },
    },
    {
      id: 'litecoin-0',
      network: 'litecoin',
      address: 'ltc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
      index: 0,
      balance: { confirmed: '42.1' },
    },
    {
      id: 'monero-0',
      network: 'monero',
      address: '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A',
      index: 0,
      balance: { confirmed: '8.52' },
    },
  ];
  return chainRowsFromVault(networks, accounts, lastUpdated);
}

// ── P1b: account rows, multi-account grouping, activity & lookup ────────────

export const WATCH_ONLY_NOTICE =
  'Watch-only account — balances and history are live; signing is disabled.';
export const HARDWARE_NOTICE =
  'Ledger L2 account — address imported from hardware; device signing arrives in a future release.';
export const MULTISIG_NOTICE =
  'Multisig account — watch-only. Build and sign spends from the Multisig workspace.';

export type AccountKind = 'derived' | 'watch-only' | 'hardware' | 'multisig';

export interface AccountRow {
  id: string;
  network: string;
  address: string;
  name: string;
  label: string | null;
  path: string | null;
  index: number;
  kind: AccountKind;
  /** Outlined badge label for non-derived accounts; empty for derived. */
  badge: string;
  readOnly: boolean;
  notice: string | null;
  canSend: boolean;
  balance: string;
  unit: string;
  balanceError: string | null;
}

export interface ChainGroup {
  chain: ChainId;
  name: string;
  unit: string;
  balance: string;
  state: RowState;
  send: SendMode;
  lastUpdated: string | null;
  error?: string;
  accounts: AccountRow[];
  networks: ChainNetworkBalance[];
  fiatChain: FiatChain | null;
}

/** Classify an account into one of the four creation paths. */
export function accountKind(account: Account): AccountKind {
  if (account.multisig) return 'multisig';
  if (account.hardware) return 'hardware';
  if (account.watch_only === true) return 'watch-only';
  return 'derived';
}

/** Short badge copy for a non-derived account; derived accounts have no badge. */
export function accountBadge(account: Account): string {
  const kind = accountKind(account);
  if (kind === 'multisig') {
    const m = account.multisig?.m ?? 1;
    const n = account.multisig?.n ?? 1;
    return `${m}-of-${n} Multisig`;
  }
  if (kind === 'hardware') return 'Hardware';
  if (kind === 'watch-only') return 'Watch-only';
  return '';
}

/** Explicit read-only explanation for accounts that cannot sign; null for derived. */
export function accountReadOnlyNotice(account: Account): string | null {
  switch (accountKind(account)) {
    case 'watch-only':
      return WATCH_ONLY_NOTICE;
    case 'hardware':
      return HARDWARE_NOTICE;
    case 'multisig':
      return MULTISIG_NOTICE;
    default:
      return null;
  }
}

/** Display name: encrypted label override first, then explicit label, else a kind-aware fallback. */
export function accountName(account: Account, labels: Record<string, string> = {}): string {
  const override = labels?.[account.id]?.trim();
  if (override) return override;
  const label = account.label?.trim();
  if (label) return label;
  const kind = accountKind(account);
  if (kind === 'multisig') {
    const m = account.multisig?.m ?? 1;
    const n = account.multisig?.n ?? 1;
    return `Multisig ${m}-of-${n}`;
  }
  if (kind === 'hardware') return 'Ledger account';
  if (kind === 'watch-only') return 'Watch-only account';
  return `Account #${account.index}`;
}

/** Confirmed balance as a plain decimal string (`'0'` when missing). */
export function accountBalanceString(account: Account): string {
  return confirmedString(account) ?? '0';
}

function unitForNetwork(networks: NetworkSpec[], account: Account): string {
  const spec = networks.find((n) => n.id === account.network);
  const family = chainFamily(account.network);
  const fallback = family ? CHAIN_META[family].unit : account.network.toUpperCase();
  const balanceUnit = (account.balance as { unit?: unknown } | null)?.unit;
  if (typeof balanceUnit === 'string' && balanceUnit.trim()) return balanceUnit;
  return spec?.unit ?? spec?.symbol ?? fallback;
}

/** Present one account for list/detail rendering. */
export function accountRow(
  account: Account,
  networks: NetworkSpec[] = [],
  labels: Record<string, string> = {},
): AccountRow {
  const kind = accountKind(account);
  const notice = accountReadOnlyNotice(account);
  const override = labels?.[account.id]?.trim();
  return {
    id: account.id,
    network: account.network,
    address: account.address,
    name: accountName(account, labels),
    label: override || account.label || null,
    path: account.path ?? account.hardware?.path ?? null,
    index: account.index,
    kind,
    badge: accountBadge(account),
    readOnly: notice !== null,
    notice,
    canSend: notice === null,
    balance: accountBalanceString(account),
    unit: unitForNetwork(networks, account),
    balanceError: sendError(account),
  };
}

/**
 * Four chain groups with per-account rows. Group totals/state follow
 * `chainRowsFromVault`; accounts stay in vault order. `labels` is the
 * encrypted label map (account id → label) and takes precedence over
 * `account.label` when present.
 */
export function chainGroupsFromVault(
  networks: NetworkSpec[],
  accounts: Account[],
  lastUpdated: string | null = null,
  labels: Record<string, string> = {},
): ChainGroup[] {
  const rows = chainRowsFromVault(networks, accounts, lastUpdated);
  return rows.map((row) => ({
    ...row,
    accounts: accounts
      .filter((account) => chainFamily(account.network) === row.chain)
      .map((account) => accountRow(account, networks, labels)),
  }));
}

/**
 * Next BIP-44 index for a network: one past the highest derived account
 * index. Watch-only, multisig and hardware accounts never consume an index.
 */
export function nextAccountIndex(accounts: Account[], network: string): number {
  let max = -1;
  for (const account of accounts) {
    if (account.network !== network) continue;
    if (accountKind(account) !== 'derived') continue;
    const index = Number.isFinite(account.index) ? account.index : 0;
    if (index > max) max = index;
  }
  return max + 1;
}

/** Deep link to the account detail route (`/account?id=<encoded id>`). */
export function accountHref(account: Pick<Account, 'id'> | string): string {
  const id = typeof account === 'string' ? account : account.id;
  return `/account?id=${encodeURIComponent(id)}`;
}

export interface AccountQuery {
  id?: string | null;
  address?: string | null;
  network?: string | null;
  index?: string | number | null;
}

/**
 * Resolve an account from a detail-route query. Accepts, in order:
 *   1. `id=<account.id>` (or its URI-decoded form)
 *   2. `id=<address>` (case-insensitive)
 *   3. `id=<network>:<index>` shorthand for a derived account
 *   4. `address=…` (optionally with `network=…`)
 *   5. `network=…&index=…` for a derived account
 */
export function resolveAccount(accounts: Account[], query: AccountQuery): Account | null {
  const rawId = query.id?.trim() ?? '';
  if (rawId) {
    let decoded = rawId;
    try {
      decoded = decodeURIComponent(rawId);
    } catch {
      decoded = rawId;
    }
    const byId =
      accounts.find((account) => account.id === rawId) ??
      accounts.find((account) => account.id === decoded);
    if (byId) return byId;

    const lower = decoded.toLowerCase();
    const byAddress = accounts.find((account) => account.address.toLowerCase() === lower);
    if (byAddress) return byAddress;

    const pair = /^([^:]+):(\d+)$/.exec(decoded);
    if (pair) {
      const index = Number(pair[2]);
      const match = accounts.find(
        (account) =>
          account.network === pair[1] && account.index === index && accountKind(account) === 'derived',
      );
      if (match) return match;
    }
  }

  const address = query.address?.trim() ?? '';
  if (address) {
    const lower = address.toLowerCase();
    const network = query.network?.trim() ?? '';
    const match = accounts.find(
      (account) =>
        account.address.toLowerCase() === lower && (!network || account.network === network),
    );
    if (match) return match;
  }

  const network = query.network?.trim() ?? '';
  const indexRaw = query.index;
  if (network && indexRaw !== null && indexRaw !== undefined && String(indexRaw).trim() !== '') {
    const index = Number(indexRaw);
    if (Number.isFinite(index)) {
      const match = accounts.find(
        (account) =>
          account.network === network && account.index === index && accountKind(account) === 'derived',
      );
      if (match) return match;
    }
  }
  return null;
}

// ── Recent activity ─────────────────────────────────────────────────────────

export interface RecentActivityItem {
  key: string;
  txid: string;
  network: string;
  chain: ChainId | null;
  address: string;
  direction: 'sent' | 'received';
  amount: string;
  unit: string;
  status: TxRecord['status'];
  timestamp: number | null;
  counterparty: string;
}

export function activityItemFromTx(
  tx: TxRecord,
  account: Pick<Account, 'address' | 'network'>,
): RecentActivityItem {
  const direction =
    tx.direction ?? (tx.from?.toLowerCase() === account.address.toLowerCase() ? 'sent' : 'received');
  const counterparty = direction === 'sent' ? tx.to : tx.from;
  const family = chainFamily(account.network);
  return {
    key: `${account.network}:${tx.txid}`,
    txid: tx.txid,
    network: account.network,
    chain: family,
    address: account.address,
    direction,
    amount: tx.amount,
    unit: tx.unit ?? (family ? CHAIN_META[family].unit : account.network.toUpperCase()),
    status: tx.status,
    timestamp: tx.timestamp ?? null,
    counterparty: counterparty ?? '',
  };
}

function timestampMs(ts: number | null | undefined): number {
  if (typeof ts !== 'number' || !Number.isFinite(ts) || ts <= 0) return 0;
  return ts > 1e12 ? ts : ts * 1000;
}

/**
 * Merge per-account histories into one newest-first list (deduped by
 * network+txid). Used by the Home "Recent Activity" preview and account tabs.
 */
export function recentActivityFromHistories(
  entries: Array<{ account: Account; transactions: TxRecord[] }>,
  limit = 4,
): RecentActivityItem[] {
  const seen = new Set<string>();
  const items: RecentActivityItem[] = [];
  for (const { account, transactions } of entries) {
    for (const tx of transactions ?? []) {
      const item = activityItemFromTx(tx, account);
      if (seen.has(item.key)) continue;
      seen.add(item.key);
      items.push(item);
    }
  }
  items.sort((a, b) => timestampMs(b.timestamp) - timestampMs(a.timestamp));
  return items.slice(0, Math.max(0, limit));
}

/** Human relative time from a unix seconds/millis timestamp. */
export function relativeTime(timestamp: number | null | undefined, nowMs: number = Date.now()): string {
  const ms = timestampMs(timestamp);
  if (ms === 0) return 'Pending';
  const diff = Math.max(0, nowMs - ms);
  const seconds = Math.floor(diff / 1000);
  if (seconds < 60) return 'just now';
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

/** Deterministic recent-activity sample for the screenshot harness. */
export function sampleRecentActivity(nowMs: number = Date.now()): RecentActivityItem[] {
  const now = Math.floor(nowMs / 1000);
  return [
    {
      key: 'ethereum:0xsample1',
      txid: '0x' + '1a'.repeat(32),
      network: 'ethereum',
      chain: 'evm',
      address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
      direction: 'received',
      amount: '0.05',
      unit: 'ETH',
      status: 'confirmed',
      timestamp: now - 300,
      counterparty: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
    },
    {
      key: 'bitcoin:0xsample2',
      txid: '0x' + '2b'.repeat(32),
      network: 'bitcoin',
      chain: 'btc',
      address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
      direction: 'sent',
      amount: '0.01',
      unit: 'BTC',
      status: 'pending',
      timestamp: now - 900,
      counterparty: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh',
    },
  ];
}

/** Deterministic multi-account sample data for component demos and tests. */
export function sampleChainGroups(lastUpdated: string | null = '14:02'): ChainGroup[] {
  const networks: NetworkSpec[] = [
    { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true },
    { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true },
    { id: 'polygon', name: 'Polygon', symbol: 'POL', unit: 'POL', decimals: 18, active: true },
    { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', unit: 'LTC', decimals: 8, active: true },
    { id: 'monero', name: 'Monero', symbol: 'XMR', unit: 'XMR', decimals: 12, active: true },
  ];
  const accounts: Account[] = [
    {
      id: 'bitcoin-0',
      network: 'bitcoin',
      address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
      index: 0,
      balance: { confirmed: '0.345', unit: 'BTC' },
      label: 'Cold savings',
    },
    {
      id: 'bitcoin-1',
      network: 'bitcoin',
      address: 'tb1qexamplemultisigaddress00000000000000000000000',
      index: 0,
      balance: { confirmed: '0.075', unit: 'BTC' },
      label: 'Team 2-of-3',
      watch_only: true,
      multisig: { m: 2, n: 3, pubkeys: [], witness_script: '' },
    },
    {
      id: 'ethereum-0',
      network: 'ethereum',
      address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
      index: 0,
      balance: { confirmed: '12.452', unit: 'ETH' },
    },
    {
      id: 'hw:ledger:0x9aF',
      network: 'ethereum',
      address: '0x9aF3bC4dE5f60718293a4b5c6d7e8f90123431B0',
      index: 0,
      balance: { confirmed: '1.25', unit: 'ETH' },
      label: 'Ledger 1',
      hardware: { kind: 'ledger', path: "m/44'/60'/0'/0/0", pubkey: '04' },
    },
    {
      id: 'polygon-0',
      network: 'polygon',
      address: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      index: 0,
      balance: { confirmed: '128.45', unit: 'POL' },
      watch_only: true,
      label: 'Treasury',
    },
    {
      id: 'litecoin-0',
      network: 'litecoin',
      address: 'ltc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
      index: 0,
      balance: { confirmed: '42.1', unit: 'LTC' },
    },
    {
      id: 'monero-0',
      network: 'monero',
      address: '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A',
      index: 0,
      balance: { confirmed: '8.52', unit: 'XMR' },
    },
  ];
  return chainGroupsFromVault(networks, accounts, lastUpdated);
}
