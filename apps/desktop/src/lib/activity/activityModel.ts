/**
 * Activity route model (P2a) — pure, testable helpers.
 *
 * Merges per-account `vault.get_transaction_history` results into one
 * newest-first list, derives the contextual RBF eligibility flag, and handles
 * status/direction/network filtering plus date grouping. All functions here
 * are pure except the injected `fetchHistory` passed to `loadActivityHistory`.
 */
import type {
  Account,
  NetworkSpec,
  PendingTransactionEntry,
  PendingTxKind,
  PendingTxStatus,
  TxRecord,
} from '../types';
import {
  activityItemFromTx,
  relativeTime,
  type AccountKind,
  type RecentActivityItem,
} from '../wallet/walletModel';
import { isRbfNetwork, rbfNetworkLabel } from '../tx/speedUpModel';
import { truncateAddress } from '../utils';

export { relativeTime };

export type ActivityFilter = 'all' | 'sent' | 'received' | 'pending';

/** Optional fields the backend may include beyond the base TxRecord shape. */
interface TxRecordExtras {
  fee?: string | number | null;
  confirmations?: number | null;
}

export interface ActivityItem extends RecentActivityItem {
  accountId: string;
  accountIndex: number;
  accountKind: AccountKind;
  accountName: string;
  networkLabel: string;
  from: string;
  to: string;
  blockHeight: number | null;
  fee: string | null;
  confirmations: number | null;
  /** True for pending outgoing BTC/LTC transactions from a signable account. */
  canSpeedUp: boolean;
}

export interface ActivityEntry {
  account: Account;
  transactions: TxRecord[];
}

export interface HistoryFailure {
  network: string;
  accountId: string;
  address: string;
  message: string;
}

export interface ActivityHistoryLoad {
  entries: ActivityEntry[];
  failures: HistoryFailure[];
}

export interface NetworkFailure {
  network: string;
  label: string;
  message: string;
  count: number;
}

export interface ActivityGroup {
  key: string;
  label: string;
  items: ActivityItem[];
}

export interface ActivityCounts {
  all: number;
  sent: number;
  received: number;
  pending: number;
}

const KNOWN_NETWORK_NAMES: Record<string, string> = {
  bitcoin: 'Bitcoin',
  'bitcoin-testnet': 'Bitcoin Testnet',
  'bitcoin-signet': 'Bitcoin Signet',
  'bitcoin-regtest': 'Bitcoin Regtest',
  litecoin: 'Litecoin',
  'litecoin-testnet3': 'Litecoin Testnet3',
  'litecoin-testnet4': 'Litecoin Testnet4',
  'litecoin-testnet': 'Litecoin Testnet',
  ethereum: 'Ethereum',
  arbitrum: 'Arbitrum One',
  optimism: 'OP Mainnet',
  base: 'Base',
  polygon: 'Polygon',
  bnb: 'BNB Chain',
  sepolia: 'Sepolia',
  'base-sepolia': 'Base Sepolia',
  monero: 'Monero Mainnet',
  'monero-stagenet': 'Monero Stagenet',
  'monero-testnet': 'Monero Testnet',
  'monero-regtest': 'Monero Regtest',
};

/** Human display name for a network id, preferring the live NetworkSpec. */
export function networkDisplayName(network: string, networks: NetworkSpec[] = []): string {
  const spec = networks.find((entry) => entry.id === network);
  if (spec?.name) return spec.name;
  if (KNOWN_NETWORK_NAMES[network]) return KNOWN_NETWORK_NAMES[network];
  if (isRbfNetwork(network)) return rbfNetworkLabel(network);
  const cleaned = network.replace(/[-_]+/g, ' ').trim();
  if (!cleaned) return network;
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
}

function accountIsReadOnly(account: Partial<Account>): boolean {
  return (
    account.watch_only === true ||
    Boolean(account.hardware) ||
    Boolean(account.multisig)
  );
}

/**
 * Contextual RBF eligibility: only an outgoing, unconfirmed transaction on a
 * Bitcoin/Litecoin RBF network from a signable (derived) account can be bumped.
 */
export function speedUpEligible(input: {
  network: string;
  direction: 'sent' | 'received';
  status: TxRecord['status'];
  account?: Partial<Account> | null;
}): boolean {
  if (input.direction !== 'sent') return false;
  if (input.status !== 'pending') return false;
  if (!isRbfNetwork(input.network)) return false;
  if (input.account && accountIsReadOnly(input.account)) return false;
  return true;
}

function optionalNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) return Number(value.trim());
  return null;
}

function optionalText(value: unknown): string | null {
  if (typeof value === 'string' && value.trim()) return value.trim();
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return null;
}

/** Build one activity row from a raw history record + the account it was fetched for. */
export function activityItemFromRecord(
  tx: TxRecord,
  account: Account,
  networks: NetworkSpec[] = [],
): ActivityItem {
  const base = activityItemFromTx(tx, account);
  const extras = tx as TxRecord & TxRecordExtras;
  return {
    ...base,
    accountId: account.id,
    accountIndex: typeof account.index === 'number' ? account.index : 0,
    accountKind: account.multisig
      ? 'multisig'
      : account.hardware
        ? 'hardware'
        : account.watch_only === true
          ? 'watch-only'
          : 'derived',
    accountName: account.label?.trim() || `Account #${account.index ?? 0}`,
    networkLabel: networkDisplayName(account.network, networks),
    from: tx.from ?? '',
    to: tx.to ?? '',
    blockHeight: optionalNumber(tx.blockHeight),
    fee: optionalText(extras.fee),
    confirmations: optionalNumber(extras.confirmations),
    canSpeedUp: speedUpEligible({
      network: account.network,
      direction: base.direction,
      status: base.status,
      account,
    }),
  };
}

function timestampMs(ts: number | null | undefined): number {
  if (typeof ts !== 'number' || !Number.isFinite(ts) || ts <= 0) return 0;
  return ts > 1e12 ? ts : ts * 1000;
}

function statusRank(status: TxRecord['status']): number {
  if (status === 'pending') return 0;
  if (status === 'confirmed') return 1;
  return 2;
}

function compareActivity(a: ActivityItem, b: ActivityItem): number {
  const diff = timestampMs(b.timestamp) - timestampMs(a.timestamp);
  if (diff !== 0) return diff;
  const rank = statusRank(a.status) - statusRank(b.status);
  if (rank !== 0) return rank;
  return a.key.localeCompare(b.key);
}

/**
 * Merge per-account histories into one newest-first list, deduped by
 * network+txid. Unlike `recentActivityFromHistories` this keeps the richer
 * ActivityItem fields and has no default limit.
 */
export function mergeActivityHistories(
  entries: ActivityEntry[],
  networks: NetworkSpec[] = [],
  limit?: number,
): ActivityItem[] {
  const seen = new Set<string>();
  const items: ActivityItem[] = [];
  for (const entry of entries ?? []) {
    for (const tx of entry.transactions ?? []) {
      const item = activityItemFromRecord(tx, entry.account, networks);
      if (seen.has(item.key)) continue;
      seen.add(item.key);
      items.push(item);
    }
  }
  items.sort(compareActivity);
  if (typeof limit === 'number' && Number.isFinite(limit)) {
    return items.slice(0, Math.max(0, limit));
  }
  return items;
}

/**
 * Fetch every account's history, catching failures per account so one bad
 * network RPC never blocks the others. Failures keep the network/account so
 * the list can render a per-network banner with retry.
 */
export async function loadActivityHistory(
  accounts: Account[],
  fetchHistory: (account: Account) => Promise<TxRecord[]>,
): Promise<ActivityHistoryLoad> {
  const failures: HistoryFailure[] = [];
  const settled = await Promise.all(
    (accounts ?? []).map(async (account): Promise<ActivityEntry | null> => {
      try {
        const transactions = await fetchHistory(account);
        return { account, transactions: transactions ?? [] };
      } catch (error) {
        const message =
          error instanceof Error ? error.message : String(error ?? 'History fetch failed');
        failures.push({
          network: account.network,
          accountId: account.id,
          address: account.address,
          message: message.trim() || 'History fetch failed',
        });
        return null;
      }
    }),
  );
  const entries = settled.filter((entry): entry is ActivityEntry => entry !== null);
  failures.sort((a, b) =>
    a.network === b.network
      ? a.accountId.localeCompare(b.accountId)
      : a.network.localeCompare(b.network),
  );
  return { entries, failures };
}

/** One warning per failed network, with an account count for the banner. */
export function groupFailuresByNetwork(
  failures: HistoryFailure[],
  networks: NetworkSpec[] = [],
): NetworkFailure[] {
  const map = new Map<string, NetworkFailure>();
  for (const failure of failures ?? []) {
    const existing = map.get(failure.network);
    if (existing) {
      existing.count += 1;
      continue;
    }
    map.set(failure.network, {
      network: failure.network,
      label: networkDisplayName(failure.network, networks),
      message: failure.message,
      count: 1,
    });
  }
  return [...map.values()].sort((a, b) => a.label.localeCompare(b.label));
}

/** Apply the direction/status pill filter and the optional network filter. */
export function filterActivity(
  items: ActivityItem[],
  filter: ActivityFilter = 'all',
  network = '',
): ActivityItem[] {
  return items.filter((item) => {
    if (network && item.network !== network) return false;
    if (filter === 'sent') return item.direction === 'sent';
    if (filter === 'received') return item.direction === 'received';
    if (filter === 'pending') return item.status === 'pending';
    return true;
  });
}

export function activityCounts(items: ActivityItem[]): ActivityCounts {
  let sent = 0;
  let received = 0;
  let pending = 0;
  for (const item of items) {
    if (item.direction === 'sent') sent += 1;
    else received += 1;
    if (item.status === 'pending') pending += 1;
  }
  return { all: items.length, sent, received, pending };
}

// ── Pending-transaction queue (`vault.list_pending_transactions`) ───────────

export type PendingBadgeTone = 'neutral' | 'accent' | 'verified' | 'warn' | 'critical' | 'readonly';

const PENDING_KIND_LABELS: Record<PendingTxKind, string> = {
  native: 'Native',
  token: 'Token',
  multisig: 'Multisig',
  replace: 'Replace',
};

const PENDING_STATUS_LABELS: Record<PendingTxStatus, string> = {
  pending: 'Pending',
  confirmed: 'Confirmed',
  dropped: 'Dropped',
};

/** Human label for a pending-tx kind badge (unknown values fall back to Title Case). */
export function pendingKindLabel(kind: PendingTxKind | string): string {
  if (kind in PENDING_KIND_LABELS) return PENDING_KIND_LABELS[kind as PendingTxKind];
  const text = String(kind ?? '').replace(/[-_]+/g, ' ').trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : 'Unknown';
}

/** Human label for a pending-tx status chip. */
export function pendingStatusLabel(status: PendingTxStatus | string): string {
  if (status in PENDING_STATUS_LABELS) return PENDING_STATUS_LABELS[status as PendingTxStatus];
  const text = String(status ?? '').replace(/[-_]+/g, ' ').trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : 'Pending';
}

/** Badge tone for the status chip: pending warn, confirmed verified, dropped critical. */
export function pendingStatusTone(status: PendingTxStatus | string): PendingBadgeTone {
  if (status === 'confirmed') return 'verified';
  if (status === 'dropped') return 'critical';
  return 'warn';
}

/** Badge tone for the kind chip. */
export function pendingKindTone(kind: PendingTxKind | string): PendingBadgeTone {
  if (kind === 'token' || kind === 'multisig') return 'accent';
  return 'neutral';
}

/**
 * Amount/asset summary for a pending entry: `"150000 BTC"` for native rows,
 * `"25000000 0xA0b8...eB48"` for tokens. Empty when the backend recorded
 * neither amount nor asset.
 */
export function pendingAmountText(
  entry: Pick<PendingTransactionEntry, 'network' | 'amount' | 'asset'>,
  networks: NetworkSpec[] = [],
): string {
  const amount = typeof entry.amount === 'string' ? entry.amount.trim() : '';
  const asset = typeof entry.asset === 'string' ? entry.asset.trim() : '';
  const spec = networks.find((network) => network.id === entry.network);
  const nativeUnit = spec?.unit ?? spec?.symbol ?? entry.network.toUpperCase();
  const unit = asset ? (asset.startsWith('0x') ? truncateAddress(asset) : asset) : nativeUnit;
  if (!amount && !asset) return '';
  if (!amount) return asset.startsWith('0x') ? truncateAddress(asset) : asset;
  return `${amount} ${unit}`.trim();
}

/** "Checked just now" / "Checked 5m ago" for the last reconcile attempt. */
export function pendingLastCheckedText(
  entry: Pick<PendingTransactionEntry, 'last_checked'>,
  nowMs: number = Date.now(),
): string {
  const checked = entry.last_checked;
  if (typeof checked !== 'number' || !Number.isFinite(checked) || checked <= 0) {
    return 'Not checked yet';
  }
  return `Checked ${relativeTime(checked, nowMs)}`;
}

/** Number of tracked entries still in the `pending` state (header badge count). */
export function pendingCount(entries: PendingTransactionEntry[]): number {
  return (entries ?? []).filter((entry) => entry.status === 'pending').length;
}

/**
 * The Pending section is a distinct queue above history: shown for the All and
 * Pending pills, hidden under Sent/Received (history direction filters).
 */
export function filterPendingEntries(
  entries: PendingTransactionEntry[],
  filter: ActivityFilter = 'all',
  network = '',
): PendingTransactionEntry[] {
  if (filter === 'sent' || filter === 'received') return [];
  return (entries ?? []).filter((entry) => !network || entry.network === network);
}

/**
 * Find the matching history row for a pending entry (same network + txid), so
 * clicking it can open the full TxInspector; null → inline detail only.
 */
export function findPendingHistoryMatch(
  entry: Pick<PendingTransactionEntry, 'txid' | 'network'>,
  items: ActivityItem[],
): ActivityItem | null {
  return (
    (items ?? []).find((item) => item.txid === entry.txid && item.network === entry.network) ?? null
  );
}

/** Network filter options for the networks that actually appear in the list. */
export function activityNetworkOptions(
  items: ActivityItem[],
  networks: NetworkSpec[] = [],
): Array<{ value: string; label: string }> {
  const ids = new Set<string>();
  for (const item of items) ids.add(item.network);
  return [
    { value: '', label: 'All networks' },
    ...[...ids]
      .map((id) => ({ value: id, label: networkDisplayName(id, networks) }))
      .sort((a, b) => a.label.localeCompare(b.label)),
  ];
}

function pad(value: number): string {
  return String(value).padStart(2, '0');
}

function dayStart(ms: number): number {
  const date = new Date(ms);
  return new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();
}

function dateKey(ms: number): string {
  const date = new Date(ms);
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MS_PER_DAY = 86_400_000;

/** Absolute local timestamp `YYYY-MM-DD HH:mm`; empty when unknown. */
export function formatAbsoluteTime(timestamp: number | null | undefined): string {
  const ms = timestampMs(timestamp);
  if (!ms) return '';
  const date = new Date(ms);
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/** Group an already-sorted list into Today / Yesterday / dated sections. */
export function groupActivityByDate(
  items: ActivityItem[],
  nowMs: number = Date.now(),
): ActivityGroup[] {
  const today = dayStart(nowMs);
  const currentYear = new Date(nowMs).getFullYear();
  const groups = new Map<string, ActivityGroup>();
  for (const item of items) {
    const ms = timestampMs(item.timestamp);
    let key = 'unknown';
    let label = 'Unknown date';
    if (ms > 0) {
      key = dateKey(ms);
      const day = dayStart(ms);
      const diffDays = Math.round((today - day) / MS_PER_DAY);
      if (diffDays === 0) {
        label = 'Today';
      } else if (diffDays === 1) {
        label = 'Yesterday';
      } else {
        const date = new Date(ms);
        const year = date.getFullYear() === currentYear ? '' : ` ${date.getFullYear()}`;
        label = `${WEEKDAYS[date.getDay()]}, ${MONTHS[date.getMonth()]} ${date.getDate()}${year}`;
      }
    }
    let group = groups.get(key);
    if (!group) {
      group = { key, label, items: [] };
      groups.set(key, group);
    }
    group.items.push(item);
  }
  return [...groups.values()];
}
