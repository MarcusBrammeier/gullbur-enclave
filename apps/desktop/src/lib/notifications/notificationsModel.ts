/**
 * Pure model for desktop transaction notifications.
 *
 * No Tauri, Svelte or DOM imports live here: message formatting, preference
 * persistence and the pending → confirmed/dropped transition detector are
 * plain functions so they can be unit-tested without a runtime.
 *
 * The transition rule is deliberately strict:
 *   - only an entry previously seen as `pending` may fire;
 *   - a first load (empty previous map) never fires, even for rows that are
 *     already `confirmed` in the store;
 *   - anything else (pending → pending, confirmed → confirmed, new rows that
 *     arrive already confirmed) is silent.
 */
import type { PendingTransactionEntry, PendingTxStatus } from '../types';
import { decimalsForNetwork, truncateTxid } from '../utils';

/** localStorage key for the opt-in transaction notification preference. */
export const NOTIFY_TX_STORAGE_KEY = 'gullbur_notify_tx';

/** Poll cadence while the vault is unlocked and notifications are enabled. */
export const NOTIFICATION_POLL_MS = 20_000;

export type NotificationPermissionState = 'default' | 'granted' | 'denied' | 'unsupported';

export interface NotificationMessage {
  title: string;
  body: string;
}

export interface PendingTransition {
  entry: PendingTransactionEntry;
  from: 'pending';
  to: 'confirmed' | 'dropped';
}

// ── Preference persistence ──────────────────────────────────────────────────

function safeStorage(override?: Storage | null): Storage | null {
  if (override !== undefined) return override;
  try {
    if (typeof localStorage !== 'undefined') return localStorage;
  } catch {
    /* opaque origin / privacy mode */
  }
  return null;
}

/** Read the opt-in toggle. Default off; only the explicit truthy values enable it. */
export function readNotifyEnabled(storageOverride?: Storage | null): boolean {
  const storage = safeStorage(storageOverride);
  if (!storage) return false;
  try {
    const raw = storage.getItem(NOTIFY_TX_STORAGE_KEY);
    return raw === '1' || raw === 'true';
  } catch {
    return false;
  }
}

/** Persist the opt-in toggle. Failures (quota / privacy mode) are ignored. */
export function writeNotifyEnabled(enabled: boolean, storageOverride?: Storage | null): void {
  const storage = safeStorage(storageOverride);
  if (!storage) return;
  try {
    storage.setItem(NOTIFY_TX_STORAGE_KEY, enabled ? '1' : '0');
  } catch {
    /* storage unavailable — preference stays in-memory for this session */
  }
}

// ── Formatting ──────────────────────────────────────────────────────────────

const NETWORK_UNITS: Record<string, string> = {
  bitcoin: 'BTC',
  'bitcoin-testnet': 'BTC',
  'bitcoin-regtest': 'BTC',
  'bitcoin-signet': 'BTC',
  litecoin: 'LTC',
  'litecoin-testnet': 'LTC',
  'litecoin-regtest': 'LTC',
  monero: 'XMR',
  'monero-stagenet': 'XMR',
  'monero-testnet': 'XMR',
  'monero-regtest': 'XMR',
  ethereum: 'ETH',
  sepolia: 'ETH',
  polygon: 'POL',
  'polygon-amoy': 'POL',
  arbitrum: 'ARB',
  'arbitrum-sepolia': 'ARB',
  base: 'ETH',
  'base-sepolia': 'ETH',
  optimism: 'ETH',
  'optimism-sepolia': 'ETH',
  bnb: 'BNB',
  'bnb-testnet': 'BNB',
};

/** Human unit for a network id (BTC / LTC / XMR / ETH …), best-effort. */
export function unitForNetwork(network: string): string {
  const key = String(network ?? '').trim().toLowerCase();
  if (!key) return '';
  if (NETWORK_UNITS[key]) return NETWORK_UNITS[key];
  if (key.startsWith('bitcoin')) return 'BTC';
  if (key.startsWith('litecoin')) return 'LTC';
  if (key.startsWith('monero')) return 'XMR';
  if (key.startsWith('ethereum') || key.startsWith('sepolia')) return 'ETH';
  if (key.startsWith('base')) return 'ETH';
  if (key.startsWith('optimism')) return 'ETH';
  if (key.startsWith('arbitrum')) return 'ARB';
  if (key.startsWith('polygon')) return 'POL';
  if (key.startsWith('bnb')) return 'BNB';
  return key.toUpperCase();
}

/**
 * Convert an integer base-unit string to a human decimal string without
 * floating point (BigInt-free string slicing). Trailing zeros are trimmed;
 * returns null when the input is not an integer string.
 *
 * e.g. formatBaseUnits('1000000000', 12) → '0.001'
 */
export function formatBaseUnits(raw: string | null | undefined, decimals: number): string | null {
  const value = typeof raw === 'string' ? raw.trim() : '';
  if (!/^-?\d+$/.test(value)) return null;
  const negative = value.startsWith('-');
  const digits = (negative ? value.slice(1) : value).replace(/^0+(?=\d)/, '');
  const places = Number.isFinite(decimals) ? Math.max(0, Math.min(36, Math.trunc(decimals))) : 0;
  const sign = negative ? '-' : '';
  if (places === 0) return `${sign}${digits}`;
  const padded = digits.padStart(places + 1, '0');
  const whole = padded.slice(0, -places);
  const fraction = padded.slice(-places).replace(/0+$/, '');
  return fraction ? `${sign}${whole}.${fraction}` : `${sign}${whole}`;
}

function networkLabel(network: string): string {
  const label = String(network ?? '').trim();
  return label || 'unknown network';
}

function nativeAmountText(entry: PendingTransactionEntry): string {
  // Token amounts are in the token's own decimals, which the pending entry does
  // not record — never pretend they are native units.
  if (entry.kind === 'token' || entry.asset) return '';
  const amount = formatBaseUnits(entry.amount, decimalsForNetwork(entry.network));
  if (!amount) return '';
  const unit = unitForNetwork(entry.network);
  return unit ? `${amount} ${unit}` : amount;
}

/** Shorten a txid for a notification body (`1234abcd…89ef01`). */
export function shortTxid(txid: string): string {
  return truncateTxid(String(txid ?? ''));
}

/**
 * Build the desktop notification for one entry. Pending entries return null —
 * only a confirmed or dropped lifecycle outcome should ever be announced.
 */
export function buildNotificationMessage(
  entry: PendingTransactionEntry,
): NotificationMessage | null {
  if (!entry || typeof entry.txid !== 'string' || !entry.txid) return null;
  if (entry.status !== 'confirmed' && entry.status !== 'dropped') return null;

  const network = networkLabel(entry.network);
  const short = shortTxid(entry.txid);

  if (entry.status === 'dropped') {
    return {
      title: 'Transaction dropped',
      body: `Dropped on ${network} · tx ${short}`,
    };
  }

  if (entry.kind === 'token' || entry.asset) {
    return {
      title: 'Transaction confirmed',
      body: `Token transfer on ${network} · tx ${short}`,
    };
  }

  const amountText = nativeAmountText(entry);
  return {
    title: 'Transaction confirmed',
    body: amountText ? `${amountText} on ${network} · tx ${short}` : `Confirmed on ${network} · tx ${short}`,
  };
}

// ── Transition detection ────────────────────────────────────────────────────

function isTerminalStatus(status: unknown): status is 'confirmed' | 'dropped' {
  return status === 'confirmed' || status === 'dropped';
}

/**
 * Entries that moved from `pending` (as remembered in `previous`) to a
 * terminal status (`confirmed` or `dropped`). First loads pass an empty
 * `previous` map and therefore never produce transitions.
 */
export function detectTransitions(
  previous: Readonly<Record<string, PendingTxStatus>> | null | undefined,
  entries: readonly PendingTransactionEntry[] | null | undefined,
): PendingTransition[] {
  const seen = previous ?? {};
  const transitions: PendingTransition[] = [];
  for (const entry of entries ?? []) {
    if (!entry || typeof entry.txid !== 'string' || entry.txid === '') continue;
    if (seen[entry.txid] !== 'pending') continue;
    if (!isTerminalStatus(entry.status)) continue;
    transitions.push({ entry, from: 'pending', to: entry.status });
  }
  return transitions;
}

/** Snapshot the statuses of every currently tracked entry (for the next poll). */
export function nextStatusMap(
  entries: readonly PendingTransactionEntry[] | null | undefined,
): Record<string, PendingTxStatus> {
  const next: Record<string, PendingTxStatus> = {};
  for (const entry of entries ?? []) {
    if (!entry || typeof entry.txid !== 'string' || entry.txid === '') continue;
    if (entry.status === 'pending' || entry.status === 'confirmed' || entry.status === 'dropped') {
      next[entry.txid] = entry.status;
    }
  }
  return next;
}

/** Convenience: sequential lifecycle outcome for a single entry, if terminal. */
export function isTerminalPendingEntry(entry: PendingTransactionEntry): boolean {
  return Boolean(entry) && isTerminalStatus(entry.status);
}
