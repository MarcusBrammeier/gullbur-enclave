import { describe, it, expect, beforeEach } from 'vitest';
import {
  NOTIFY_TX_STORAGE_KEY,
  NOTIFICATION_POLL_MS,
  buildNotificationMessage,
  detectTransitions,
  formatBaseUnits,
  isTerminalPendingEntry,
  nextStatusMap,
  readNotifyEnabled,
  shortTxid,
  unitForNetwork,
  writeNotifyEnabled,
} from './notificationsModel';
import type { PendingTransactionEntry, PendingTxStatus } from '../types';

const TXID = '12345678' + 'a'.repeat(50) + 'bcdef0';
const SHORT = '12345678...bcdef0';

function entry(overrides: Partial<PendingTransactionEntry> = {}): PendingTransactionEntry {
  return {
    txid: TXID,
    network: 'monero-stagenet',
    address: '4' + 'A'.repeat(94),
    kind: 'native',
    amount: '1000000000',
    created_at: 1700000000,
    status: 'pending',
    last_checked: null,
    ...overrides,
  };
}

function details(): Storage {
  const map = new Map<string, string>();
  return {
    get length() {
      return map.size;
    },
    clear: () => map.clear(),
    getItem: (key: string) => (map.has(key) ? map.get(key)! : null),
    key: (index: number) => Array.from(map.keys())[index] ?? null,
    removeItem: (key: string) => {
      map.delete(key);
    },
    setItem: (key: string, value: string) => {
      map.set(key, String(value));
    },
  };
}

beforeEach(() => {
  localStorage.clear();
});

describe('notificationsModel — opt-in preference', () => {
  it('defaults off and persists explicit on/off values', () => {
    const storage = details();
    expect(readNotifyEnabled(storage)).toBe(false);
    expect(NOTIFY_TX_STORAGE_KEY).toBe('gullbur_notify_tx');

    writeNotifyEnabled(true, storage);
    expect(storage.getItem(NOTIFY_TX_STORAGE_KEY)).toBe('1');
    expect(readNotifyEnabled(storage)).toBe(true);

    writeNotifyEnabled(false, storage);
    expect(storage.getItem(NOTIFY_TX_STORAGE_KEY)).toBe('0');
    expect(readNotifyEnabled(storage)).toBe(false);

    storage.setItem(NOTIFY_TX_STORAGE_KEY, 'true');
    expect(readNotifyEnabled(storage)).toBe(true);

    storage.setItem(NOTIFY_TX_STORAGE_KEY, 'yes');
    expect(readNotifyEnabled(storage)).toBe(false);
  });

  it('treats missing storage as off and tolerates throwing storage', () => {
    expect(readNotifyEnabled(null)).toBe(false);
    expect(() => writeNotifyEnabled(true, null)).not.toThrow();
    const broken = {
      getItem() {
        throw new Error('denied');
      },
      setItem() {
        throw new Error('quota');
      },
    } as unknown as Storage;
    expect(readNotifyEnabled(broken)).toBe(false);
    expect(() => writeNotifyEnabled(true, broken)).not.toThrow();
  });
});

describe('notificationsModel — formatting', () => {
  it('formats base units into human decimals without floats', () => {
    expect(formatBaseUnits('1000000000', 12)).toBe('0.001');
    expect(formatBaseUnits('1000000000000', 12)).toBe('1');
    expect(formatBaseUnits('7000', 8)).toBe('0.00007');
    expect(formatBaseUnits('1500000000000000000', 18)).toBe('1.5');
    expect(formatBaseUnits('0', 8)).toBe('0');
    expect(formatBaseUnits('-2500000000', 12)).toBe('-0.0025');
    expect(formatBaseUnits('42', 0)).toBe('42');
    expect(formatBaseUnits('', 8)).toBeNull();
    expect(formatBaseUnits(undefined, 8)).toBeNull();
    expect(formatBaseUnits('0x10', 8)).toBeNull();
    expect(formatBaseUnits('1.5', 8)).toBeNull();
  });

  it('maps network ids to display units', () => {
    expect(unitForNetwork('monero-stagenet')).toBe('XMR');
    expect(unitForNetwork('bitcoin')).toBe('BTC');
    expect(unitForNetwork('bitcoin-testnet')).toBe('BTC');
    expect(unitForNetwork('litecoin-testnet')).toBe('LTC');
    expect(unitForNetwork('ethereum')).toBe('ETH');
    expect(unitForNetwork('sepolia')).toBe('ETH');
    expect(unitForNetwork('unknown-chain')).toBe('UNKNOWN-CHAIN');
    expect(unitForNetwork('')).toBe('');
  });

  it('truncates txids for notification bodies', () => {
    expect(shortTxid(TXID)).toBe(SHORT);
    expect(shortTxid('short')).toBe('short');
  });
});

describe('notificationsModel — message builder', () => {
  it('builds a confirmed native message with formatted amount, network and short txid', () => {
    const msg = buildNotificationMessage(entry({ status: 'confirmed' }));
    expect(msg).toEqual({
      title: 'Transaction confirmed',
      body: `0.001 XMR on monero-stagenet · tx ${SHORT}`,
    });
  });

  it('builds a generic confirmed message when amount is missing or malformed', () => {
    expect(buildNotificationMessage(entry({ status: 'confirmed', amount: undefined }))).toEqual({
      title: 'Transaction confirmed',
      body: `Confirmed on monero-stagenet · tx ${SHORT}`,
    });
    expect(buildNotificationMessage(entry({ status: 'confirmed', amount: 'not-a-number' }))).toEqual(
      {
        title: 'Transaction confirmed',
        body: `Confirmed on monero-stagenet · tx ${SHORT}`,
      },
    );
  });

  it('never renders token raw amounts as native units', () => {
    const msg = buildNotificationMessage(
      entry({
        status: 'confirmed',
        kind: 'token',
        network: 'ethereum',
        amount: '100',
        asset: '0x' + '33'.repeat(20),
      }),
    );
    expect(msg).toEqual({
      title: 'Transaction confirmed',
      body: `Token transfer on ethereum · tx ${SHORT}`,
    });
  });

  it('builds a dropped message without claiming confirmation', () => {
    const msg = buildNotificationMessage(entry({ status: 'dropped' }));
    expect(msg).toEqual({
      title: 'Transaction dropped',
      body: `Dropped on monero-stagenet · tx ${SHORT}`,
    });
  });

  it('returns null for pending entries or entries without a txid', () => {
    expect(buildNotificationMessage(entry({ status: 'pending' }))).toBeNull();
    expect(buildNotificationMessage(entry({ status: 'confirmed', txid: '' }))).toBeNull();
    expect(
      buildNotificationMessage(null as unknown as PendingTransactionEntry),
    ).toBeNull();
  });

  it('uses an honest fallback network label when missing', () => {
    const msg = buildNotificationMessage(
      entry({ status: 'confirmed', network: '', amount: undefined }),
    );
    expect(msg?.body).toContain('unknown network');
  });
});

describe('notificationsModel — transition detection', () => {
  it('never fires on first load (empty previous map), even for confirmed entries', () => {
    const firstLoad = [
      entry({ txid: 'already-confirmed', status: 'confirmed' }),
      entry({ txid: 'already-dropped', status: 'dropped' }),
      entry({ txid: 'still-pending', status: 'pending' }),
    ];
    expect(detectTransitions({}, firstLoad)).toEqual([]);
    expect(detectTransitions(null, firstLoad)).toEqual([]);
  });

  it('fires only pending → confirmed and pending → dropped', () => {
    const previous: Record<string, PendingTxStatus> = {
      'p2c': 'pending',
      'p2d': 'pending',
      'p2p': 'pending',
      'c2c': 'confirmed',
      'c2d': 'confirmed',
      'd2c': 'dropped',
      'd2d': 'dropped',
    };
    const entries = [
      entry({ txid: 'p2c', status: 'confirmed' }),
      entry({ txid: 'p2d', status: 'dropped' }),
      entry({ txid: 'p2p', status: 'pending' }),
      entry({ txid: 'c2c', status: 'confirmed' }),
      entry({ txid: 'c2d', status: 'dropped' }),
      entry({ txid: 'd2c', status: 'confirmed' }),
      entry({ txid: 'd2d', status: 'dropped' }),
      entry({ txid: 'new-confirmed', status: 'confirmed' }),
      entry({ txid: 'new-pending', status: 'pending' }),
    ];

    const transitions = detectTransitions(previous, entries);
    expect(transitions.map((t) => [t.entry.txid, t.from, t.to])).toEqual([
      ['p2c', 'pending', 'confirmed'],
      ['p2d', 'pending', 'dropped'],
    ]);
  });

  it('ignores malformed entries and unknown statuses', () => {
    const previous: Record<string, PendingTxStatus> = { bad: 'pending' };
    const entries = [
      entry({ txid: 'bad', status: 'confirmed' }),
      { ...entry({ txid: 'weird' }), status: 'mystery' as PendingTxStatus },
      null as unknown as PendingTransactionEntry,
    ];
    expect(detectTransitions(previous, entries).map((t) => t.entry.txid)).toEqual(['bad']);
    expect(detectTransitions(previous, [entry({ txid: '', status: 'confirmed' })])).toEqual([]);
  });

  it('snapshots all tracked statuses and drops removed entries', () => {
    const map = nextStatusMap([
      entry({ txid: 'a', status: 'pending' }),
      entry({ txid: 'b', status: 'confirmed' }),
      entry({ txid: 'c', status: 'dropped' }),
    ]);
    expect(map).toEqual({ a: 'pending', b: 'confirmed', c: 'dropped' });
    expect(nextStatusMap([])).toEqual({});
  });

  it('exposes the terminal-state helper and poll cadence', () => {
    expect(NOTIFICATION_POLL_MS).toBe(20_000);
    expect(isTerminalPendingEntry(entry({ status: 'confirmed' }))).toBe(true);
    expect(isTerminalPendingEntry(entry({ status: 'dropped' }))).toBe(true);
    expect(isTerminalPendingEntry(entry({ status: 'pending' }))).toBe(false);
  });
});
