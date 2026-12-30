import { describe, it, expect, vi } from 'vitest';
import type { Account, NetworkSpec, PendingTransactionEntry, TxRecord } from '../types';
import {
  activityCounts,
  activityItemFromRecord,
  activityNetworkOptions,
  filterActivity,
  filterPendingEntries,
  findPendingHistoryMatch,
  formatAbsoluteTime,
  groupActivityByDate,
  groupFailuresByNetwork,
  loadActivityHistory,
  mergeActivityHistories,
  networkDisplayName,
  pendingAmountText,
  pendingCount,
  pendingKindLabel,
  pendingKindTone,
  pendingLastCheckedText,
  pendingStatusLabel,
  pendingStatusTone,
  speedUpEligible,
  type ActivityEntry,
  type ActivityItem,
} from './activityModel';

const NETWORKS: NetworkSpec[] = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', decimals: 8, is_testnet: false },
  { id: 'bitcoin-testnet', name: 'Bitcoin Testnet', symbol: 'tBTC', decimals: 8, is_testnet: true },
  { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', decimals: 8, is_testnet: false },
  { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', decimals: 18, is_testnet: false },
];

function account(overrides: Partial<Account> = {}): Account {
  return {
    id: 'bitcoin-0',
    network: 'bitcoin',
    address: 'bc1qaccount',
    index: 0,
    balance: null,
    ...overrides,
  };
}

function tx(overrides: Partial<TxRecord> = {}): TxRecord {
  return {
    txid: 'tx-1',
    from: 'bc1qaccount',
    to: 'bc1qdest',
    amount: '0.1',
    status: 'confirmed',
    timestamp: 1700000000,
    blockHeight: 100,
    ...overrides,
  };
}

function item(overrides: Partial<ActivityItem> = {}): ActivityItem {
  const base = activityItemFromRecord(
    tx({
      txid: overrides.txid ?? 'tx-1',
      status: overrides.status ?? 'confirmed',
      timestamp: overrides.timestamp ?? 1700000000,
    }),
    account(),
    NETWORKS,
  );
  return { ...base, ...overrides };
}

describe('activityModel merge and sort', () => {
  it('merges account histories, dedupes by network+txid and sorts newest first', () => {
    const entries: ActivityEntry[] = [
      {
        account: account(),
        transactions: [
          tx({ txid: 'a', timestamp: 100 }),
          tx({ txid: 'b', timestamp: 300, to: 'bc1qother' }),
        ],
      },
      {
        account: account({ id: 'litecoin-0', network: 'litecoin', address: 'ltc1qaccount' }),
        transactions: [tx({ txid: 'c', timestamp: 200, from: 'ltc1qaccount' })],
      },
      // Duplicate record for the same network+txid (e.g. two accounts on the same network).
      {
        account: account({ id: 'bitcoin-1', index: 1 }),
        transactions: [tx({ txid: 'a', timestamp: 100 })],
      },
    ];
    const merged = mergeActivityHistories(entries, NETWORKS);
    expect(merged.map((row) => row.txid)).toEqual(['b', 'c', 'a']);
    expect(merged).toHaveLength(3);
    expect(merged[1].network).toBe('litecoin');
    expect(merged[1].networkLabel).toBe('Litecoin');
  });

  it('sorts pending before confirmed on equal timestamps and honours a limit', () => {
    const entries: ActivityEntry[] = [
      {
        account: account(),
        transactions: [
          tx({ txid: 'confirmed', timestamp: 500 }),
          tx({ txid: 'pending', timestamp: 500, status: 'pending' }),
        ],
      },
    ];
    const merged = mergeActivityHistories(entries, NETWORKS);
    expect(merged.map((row) => row.txid)).toEqual(['pending', 'confirmed']);
    expect(mergeActivityHistories(entries, NETWORKS, 1).map((row) => row.txid)).toEqual([
      'pending',
    ]);
  });
});

describe('activityModel item derivation and RBF eligibility', () => {
  it('derives direction, network label, from/to, block height, fee and confirmations', () => {
    const raw = tx({
      txid: 'raw',
      from: 'bc1qaccount',
      to: 'bc1qdest',
      amount: '0.25',
      blockHeight: 345,
      status: 'confirmed',
    }) as TxRecord & { fee?: string; confirmations?: number };
    raw.fee = '1200';
    raw.confirmations = 4;
    const row = activityItemFromRecord(raw, account({ label: 'Savings' }), NETWORKS);

    expect(row.direction).toBe('sent');
    expect(row.counterparty).toBe('bc1qdest');
    expect(row.networkLabel).toBe('Bitcoin');
    expect(row.from).toBe('bc1qaccount');
    expect(row.to).toBe('bc1qdest');
    expect(row.blockHeight).toBe(345);
    expect(row.fee).toBe('1200');
    expect(row.confirmations).toBe(4);
    expect(row.accountName).toBe('Savings');
    expect(row.accountIndex).toBe(0);
    expect(row.accountKind).toBe('derived');
    expect(row.unit).toBe('BTC');
  });

  it('treats an incoming record as received and never RBF-eligible', () => {
    const row = activityItemFromRecord(
      tx({ from: 'bc1qother', to: 'bc1qaccount', status: 'pending' }),
      account(),
      NETWORKS,
    );
    expect(row.direction).toBe('received');
    expect(row.counterparty).toBe('bc1qother');
    expect(row.canSpeedUp).toBe(false);
  });

  it('marks only pending outgoing BTC/LTC derived transactions as speed-up eligible', () => {
    const pendingSent = { network: 'bitcoin', direction: 'sent' as const, status: 'pending' as const };
    expect(speedUpEligible({ ...pendingSent, account: account() })).toBe(true);
    expect(
      speedUpEligible({
        ...pendingSent,
        network: 'litecoin',
        account: account({ network: 'litecoin' }),
      }),
    ).toBe(true);
    expect(speedUpEligible({ ...pendingSent, status: 'confirmed', account: account() })).toBe(false);
    expect(speedUpEligible({ ...pendingSent, direction: 'received', account: account() })).toBe(
      false,
    );
    expect(
      speedUpEligible({
        network: 'ethereum',
        direction: 'sent',
        status: 'pending',
        account: account({ network: 'ethereum' }),
      }),
    ).toBe(false);
    expect(speedUpEligible({ ...pendingSent, account: account({ watch_only: true }) })).toBe(false);
    expect(
      speedUpEligible({
        ...pendingSent,
        account: account({ hardware: { kind: 'ledger', path: "m/44'/60'/0'/0/0", pubkey: '04' } }),
      }),
    ).toBe(false);
    expect(
      speedUpEligible({
        ...pendingSent,
        account: account({ multisig: { m: 2, n: 3, pubkeys: [], witness_script: '' } }),
      }),
    ).toBe(false);

    const pendingBtc = activityItemFromRecord(tx({ status: 'pending' }), account(), NETWORKS);
    expect(pendingBtc.canSpeedUp).toBe(true);
    const pendingEth = activityItemFromRecord(
      tx({ status: 'pending' }),
      account({ id: 'ethereum-0', network: 'ethereum', address: '0xabc' }),
      NETWORKS,
    );
    expect(pendingEth.canSpeedUp).toBe(false);
  });
});

describe('activityModel filtering, counts and network options', () => {
  const rows: ActivityItem[] = [
    item({ key: 'bitcoin:1', txid: '1', direction: 'sent', status: 'pending', network: 'bitcoin' }),
    item({
      key: 'ethereum:2',
      txid: '2',
      direction: 'received',
      status: 'confirmed',
      network: 'ethereum',
      networkLabel: 'Ethereum',
    }),
    item({ key: 'litecoin:3', txid: '3', direction: 'sent', status: 'confirmed', network: 'litecoin' }),
  ];

  it('filters by All / Sent / Received / Pending and by network', () => {
    expect(filterActivity(rows).map((row) => row.txid)).toEqual(['1', '2', '3']);
    expect(filterActivity(rows, 'sent').map((row) => row.txid)).toEqual(['1', '3']);
    expect(filterActivity(rows, 'received').map((row) => row.txid)).toEqual(['2']);
    expect(filterActivity(rows, 'pending').map((row) => row.txid)).toEqual(['1']);
    expect(filterActivity(rows, 'all', 'ethereum').map((row) => row.txid)).toEqual(['2']);
    expect(filterActivity(rows, 'sent', 'ethereum')).toEqual([]);
    expect(filterActivity(rows, 'pending', 'litecoin')).toEqual([]);
  });

  it('counts all/sent/received/pending', () => {
    expect(activityCounts(rows)).toEqual({ all: 3, sent: 2, received: 1, pending: 1 });
    expect(activityCounts([])).toEqual({ all: 0, sent: 0, received: 0, pending: 0 });
  });

  it('builds network filter options from networks present in the list', () => {
    expect(activityNetworkOptions(rows, NETWORKS)).toEqual([
      { value: '', label: 'All networks' },
      { value: 'bitcoin', label: 'Bitcoin' },
      { value: 'ethereum', label: 'Ethereum' },
      { value: 'litecoin', label: 'Litecoin' },
    ]);
    expect(activityNetworkOptions([], NETWORKS)).toEqual([{ value: '', label: 'All networks' }]);
  });
});

describe('activityModel timestamps and date grouping', () => {
  const now = new Date(2026, 11, 29, 12, 0, 0).getTime();
  const seconds = (ms: number) => Math.floor(ms / 1000);

  it('groups items into Today, Yesterday, dated and Unknown date sections', () => {
    const rows: ActivityItem[] = [
      item({ key: 'today', txid: 'today', timestamp: seconds(now - 60_000) }),
      item({ key: 'yesterday', txid: 'yesterday', timestamp: seconds(now - 86_400_000) }),
      item({ key: 'older', txid: 'older', timestamp: seconds(now - 3 * 86_400_000) }),
      item({ key: 'unknown', txid: 'unknown', timestamp: null }),
    ];
    const groups = groupActivityByDate(rows, now);
    expect(groups.map((group) => group.label)).toEqual([
      'Today',
      'Yesterday',
      'Sat, Dec 26',
      'Unknown date',
    ]);
    expect(groups[0].items.map((row) => row.txid)).toEqual(['today']);
    expect(groups[1].items.map((row) => row.txid)).toEqual(['yesterday']);
    expect(groups[2].items.map((row) => row.txid)).toEqual(['older']);
    expect(groups[3].key).toBe('unknown');
  });

  it('formats absolute local times and ignores unknown timestamps', () => {
    expect(formatAbsoluteTime(seconds(now))).toBe('2026-12-29 12:00');
    expect(formatAbsoluteTime(now)).toBe('2026-12-29 12:00');
    expect(formatAbsoluteTime(null)).toBe('');
    expect(formatAbsoluteTime(0)).toBe('');
  });
});

describe('activityModel history loading and partial failures', () => {
  const accounts = [
    account({ id: 'bitcoin-0', network: 'bitcoin' }),
    account({ id: 'litecoin-0', network: 'litecoin', address: 'ltc1qaccount' }),
    account({ id: 'bitcoin-1', network: 'bitcoin', index: 1, address: 'bc1qsecond' }),
  ];

  it('keeps successful networks and captures per-account failures', async () => {
    const fetchHistory = vi.fn(async (acct: Account) => {
      if (acct.network === 'litecoin') throw new Error('History fetch failed: RPC timeout');
      return [tx({ txid: `${acct.id}-tx` })];
    });
    const result = await loadActivityHistory(accounts, fetchHistory);
    expect(result.entries.map((entry) => entry.account.id)).toEqual(['bitcoin-0', 'bitcoin-1']);
    expect(result.failures).toEqual([
      {
        network: 'litecoin',
        accountId: 'litecoin-0',
        address: 'ltc1qaccount',
        message: 'History fetch failed: RPC timeout',
      },
    ]);
    expect(fetchHistory).toHaveBeenCalledTimes(3);

    const merged = mergeActivityHistories(result.entries, NETWORKS);
    expect(merged.map((row) => row.txid).sort()).toEqual(['bitcoin-0-tx', 'bitcoin-1-tx']);

    const grouped = groupFailuresByNetwork(result.failures, NETWORKS);
    expect(grouped).toEqual([
      {
        network: 'litecoin',
        label: 'Litecoin',
        message: 'History fetch failed: RPC timeout',
        count: 1,
      },
    ]);
  });

  it('aggregates failures per network with a count and falls back for empty errors', async () => {
    const result = await loadActivityHistory(accounts, async (acct) => {
      if (acct.network === 'bitcoin') throw '';
      return [];
    });
    expect(result.entries).toHaveLength(1);
    const grouped = groupFailuresByNetwork(result.failures, NETWORKS);
    expect(grouped).toHaveLength(1);
    expect(grouped[0]).toMatchObject({ network: 'bitcoin', label: 'Bitcoin', count: 2 });
    expect(grouped[0].message).toBe('History fetch failed');
  });

  it('prefers live network names and prettifies unknown ids', () => {
    expect(networkDisplayName('bitcoin', NETWORKS)).toBe('Bitcoin');
    expect(networkDisplayName('bitcoin-testnet')).toBe('Bitcoin Testnet');
    expect(networkDisplayName('my-custom-chain')).toBe('My custom chain');
  });
});

describe('activityModel pending transaction helpers', () => {
  const NOW_MS = 1_700_000_100_000;

  function pending(overrides: Partial<PendingTransactionEntry> = {}): PendingTransactionEntry {
    return {
      txid: 'aa'.repeat(32),
      network: 'bitcoin',
      address: 'bc1qaccount',
      kind: 'native',
      amount: '150000',
      created_at: 1_700_000_000,
      status: 'pending',
      last_checked: null,
      ...overrides,
    };
  }

  it('maps kind/status labels and tones for every value', () => {
    expect(pendingKindLabel('native')).toBe('Native');
    expect(pendingKindLabel('token')).toBe('Token');
    expect(pendingKindLabel('multisig')).toBe('Multisig');
    expect(pendingKindLabel('replace')).toBe('Replace');
    expect(pendingKindLabel('custom_kind')).toBe('Custom kind');

    expect(pendingStatusLabel('pending')).toBe('Pending');
    expect(pendingStatusLabel('confirmed')).toBe('Confirmed');
    expect(pendingStatusLabel('dropped')).toBe('Dropped');
    expect(pendingStatusLabel('weird')).toBe('Weird');

    expect(pendingStatusTone('pending')).toBe('warn');
    expect(pendingStatusTone('confirmed')).toBe('verified');
    expect(pendingStatusTone('dropped')).toBe('critical');
    expect(pendingKindTone('token')).toBe('accent');
    expect(pendingKindTone('native')).toBe('neutral');
  });

  it('formats amount/asset summaries, checked text and counts by status', () => {
    expect(pendingAmountText(pending(), NETWORKS)).toBe('150000 BTC');
    expect(
      pendingAmountText(
        pending({
          network: 'ethereum',
          kind: 'token',
          amount: '25000000',
          asset: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
        }),
        NETWORKS,
      ),
    ).toBe('25000000 0xA0b8...eB48');
    expect(pendingAmountText(pending({ amount: undefined, asset: undefined }), NETWORKS)).toBe('');
    expect(pendingAmountText(pending({ amount: undefined, asset: 'TOKEN' }), NETWORKS)).toBe('TOKEN');

    expect(pendingLastCheckedText(pending(), NOW_MS)).toBe('Not checked yet');
    expect(
      pendingLastCheckedText(pending({ last_checked: 1_700_000_040 }), NOW_MS),
    ).toBe('Checked 1m ago');

    const list = [
      pending(),
      pending({ txid: 'bb'.repeat(32), status: 'confirmed' }),
      pending({ txid: 'cc'.repeat(32), status: 'dropped' }),
      pending({ txid: 'dd'.repeat(32), status: 'pending', network: 'ethereum' }),
    ];
    expect(pendingCount(list)).toBe(2);
    expect(filterPendingEntries(list, 'all')).toHaveLength(4);
    expect(filterPendingEntries(list, 'pending', 'ethereum').map((e) => e.txid)).toEqual([
      'dd'.repeat(32),
    ]);
    expect(filterPendingEntries(list, 'sent')).toEqual([]);
    expect(filterPendingEntries(list, 'received')).toEqual([]);
  });

  it('matches pending entries to history rows by network and txid', () => {
    const items = [
      item({ txid: 'aa'.repeat(32), network: 'ethereum' }),
      item({ txid: 'aa'.repeat(32), network: 'bitcoin' }),
    ];
    const match = findPendingHistoryMatch(
      { txid: 'aa'.repeat(32), network: 'bitcoin' },
      items,
    );
    expect(match?.network).toBe('bitcoin');
    expect(
      findPendingHistoryMatch({ txid: 'bb'.repeat(32), network: 'bitcoin' }, items),
    ).toBeNull();
  });
});
