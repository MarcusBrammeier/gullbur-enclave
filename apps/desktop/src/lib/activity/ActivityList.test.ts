import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, fireEvent, cleanup, within } from '@testing-library/svelte';
import type { Account, NetworkSpec, PendingTransactionEntry, TxRecord } from '$lib/types';
import { truncateTxid } from '$lib/utils';

import ActivityList from './ActivityList.svelte';
import { activityItemFromRecord, type ActivityItem, type HistoryFailure } from './activityModel';

afterEach(cleanup);

const NETWORKS: NetworkSpec[] = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', decimals: 8, is_testnet: false },
  { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', decimals: 18, is_testnet: false },
  { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', decimals: 8, is_testnet: false },
];

const BTC_ACCOUNT: Account = {
  id: 'bitcoin-0',
  network: 'bitcoin',
  address: 'bc1qaccount',
  index: 0,
  balance: null,
};
const ETH_ACCOUNT: Account = {
  id: 'ethereum-0',
  network: 'ethereum',
  address: '0xaccount',
  index: 0,
  balance: null,
};
const LTC_ACCOUNT: Account = {
  id: 'litecoin-0',
  network: 'litecoin',
  address: 'ltc1qaccount',
  index: 0,
  balance: null,
};

function record(overrides: Partial<TxRecord> = {}): TxRecord {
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

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function yesterdaySeconds(): number {
  const d = new Date();
  const start = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  return Math.floor((start - 3600_000) / 1000);
}

function sampleItems(): ActivityItem[] {
  return [
    activityItemFromRecord(
      record({ txid: 'pending-sent', status: 'pending', from: 'bc1qaccount', to: 'bc1qdest', timestamp: nowSeconds() - 60 }),
      BTC_ACCOUNT,
      NETWORKS,
    ),
    activityItemFromRecord(
      record({ txid: 'received-eth', status: 'confirmed', from: '0xother', to: '0xaccount', timestamp: yesterdaySeconds() }),
      ETH_ACCOUNT,
      NETWORKS,
    ),
    activityItemFromRecord(
      record({ txid: 'confirmed-ltc', status: 'confirmed', from: 'ltc1qaccount', to: 'ltc1qdest', timestamp: null }),
      LTC_ACCOUNT,
      NETWORKS,
    ),
  ];
}

function pendingEntry(overrides: Partial<PendingTransactionEntry> = {}): PendingTransactionEntry {
  return {
    txid: 'aa'.repeat(32),
    network: 'bitcoin',
    address: 'bc1qaccount',
    kind: 'native',
    amount: '150000',
    created_at: nowSeconds() - 120,
    status: 'pending',
    last_checked: nowSeconds() - 30,
    ...overrides,
  };
}

function samplePending(): PendingTransactionEntry[] {
  return [
    pendingEntry(),
    pendingEntry({
      txid: 'bb'.repeat(32),
      network: 'ethereum',
      address: '0xaccount',
      kind: 'token',
      amount: '25000000',
      asset: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
      created_at: nowSeconds() - 300,
    }),
    pendingEntry({
      txid: 'cc'.repeat(32),
      network: 'litecoin',
      address: 'ltc1qaccount',
      kind: 'replace',
      amount: undefined,
      created_at: nowSeconds() - 900,
      status: 'dropped',
      last_checked: null,
    }),
    pendingEntry({
      txid: 'dd'.repeat(32),
      network: 'bitcoin',
      address: 'bc1qaccount',
      kind: 'multisig',
      amount: '20000',
      created_at: nowSeconds() - 1800,
      status: 'confirmed',
      last_checked: nowSeconds() - 60,
    }),
  ];
}

describe('ActivityList loading and empty states', () => {
  it('shows skeleton rows while loading and never the empty state', () => {
    const { getByTestId, queryByTestId, container } = render(ActivityList, {
      props: { items: [], loading: true },
    });
    expect(getByTestId('activity-skeleton')).toBeInTheDocument();
    expect(container.querySelectorAll('[data-testid="activity-skeleton-row"]')).toHaveLength(5);
    expect(queryByTestId('activity-empty')).toBeNull();
    expect(queryByTestId('activity-list')).toBeNull();
  });

  it('shows an empty state with Receive/Send actions when there are no transactions', () => {
    const { getByTestId, queryByTestId, getByRole } = render(ActivityList, {
      props: { items: [], loading: false },
    });
    const empty = getByTestId('activity-empty');
    expect(empty.textContent).toContain('No transactions yet');
    expect(within(empty).getByRole('button', { name: /Receive/ })).toBeInTheDocument();
    expect(within(empty).getByRole('button', { name: /Send/ })).toBeInTheDocument();
    expect(queryByTestId('activity-skeleton')).toBeNull();
  });

  it('does not show the empty state when every network failed (partial error only)', () => {
    const failures: HistoryFailure[] = [
      { network: 'bitcoin', accountId: 'bitcoin-0', address: 'bc1qaccount', message: 'RPC timeout' },
    ];
    const { getByTestId, queryByTestId } = render(ActivityList, {
      props: { items: [], loading: false, failures },
    });
    expect(getByTestId('activity-partial-error')).toBeInTheDocument();
    expect(getByTestId('activity-all-failed')).toBeInTheDocument();
    expect(queryByTestId('activity-empty')).toBeNull();
  });
});

describe('ActivityList grouping, filters and partial failures', () => {
  it('renders date groups and every transaction row', () => {
    const { container } = render(ActivityList, {
      props: { items: sampleItems(), networks: NETWORKS },
    });
    const groups = container.querySelectorAll('[data-testid="activity-group"]');
    expect(groups).toHaveLength(3);
    expect(groups[0].textContent).toContain('Today');
    expect(groups[1].textContent).toContain('Yesterday');
    expect(groups[2].textContent).toContain('Unknown date');
    expect(container.querySelectorAll('[data-testid="activity-row"]')).toHaveLength(3);
    expect(container.textContent).toContain('Pending');
    expect(container.textContent).toContain('Bitcoin');
    expect(container.textContent).toContain('Ethereum');
    expect(container.textContent).toContain('Litecoin');
  });

  it('filters by Sent / Received / Pending pills and by network', async () => {
    const { container, getByRole, getByLabelText } = render(ActivityList, {
      props: { items: sampleItems(), networks: NETWORKS },
    });
    const rowTxids = () =>
      Array.from(container.querySelectorAll<HTMLElement>('[data-testid="activity-row"]')).map(
        (row) => row.dataset.txid,
      );

    await fireEvent.click(getByRole('radio', { name: 'Sent' }));
    expect(rowTxids()).toEqual(['pending-sent', 'confirmed-ltc']);

    await fireEvent.click(getByRole('radio', { name: 'Received' }));
    expect(rowTxids()).toEqual(['received-eth']);

    await fireEvent.click(getByRole('radio', { name: 'Pending' }));
    expect(rowTxids()).toEqual(['pending-sent']);

    await fireEvent.click(getByRole('radio', { name: 'All' }));
    const network = getByLabelText('Network');
    await fireEvent.change(network, { target: { value: 'litecoin' } });
    expect(rowTxids()).toEqual(['confirmed-ltc']);

    // A filter combination with no matches shows the filtered empty state with a reset.
    await fireEvent.click(getByRole('radio', { name: 'Pending' }));
    expect(container.querySelector('[data-testid="activity-filtered-empty"]')).not.toBeNull();

    await fireEvent.click(getByRole('button', { name: 'Clear filters' }));
    expect(rowTxids()).toEqual(['pending-sent', 'received-eth', 'confirmed-ltc']);
  });

  it('renders a non-blocking per-network error banner with retry while rows stay visible', async () => {
    const onretry = vi.fn();
    const failures: HistoryFailure[] = [
      { network: 'bitcoin', accountId: 'bitcoin-0', address: 'bc1qaccount', message: 'RPC timeout' },
      { network: 'bitcoin', accountId: 'bitcoin-1', address: 'bc1qsecond', message: 'RPC timeout' },
    ];
    const { getByTestId, queryByTestId, getByRole, container } = render(ActivityList, {
      props: { items: sampleItems(), networks: NETWORKS, failures, onretry },
    });
    expect(container.querySelectorAll('[data-testid="activity-partial-error"]')).toHaveLength(1);
    const banner = getByTestId('activity-partial-error');
    expect(banner.textContent).toContain("Couldn't load Bitcoin history");
    expect(banner.textContent).toContain('RPC timeout');
    expect(banner.textContent).toContain('2 accounts');
    expect(container.querySelectorAll('[data-testid="activity-row"]')).toHaveLength(3);

    await fireEvent.click(getByRole('button', { name: 'Retry Bitcoin' }));
    expect(onretry).toHaveBeenCalledWith('bitcoin');
    expect(queryByTestId('activity-skeleton')).toBeNull();
  });

  it('renders a global error callout with retry', async () => {
    const onrefresh = vi.fn();
    const { getByTestId, getByRole } = render(ActivityList, {
      props: { items: [], loading: false, error: 'Vault is locked — unlock to continue.', onrefresh },
    });
    const callout = getByTestId('activity-error');
    expect(callout.textContent).toContain("Couldn't load activity");
    await fireEvent.click(getByRole('button', { name: 'Retry' }));
    expect(onrefresh).toHaveBeenCalledTimes(1);
  });
});

describe('ActivityList row interactions', () => {
  it('opens the inspector on row click and calls onrefresh from the header', async () => {
    const onselect = vi.fn();
    const onrefresh = vi.fn();
    const items = sampleItems();
    const { container, getByRole } = render(ActivityList, {
      props: { items, networks: NETWORKS, onselect, onrefresh },
    });
    const firstOpen = container.querySelector<HTMLButtonElement>(
      '[data-testid="activity-row-open"]',
    );
    expect(firstOpen).not.toBeNull();
    await fireEvent.click(firstOpen!);
    expect(onselect).toHaveBeenCalledTimes(1);
    expect(onselect.mock.calls[0][0].txid).toBe(items[0].txid);

    await fireEvent.click(getByRole('button', { name: /Refresh/ }));
    expect(onrefresh).toHaveBeenCalledTimes(1);
  });

  it('shows Speed up only for eligible pending outgoing BTC/LTC rows and calls onspeedup', async () => {
    const onselect = vi.fn();
    const onspeedup = vi.fn();
    const items = sampleItems();
    const { container, getByTestId } = render(ActivityList, {
      props: { items, networks: NETWORKS, onselect, onspeedup },
    });
    const buttons = container.querySelectorAll('[data-testid="activity-speedup"]');
    expect(buttons).toHaveLength(1);
    expect(buttons[0].textContent).toContain('Speed up');

    await fireEvent.click(getByTestId('activity-speedup'));
    expect(onspeedup).toHaveBeenCalledTimes(1);
    expect(onspeedup.mock.calls[0][0].txid).toBe('pending-sent');
    expect(onselect).not.toHaveBeenCalled();
  });
});

describe('ActivityList pending section', () => {
  it('renders the Pending section, header count, kinds, status chips, amounts and checked time', () => {
    const pending = samplePending();
    const { getByTestId, queryByTestId, container } = render(ActivityList, {
      props: { items: sampleItems(), networks: NETWORKS, pending },
    });

    const section = getByTestId('activity-pending');
    expect(section.textContent).toContain('Pending');
    expect(section.textContent).toContain('4 tracked');
    expect(getByTestId('activity-pending-count').textContent).toContain('2 pending');

    const rows = container.querySelectorAll<HTMLElement>('[data-testid="activity-pending-row"]');
    expect(rows).toHaveLength(4);
    expect(Array.from(rows).map((row) => row.dataset.status)).toEqual([
      'pending',
      'pending',
      'dropped',
      'confirmed',
    ]);
    expect(Array.from(rows).map((row) => row.dataset.kind)).toEqual([
      'native',
      'token',
      'replace',
      'multisig',
    ]);

    // Truncated txid with full value in the title; copy buttons for every row.
    const firstTxid = within(rows[0]).getByTestId('activity-pending-txid');
    expect(firstTxid.textContent?.trim()).toBe(truncateTxid('aa'.repeat(32)));
    expect(firstTxid.getAttribute('title')).toBe('aa'.repeat(32));
    expect(container.querySelectorAll('button[aria-label^="Copy txid"]')).toHaveLength(4);

    // Network + kind badges and status chip copy.
    expect(rows[0].textContent).toContain('Bitcoin');
    expect(rows[0].textContent).toContain('Native');
    expect(rows[0].textContent).toContain('Pending');
    expect(rows[1].textContent).toContain('Ethereum');
    expect(rows[1].textContent).toContain('Token');
    expect(rows[2].textContent).toContain('Litecoin');
    expect(rows[2].textContent).toContain('Replace');
    expect(rows[2].textContent).toContain('Dropped');
    expect(rows[3].textContent).toContain('Multisig');
    expect(rows[3].textContent).toContain('Confirmed');

    // Amount/asset when present; omitted otherwise.
    expect(within(rows[0]).getByTestId('activity-pending-amount').textContent).toContain(
      '150000 BTC',
    );
    expect(within(rows[1]).getByTestId('activity-pending-amount').textContent).toContain(
      '25000000 0xA0b8...eB48',
    );
    expect(within(rows[2]).queryByTestId('activity-pending-amount')).toBeNull();

    // Last-checked text: relative when known, honest "Not checked yet" otherwise.
    expect(within(rows[0]).getByTestId('activity-pending-checked').textContent).toContain(
      'Checked just now',
    );
    expect(within(rows[2]).getByTestId('activity-pending-checked').textContent).toContain(
      'Not checked yet',
    );

    expect(queryByTestId('activity-pending-error')).toBeNull();
    expect(queryByTestId('activity-pending-cleared')).toBeNull();
  });

  it('shows Dismiss only on pending/dropped entries and calls ondismiss with the entry', async () => {
    const ondismiss = vi.fn();
    const pending = samplePending();
    const { container } = render(ActivityList, {
      props: { items: sampleItems(), networks: NETWORKS, pending, ondismiss },
    });

    const rows = Array.from(
      container.querySelectorAll<HTMLElement>('[data-testid="activity-pending-row"]'),
    );
    // pending, pending, dropped have Dismiss; confirmed (last row) does not.
    expect(container.querySelectorAll('[data-testid="activity-pending-dismiss"]')).toHaveLength(3);
    expect(within(rows[3]).queryByTestId('activity-pending-dismiss')).toBeNull();

    const dismissButton = within(rows[0]).getByRole('button', {
      name: /Dismiss pending transaction/,
    });
    await fireEvent.click(dismissButton);
    expect(ondismiss).toHaveBeenCalledTimes(1);
    expect(ondismiss.mock.calls[0][0].txid).toBe('aa'.repeat(32));
  });

  it('opens the TxInspector on click when a history row matches, else toggles inline detail', async () => {
    const onpendingopen = vi.fn();
    const pending = [
      pendingEntry({
        txid: 'pending-sent',
        network: 'bitcoin',
        address: 'bc1qaccount',
        amount: '0.1',
      }),
      pendingEntry({
        txid: 'bb'.repeat(32),
        network: 'bitcoin',
        address: 'bc1qaccount',
        status: 'dropped',
        last_checked: null,
      }),
    ];
    const { container, queryByTestId, getByTestId } = render(ActivityList, {
      props: { items: sampleItems(), networks: NETWORKS, pending, onpendingopen },
    });
    const openButtons = container.querySelectorAll<HTMLButtonElement>(
      '[data-testid="activity-pending-open"]',
    );

    await fireEvent.click(openButtons[0]);
    expect(onpendingopen).toHaveBeenCalledTimes(1);
    expect(onpendingopen.mock.calls[0][1].txid).toBe('pending-sent');
    expect(queryByTestId('activity-pending-detail')).toBeNull();

    // Unmatched entry: inline detail with full txid, owner, timestamps (no inspector).
    await fireEvent.click(openButtons[1]);
    expect(onpendingopen).toHaveBeenCalledTimes(1);
    const detail = getByTestId('activity-pending-detail');
    expect(detail.textContent).toContain('bb'.repeat(32));
    expect(detail.textContent).toContain('bc1qaccount');
    expect(detail.textContent).toContain('Not checked yet');
    expect(openButtons[1].getAttribute('aria-expanded')).toBe('true');

    await fireEvent.click(openButtons[1]);
    expect(queryByTestId('activity-pending-detail')).toBeNull();
  });

  it('hides the Pending section under Sent/Received and filters it by network', async () => {
    const { getByRole, getByLabelText, queryByTestId, container } = render(ActivityList, {
      props: { items: sampleItems(), networks: NETWORKS, pending: samplePending() },
    });
    expect(queryByTestId('activity-pending')).not.toBeNull();

    await fireEvent.click(getByRole('radio', { name: 'Sent' }));
    expect(queryByTestId('activity-pending')).toBeNull();

    await fireEvent.click(getByRole('radio', { name: 'Received' }));
    expect(queryByTestId('activity-pending')).toBeNull();

    await fireEvent.click(getByRole('radio', { name: 'Pending' }));
    expect(queryByTestId('activity-pending')).not.toBeNull();
    expect(container.querySelectorAll('[data-testid="activity-pending-row"]')).toHaveLength(4);

    await fireEvent.change(getByLabelText('Network'), { target: { value: 'litecoin' } });
    const rows = container.querySelectorAll<HTMLElement>('[data-testid="activity-pending-row"]');
    expect(rows).toHaveLength(1);
    expect(rows[0].dataset.txid).toBe('cc'.repeat(32));
  });

  it('renders the pending error callout and the all-cleared state', () => {
    const { getByTestId, queryByTestId } = render(ActivityList, {
      props: {
        items: sampleItems(),
        networks: NETWORKS,
        pending: [],
        pendingError: 'Vault is locked — unlock to continue.',
        pendingCleared: true,
      },
    });
    expect(getByTestId('activity-pending-error').textContent).toContain(
      'Vault is locked — unlock to continue.',
    );
    expect(getByTestId('activity-pending-cleared').textContent).toContain(
      'All tracked pending transactions have been dismissed.',
    );
    expect(queryByTestId('activity-pending')).toBeNull();
  });

  it('shows a busy Dismiss state for the row being removed and disables the others', () => {
    const { container } = render(ActivityList, {
      props: {
        items: sampleItems(),
        networks: NETWORKS,
        pending: samplePending(),
        ondismiss: vi.fn(),
        pendingBusyTxid: 'aa'.repeat(32),
      },
    });
    const rows = Array.from(
      container.querySelectorAll<HTMLElement>('[data-testid="activity-pending-row"]'),
    );
    const busyButton = within(rows[0]).getByRole('button', { name: /Dismiss pending transaction/ });
    const otherButton = within(rows[1]).getByRole('button', { name: /Dismiss pending transaction/ });
    expect(busyButton).toBeDisabled();
    expect(otherButton).toBeDisabled();
  });
});
