import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import type { Account, NetworkSpec, PendingTransactionEntry, TxRecord } from '$lib/types';

const mocks = vi.hoisted(() => ({
  mockVault: {
    connected: true,
    initialized: true,
    networks: [] as unknown[],
    accounts: [] as unknown[],
    error: null as string | null,
  },
  connectMock: vi.fn(),
  historyMock: vi.fn(),
  pendingListMock: vi.fn(),
  pendingRemoveMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  connect: mocks.connectMock,
  getTransactionHistory: mocks.historyMock,
  listPendingTransactions: mocks.pendingListMock,
  removePendingTransaction: mocks.pendingRemoveMock,
}));

import ActivityPage from './+page.svelte';
import { inspector } from '$lib/shell/inspector.svelte';
import {
  activityInspector,
  closeTxInspector,
} from '$lib/activity/inspectorState.svelte';

const NETWORKS: NetworkSpec[] = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', decimals: 8, is_testnet: false },
  { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', decimals: 18, is_testnet: false },
  { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', decimals: 8, is_testnet: false },
];

const ACCOUNTS: Account[] = [
  { id: 'bitcoin-0', network: 'bitcoin', address: 'bc1qaccount', index: 0, balance: null },
  { id: 'ethereum-0', network: 'ethereum', address: '0xaccount', index: 0, balance: null },
  { id: 'litecoin-0', network: 'litecoin', address: 'ltc1qaccount', index: 0, balance: null },
];

const NOW = Math.floor(Date.now() / 1000);

function btcRecords(): TxRecord[] {
  return [
    {
      txid: 'btc-pending',
      from: 'bc1qaccount',
      to: 'bc1qdest',
      amount: '0.2',
      unit: 'BTC',
      direction: 'sent',
      status: 'pending',
      timestamp: NOW - 60,
      blockHeight: null,
    },
    {
      txid: 'btc-confirmed',
      from: 'bc1qother',
      to: 'bc1qaccount',
      amount: '0.4',
      unit: 'BTC',
      direction: 'received',
      status: 'confirmed',
      timestamp: NOW - 120,
      blockHeight: 100,
    },
  ];
}

function ethRecords(): TxRecord[] {
  return [
    {
      txid: '0xeth-confirmed',
      from: '0xaccount',
      to: '0xdest',
      amount: '1.5',
      unit: 'ETH',
      direction: 'sent',
      status: 'confirmed',
      timestamp: NOW - 90,
      blockHeight: 55,
    },
  ];
}

function ltcRecords(): TxRecord[] {
  return [
    {
      txid: 'ltc-confirmed',
      from: 'ltc1qaccount',
      to: 'ltc1qdest',
      amount: '3.2',
      unit: 'LTC',
      direction: 'sent',
      status: 'confirmed',
      timestamp: NOW - 30,
      blockHeight: 77,
    },
  ];
}

function defaultHistory(address: string, network: string, _limit?: number): Promise<TxRecord[]> {
  if (network === 'bitcoin') return Promise.resolve(btcRecords());
  if (network === 'ethereum') return Promise.resolve(ethRecords());
  if (network === 'litecoin') return Promise.resolve(ltcRecords());
  return Promise.resolve([]);
}

function pendingEntry(overrides: Partial<PendingTransactionEntry> = {}): PendingTransactionEntry {
  return {
    txid: 'aa'.repeat(32),
    network: 'bitcoin',
    address: 'bc1qaccount',
    kind: 'native',
    amount: '150000',
    created_at: NOW - 120,
    status: 'pending',
    last_checked: NOW - 30,
    ...overrides,
  };
}

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 14; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  closeTxInspector();
  inspector.fact = null;
  inspector.open = false;
  mocks.mockVault.connected = true;
  mocks.mockVault.networks = NETWORKS;
  mocks.mockVault.accounts = ACCOUNTS;
  mocks.mockVault.error = null;
  mocks.connectMock.mockReset();
  mocks.connectMock.mockResolvedValue(undefined);
  mocks.historyMock.mockReset();
  mocks.historyMock.mockImplementation(defaultHistory);
  mocks.pendingListMock.mockReset();
  mocks.pendingListMock.mockResolvedValue([]);
  mocks.pendingRemoveMock.mockReset();
  mocks.pendingRemoveMock.mockResolvedValue({ success: true, txid: 'aa'.repeat(32) });
});

afterEach(() => {
  cleanup();
  closeTxInspector();
  inspector.fact = null;
  inspector.open = false;
});

describe('Activity route', () => {
  it('loads history for every account and renders grouped rows', async () => {
    const { getByTestId, container } = render(ActivityPage);
    await flush();

    expect(mocks.historyMock).toHaveBeenCalledTimes(3);
    expect(mocks.historyMock).toHaveBeenCalledWith('bc1qaccount', 'bitcoin', 50);
    expect(mocks.historyMock).toHaveBeenCalledWith('0xaccount', 'ethereum', 50);
    expect(mocks.historyMock).toHaveBeenCalledWith('ltc1qaccount', 'litecoin', 50);
    expect(getByTestId('activity-summary').textContent).toContain('4 transactions');
    expect(container.querySelectorAll('[data-testid="activity-row"]')).toHaveLength(4);
    expect(container.querySelectorAll('[data-testid="activity-group"]').length).toBeGreaterThan(0);
    expect(container.querySelectorAll('[data-testid="activity-speedup"]')).toHaveLength(1);
  });

  it('shows skeletons while the first history pass is pending, then the rows', async () => {
    let resolveBtc: ((value: TxRecord[]) => void) | undefined;
    mocks.historyMock.mockImplementation((_address: string, network: string) => {
      if (network === 'bitcoin') {
        return new Promise<TxRecord[]>((resolve) => {
          resolveBtc = resolve;
        });
      }
      return Promise.resolve([]);
    });

    const { getByTestId, queryByTestId, container } = render(ActivityPage);
    await flush();
    expect(getByTestId('activity-skeleton')).toBeInTheDocument();
    expect(queryByTestId('activity-empty')).toBeNull();

    resolveBtc?.(btcRecords());
    await flush();
    expect(queryByTestId('activity-skeleton')).toBeNull();
    expect(container.querySelectorAll('[data-testid="activity-row"]')).toHaveLength(2);
  });

  it('opens the TxInspector state when a row is clicked and when Speed up is clicked', async () => {
    const { container, getByTestId } = render(ActivityPage);
    await flush();

    const openButtons = container.querySelectorAll<HTMLButtonElement>(
      '[data-testid="activity-row-open"]',
    );
    expect(openButtons.length).toBeGreaterThan(0);
    await fireEvent.click(openButtons[0]);
    expect(activityInspector.item).not.toBeNull();
    expect(inspector.open).toBe(true);
    expect(activityInspector.speedUp).toBe(false);
    expect(activityInspector.item?.txid).toBe('ltc-confirmed');

    closeTxInspector();
    await fireEvent.click(getByTestId('activity-speedup'));
    expect(activityInspector.item?.txid).toBe('btc-pending');
    expect(activityInspector.speedUp).toBe(true);
    expect(inspector.open).toBe(true);
    expect(activityInspector.item?.canSpeedUp).toBe(true);
  });

  it('keeps healthy networks visible when one network history fails and retries it', async () => {
    let litecoinFails = true;
    mocks.historyMock.mockImplementation((address: string, network: string, limit?: number) => {
      if (network === 'litecoin' && litecoinFails) {
        return Promise.reject(new Error('History fetch failed: RPC timeout'));
      }
      return defaultHistory(address, network, limit);
    });

    const { container, getByTestId, queryByTestId, getByRole } = render(ActivityPage);
    await flush();

    // Bitcoin + Ethereum rows still render; Litecoin is missing and warned about.
    expect(container.querySelectorAll('[data-testid="activity-row"]')).toHaveLength(3);
    const banner = getByTestId('activity-partial-error');
    expect(banner.textContent).toContain("Couldn't load Litecoin history");
    expect(banner.textContent).toContain('RPC timeout');
    expect(queryByTestId('activity-empty')).toBeNull();

    litecoinFails = false;
    await fireEvent.click(getByRole('button', { name: 'Retry Litecoin' }));
    await flush();

    expect(queryByTestId('activity-partial-error')).toBeNull();
    expect(container.querySelectorAll('[data-testid="activity-row"]')).toHaveLength(4);
    expect(container.querySelector('[data-txid="ltc-confirmed"]')).not.toBeNull();
  });

  it('shows the empty state when there are no accounts', async () => {
    mocks.mockVault.accounts = [];
    const { getByTestId, container } = render(ActivityPage);
    await flush();
    expect(getByTestId('activity-empty').textContent).toContain('No transactions yet');
    expect(container.querySelectorAll('[data-testid="activity-row"]')).toHaveLength(0);
    expect(mocks.historyMock).not.toHaveBeenCalled();
  });

  it('connects on mount when disconnected and surfaces a connect failure with retry', async () => {
    mocks.mockVault.connected = false;
    mocks.connectMock.mockRejectedValueOnce(new Error('Connection refused'));
    const { getByTestId, getByRole } = render(ActivityPage);
    await flush();

    const error = getByTestId('activity-error');
    expect(error.textContent).toContain("Couldn't load activity");
    expect(error.textContent).toContain('Connection refused');
    expect(mocks.connectMock).toHaveBeenCalledTimes(1);

    mocks.connectMock.mockImplementationOnce(async () => {
      mocks.mockVault.connected = true;
    });
    await fireEvent.click(getByRole('button', { name: 'Retry' }));
    await flush();

    expect(mocks.connectMock).toHaveBeenCalledTimes(2);
    expect(mocks.historyMock).toHaveBeenCalled();
    const list = getByTestId('activity-list');
    expect(within(list).getAllByTestId('activity-row').length).toBeGreaterThan(0);
  });
});

describe('Activity route pending transactions', () => {
  it('loads pending entries alongside history and renders the Pending section and header count', async () => {
    mocks.pendingListMock.mockResolvedValue([
      pendingEntry({ txid: 'btc-pending', network: 'bitcoin', address: 'bc1qaccount' }),
      pendingEntry({
        txid: 'dd'.repeat(32),
        network: 'litecoin',
        kind: 'multisig',
        status: 'confirmed',
      }),
    ]);
    const { getByTestId, container } = render(ActivityPage);
    await flush();

    expect(mocks.pendingListMock).toHaveBeenCalledTimes(1);
    expect(mocks.historyMock).toHaveBeenCalledTimes(3);
    expect(getByTestId('activity-pending').textContent).toContain('2 tracked');
    expect(getByTestId('activity-pending-count').textContent).toContain('1 pending');
    expect(container.querySelectorAll('[data-testid="activity-pending-row"]')).toHaveLength(2);
    // History rows still render below the pending queue.
    expect(container.querySelectorAll('[data-testid="activity-row"]')).toHaveLength(4);
  });

  it('Refresh reconciles pending entries and history together, updating status chips and the count', async () => {
    mocks.pendingListMock
      .mockResolvedValueOnce([
        pendingEntry({ txid: 'btc-pending', network: 'bitcoin', address: 'bc1qaccount' }),
      ])
      .mockResolvedValueOnce([
        pendingEntry({
          txid: 'btc-pending',
          network: 'bitcoin',
          address: 'bc1qaccount',
          status: 'confirmed',
          last_checked: NOW,
        }),
      ]);
    const { container, getByRole, queryByTestId, getByTestId } = render(ActivityPage);
    await flush();
    expect(getByTestId('activity-pending-count').textContent).toContain('1 pending');
    expect(
      container.querySelector<HTMLElement>('[data-testid="activity-pending-row"]')?.dataset.status,
    ).toBe('pending');

    await fireEvent.click(getByRole('button', { name: /Refresh/ }));
    await flush();

    expect(mocks.pendingListMock).toHaveBeenCalledTimes(2);
    expect(mocks.historyMock).toHaveBeenCalledTimes(6);
    const row = container.querySelector<HTMLElement>('[data-testid="activity-pending-row"]');
    expect(row?.dataset.status).toBe('confirmed');
    expect(row?.textContent).toContain('Confirmed');
    // Confirmed entries are no longer counted as pending.
    expect(queryByTestId('activity-pending-count')).toBeNull();
  });

  it('Dismiss calls remove_pending_transaction, removes the row and shows the all-cleared state', async () => {
    mocks.pendingListMock.mockResolvedValue([pendingEntry({ txid: 'ee'.repeat(32) })]);
    const { container, getByRole, queryByTestId, getByTestId } = render(ActivityPage);
    await flush();

    await fireEvent.click(
      getByRole('button', { name: /Dismiss pending transaction/ }),
    );
    await flush();

    expect(mocks.pendingRemoveMock).toHaveBeenCalledTimes(1);
    expect(mocks.pendingRemoveMock).toHaveBeenCalledWith('ee'.repeat(32));
    expect(container.querySelectorAll('[data-testid="activity-pending-row"]')).toHaveLength(0);
    expect(queryByTestId('activity-pending')).toBeNull();
    expect(queryByTestId('activity-pending-count')).toBeNull();
    expect(getByTestId('activity-pending-cleared').textContent).toContain(
      'All tracked pending transactions have been dismissed.',
    );
  });

  it('Dismiss failure surfaces the mapped error copy and keeps the row', async () => {
    mocks.pendingListMock.mockResolvedValue([pendingEntry({ txid: 'ee'.repeat(32) })]);
    mocks.pendingRemoveMock.mockRejectedValue(
      new Error(`unknown pending transaction: ${'ee'.repeat(32)}`),
    );
    const { container, getByRole, getByTestId, queryByTestId } = render(ActivityPage);
    await flush();

    await fireEvent.click(
      getByRole('button', { name: /Dismiss pending transaction/ }),
    );
    await flush();

    expect(getByTestId('activity-pending-error').textContent).toContain(
      `Unknown pending transaction: ${'ee'.repeat(32)}`,
    );
    expect(container.querySelectorAll('[data-testid="activity-pending-row"]')).toHaveLength(1);
    expect(queryByTestId('activity-pending-cleared')).toBeNull();
  });

  it('maps a locked -32002 pending failure to unlock copy while history rows stay visible', async () => {
    mocks.pendingListMock.mockRejectedValue({ code: -32002, message: 'Authentication required' });
    const { container, getByTestId } = render(ActivityPage);
    await flush();

    expect(getByTestId('activity-pending-error').textContent).toContain(
      'Vault is locked — unlock to continue.',
    );
    expect(container.querySelectorAll('[data-testid="activity-row"]')).toHaveLength(4);
  });

  it('opens the TxInspector for a pending entry that matches a history row', async () => {
    mocks.pendingListMock.mockResolvedValue([
      pendingEntry({ txid: 'btc-pending', network: 'bitcoin', address: 'bc1qaccount' }),
    ]);
    const { container, queryByTestId } = render(ActivityPage);
    await flush();

    const open = container.querySelector<HTMLButtonElement>(
      '[data-testid="activity-pending-open"]',
    );
    expect(open).not.toBeNull();
    await fireEvent.click(open!);

    expect(activityInspector.item?.txid).toBe('btc-pending');
    expect(activityInspector.item?.network).toBe('bitcoin');
    expect(inspector.open).toBe(true);
    expect(queryByTestId('activity-pending-detail')).toBeNull();
  });
});
