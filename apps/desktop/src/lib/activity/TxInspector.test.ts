import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import type { Account, NetworkSpec, TxRecord } from '$lib/types';

const mocks = vi.hoisted(() => ({
  replaceMock: vi.fn(),
  mockVault: { networks: [] as unknown[] },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  replaceTransaction: mocks.replaceMock,
}));

import TxInspector from './TxInspector.svelte';
import { activityItemFromRecord, type ActivityItem } from './activityModel';

afterEach(() => {
  cleanup();
});

const originalClipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');

beforeEach(() => {
  mocks.replaceMock.mockReset();
});

afterEach(() => {
  if (originalClipboard) {
    Object.defineProperty(navigator, 'clipboard', originalClipboard);
  } else {
    delete (navigator as unknown as { clipboard?: unknown }).clipboard;
  }
});

const NETWORKS: NetworkSpec[] = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', decimals: 8, is_testnet: false },
  { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', decimals: 18, is_testnet: false },
];
const BTC_ACCOUNT: Account = {
  id: 'bitcoin-0',
  network: 'bitcoin',
  address: 'bc1qsourceaccount',
  index: 2,
  balance: null,
  label: 'Savings',
};

function record(overrides: Partial<TxRecord> = {}): TxRecord {
  return {
    txid: 'a'.repeat(64),
    from: 'bc1qsourceaccount',
    to: 'bc1qdestination0000000000000000000000000000',
    amount: '0.25',
    status: 'pending',
    timestamp: Math.floor(new Date(2026, 11, 29, 10, 30, 0).getTime() / 1000),
    blockHeight: null,
    ...overrides,
  };
}

function pendingBtcItem(overrides: Partial<TxRecord> = {}): ActivityItem {
  return activityItemFromRecord(record(overrides), BTC_ACCOUNT, NETWORKS);
}

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 8; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

describe('TxInspector details', () => {
  it('renders the full txid, network, direction, status, confirmations, height, fee and time', () => {
    const raw = record({
      txid: 'deadbeef'.repeat(8),
      status: 'confirmed',
      blockHeight: 4321,
    }) as TxRecord & { fee?: string; confirmations?: number };
    raw.fee = '1500';
    raw.confirmations = 6;
    const item = activityItemFromRecord(raw, BTC_ACCOUNT, NETWORKS);

    const { getByTestId } = render(TxInspector, { props: { item } });
    expect(getByTestId('inspector-txid').textContent).toBe(raw.txid);
    expect(getByTestId('inspector-network').textContent).toBe('Bitcoin');
    expect(getByTestId('inspector-direction').textContent).toBe('Sent');
    expect(getByTestId('inspector-status').textContent).toContain('Confirmed');
    expect(getByTestId('inspector-confirmations').textContent).toBe('6 confirmations');
    expect(getByTestId('inspector-block-height').textContent).toBe('4321');
    expect(getByTestId('inspector-fee').textContent).toBe('1500');
    expect(getByTestId('inspector-time').textContent).toContain('2026-12-29 10:30');
    expect(getByTestId('inspector-from').textContent?.replace(/\s+/g, '')).toContain('bc1qsourceaccount');
    expect(getByTestId('inspector-account').textContent).toBe('Savings');
    expect(getByTestId('inspector-amount').textContent).toContain('0.25');
    expect(getByTestId('inspector-amount').textContent).toContain('BTC');
  });

  it('omits fee when absent and shows dashes for pending height/confirmations', () => {
    const item = pendingBtcItem();
    const { getByTestId, queryByTestId } = render(TxInspector, { props: { item } });
    expect(queryByTestId('inspector-fee')).toBeNull();
    expect(getByTestId('inspector-block-height').textContent).toBe('—');
    expect(getByTestId('inspector-confirmations').textContent).toBe('—');
    expect(getByTestId('inspector-status').textContent).toContain('Pending');
  });

  it('copies the full txid via the CopyButton and announces it', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });
    const item = pendingBtcItem({ txid: 'f'.repeat(64) });
    const { getByTestId, getByRole, container } = render(TxInspector, { props: { item } });

    await fireEvent.click(getByRole('button', { name: 'Copy txid' }));
    await flush();
    expect(writeText).toHaveBeenCalledWith('f'.repeat(64));
    expect(container.textContent).toContain('Copied to clipboard');
    expect(getByTestId('inspector-copy-txid').textContent).toContain('Copied');
  });
});

describe('TxInspector contextual RBF', () => {
  it('shows Speed up only for eligible pending BTC/LTC outgoing transactions', () => {
    const pending = render(TxInspector, { props: { item: pendingBtcItem() } });
    expect(pending.getByTestId('inspector-speedup')).toBeInTheDocument();
    expect(pending.getByRole('button', { name: /Speed up \(RBF\)/ })).toBeInTheDocument();
    cleanup();

    const confirmed = render(TxInspector, {
      props: { item: pendingBtcItem({ status: 'confirmed' }) },
    });
    expect(confirmed.queryByTestId('inspector-speedup')).toBeNull();
    cleanup();

    const ethPending = activityItemFromRecord(
      record({ from: '0xsource', to: '0xdest' }),
      { id: 'ethereum-0', network: 'ethereum', address: '0xsource', index: 0, balance: null },
      NETWORKS,
    );
    const eth = render(TxInspector, { props: { item: ethPending } });
    expect(eth.queryByTestId('inspector-speedup')).toBeNull();
  });

  it('expands the SpeedUpPanel prefilled with the network, txid and source account', async () => {
    const item = pendingBtcItem({ txid: 'b'.repeat(64) });
    const { getByTestId, getByRole, queryByTestId } = render(TxInspector, { props: { item } });
    expect(queryByTestId('speedup-panel')).toBeNull();

    await fireEvent.click(getByRole('button', { name: /Speed up \(RBF\)/ }));
    await flush();

    expect(getByTestId('speedup-panel').dataset.mode).toBe('contextual');
    expect(getByTestId('speedup-context-network').textContent).toBe('Bitcoin');
    expect(getByTestId('speedup-context-account').textContent).toContain('bc1qsourceaccount');
    expect(getByTestId('speedup-rbf-note').textContent).toContain(
      'Only unconfirmed transactions that signal replace-by-fee (RBF) can be bumped',
    );
    expect(getByTestId('speedup-fee-rate')).toBeInTheDocument();
    expect(getByTestId('speedup-broadcast')).toBeInTheDocument();
    // Contextual mode fixes the network: no network select is shown.
    expect(queryByTestId('speedup-network')).toBeNull();
  });

  it('renders the SpeedUpPanel already open when opened from a row Speed up action', () => {
    const item = pendingBtcItem();
    const { getByTestId } = render(TxInspector, {
      props: { item, speedUpInitial: true },
    });
    expect(getByTestId('speedup-panel').dataset.mode).toBe('contextual');
  });
});
