import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
  mockVault: {
    connected: true,
    initialized: true,
    networks: [
      { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, is_testnet: false },
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: true },
    ],
    accounts: [] as unknown[],
  },
  createAccountMock: vi.fn(),
  addWatchOnlyAccountMock: vi.fn(),
  validateAddressMock: vi.fn(),
  ledgerStatusMock: vi.fn(),
  ledgerImportEvmAccountMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  createAccount: mocks.createAccountMock,
  addWatchOnlyAccount: mocks.addWatchOnlyAccountMock,
  validateAddress: mocks.validateAddressMock,
  ledgerStatus: mocks.ledgerStatusMock,
  ledgerImportEvmAccount: mocks.ledgerImportEvmAccountMock,
}));

import WalletHome from './WalletHome.svelte';
import {
  chainGroupsFromVault,
  sampleChainGroups,
  sampleRecentActivity,
  type ChainGroup,
} from './walletModel';
import { clearToasts } from '../toasts.svelte';
import { viewport } from '../shell/viewport.svelte';

const gotoMock = vi.mocked(goto);

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  viewport.width = 1440;
  gotoMock.mockClear();
  clearToasts();
  mocks.mockVault.accounts = [];
});

afterEach(() => {
  cleanup();
  viewport.width = 1440;
});

function chainGroup(container: HTMLElement, chain: string): HTMLElement {
  const el = container.querySelector<HTMLElement>(
    `[data-testid="chain-group"][data-chain="${chain}"]`,
  );
  if (!el) throw new Error(`missing chain group ${chain}`);
  return el;
}

function accountRowEl(container: HTMLElement, id: string): HTMLElement {
  const el = container.querySelector<HTMLElement>(
    `[data-testid="account-row"][data-account-id="${id}"]`,
  );
  if (!el) throw new Error(`missing account row ${id}`);
  return el;
}

describe('WalletHome cold start', () => {
  it('shows skeletons while loading and never the offline or empty lie', () => {
    const { container, queryByTestId, queryByText, queryByRole } = render(WalletHome, {
      props: { groups: null, loading: true, offline: true, testnetOnly: true },
    });

    expect(queryByTestId('home-skeleton')).toBeInTheDocument();
    expect(container.querySelectorAll('[data-testid="chain-skeleton"]')).toHaveLength(4);
    expect(queryByTestId('home-empty')).toBeNull();
    expect(queryByTestId('home-summary')).toBeNull();
    expect(queryByText(/No funds yet/)).toBeNull();
    expect(queryByText(/Offline/)).toBeNull();
    expect(queryByRole('status')).toBeNull();
    expect(container.querySelectorAll('[data-testid="account-row"]')).toHaveLength(0);
  });

  it('transitions from skeleton to loaded rows when groups resolve', async () => {
    const { container, rerender, queryByTestId, getByTestId } = render(WalletHome, {
      props: { groups: null, loading: true },
    });
    expect(queryByTestId('home-skeleton')).toBeInTheDocument();

    await rerender({ groups: sampleChainGroups('14:02'), loading: false, lastUpdated: '14:02' });
    await flush();

    expect(queryByTestId('home-skeleton')).toBeNull();
    expect(getByTestId('chain-list')).toBeInTheDocument();
    expect(container.querySelectorAll('[data-testid="account-row"]').length).toBeGreaterThan(0);
  });
});

describe('WalletHome loaded dashboard', () => {
  it('renders the portfolio header, summary, testnet badge and updated time', () => {
    const { getByRole, getByTestId } = render(WalletHome, {
      props: {
        groups: sampleChainGroups('14:02'),
        lastUpdated: '14:02',
        testnetOnly: true,
      },
    });

    expect(getByRole('heading', { level: 1, name: 'Portfolio Overview' })).toBeInTheDocument();
    const summary = getByTestId('home-summary');
    expect(summary.textContent).toContain('4 Chains');
    expect(summary.textContent).toContain('7 Accounts');
    expect(summary.textContent).toContain('Testnet Only');
    expect(summary.textContent).toContain('Updated 14:02');
  });

  it('renders chains in btc, evm, ltc, xmr order with grouped account rows', () => {
    const { container, getByTestId } = render(WalletHome, {
      props: { groups: sampleChainGroups('14:02'), testnetOnly: true },
    });

    const groups = [...container.querySelectorAll<HTMLElement>('[data-testid="chain-group"]')];
    expect(groups.map((el) => el.dataset.chain)).toEqual(['btc', 'evm', 'ltc', 'xmr']);

    const btc = chainGroup(container, 'btc');
    expect(within(btc).getByText('Bitcoin')).toBeInTheDocument();
    expect(within(btc).getAllByTestId('account-row')).toHaveLength(2);
    expect(btc.textContent).toContain('0.42');
    expect(btc.textContent).toContain('BTC');
    expect(btc.querySelector('[data-testid="account-row"] svg.identicon')).not.toBeNull();
    expect(getByTestId('chain-list')).toBeInTheDocument();
  });

  it('renders account names resolved from the encrypted label map', () => {
    const networks = [
      { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, is_testnet: false },
    ];
    const accounts = [
      {
        id: 'bitcoin-0',
        network: 'bitcoin',
        address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
        index: 0,
        path: null,
        label: null,
        balance: { confirmed: '0.5', unit: 'BTC' },
      },
    ];
    const groups = chainGroupsFromVault(networks, accounts, '14:02', {
      'bitcoin-0': 'Encrypted savings',
    });
    const { container } = render(WalletHome, { props: { groups } });
    const row = accountRowEl(container, 'bitcoin-0');
    expect(row.textContent).toContain('Encrypted savings');
    expect(row.querySelector('.account-id')?.getAttribute('aria-label')).toBe(
      'Open Encrypted savings',
    );
  });

  it('renders account names, truncated addresses, badges and encoded detail links', async () => {
    const { container } = render(WalletHome, {
      props: { groups: sampleChainGroups('14:02') },
    });

    const cold = accountRowEl(container, 'bitcoin-0');
    expect(cold.textContent).toContain('Cold savings');
    expect(cold.textContent).toContain('bc1qar...5mdq');
    expect(cold.querySelector('a.account-id')?.getAttribute('href')).toBe('/account?id=bitcoin-0');

    const multisig = accountRowEl(container, 'bitcoin-1');
    expect(multisig.textContent).toContain('2-of-3 Multisig');
    expect(multisig.dataset.kind).toBe('multisig');
    expect(multisig.dataset.readonly).toBe('true');

    const hardware = accountRowEl(container, 'hw:ledger:0x9aF');
    expect(hardware.textContent).toContain('Hardware');
    expect(hardware.querySelector('a.account-id')?.getAttribute('href')).toBe(
      `/account?id=${encodeURIComponent('hw:ledger:0x9aF')}`,
    );

    const watch = accountRowEl(container, 'polygon-0');
    expect(watch.dataset.kind).toBe('watch-only');
    expect(watch.textContent).toContain('Watch-only');
  });

  it('hides Send for watch-only, hardware and multisig rows but keeps Receive', () => {
    const { container } = render(WalletHome, {
      props: { groups: sampleChainGroups('14:02') },
    });

    const derived = accountRowEl(container, 'bitcoin-0');
    const send = derived.querySelector<HTMLAnchorElement>('[data-action="send"]');
    expect(send?.getAttribute('href')).toBe('/send?chain=btc');
    expect(derived.querySelector('[data-action="receive"]')?.getAttribute('href')).toBe(
      '/receive?chain=btc',
    );

    for (const id of ['bitcoin-1', 'hw:ledger:0x9aF', 'polygon-0']) {
      const row = accountRowEl(container, id);
      expect(row.querySelector('[data-action="send"]')).toBeNull();
      expect(row.querySelector('[data-action="receive"]')).not.toBeNull();
      expect(row.getAttribute('title')).toBeTruthy();
    }

    expect(container.querySelectorAll('[data-action="send"]')).toHaveLength(4);
  });

  it('removes the risky s/r row keyboard shortcuts and row tabindex hacks', async () => {
    const { container } = render(WalletHome, {
      props: { groups: sampleChainGroups('14:02') },
    });
    const row = accountRowEl(container, 'bitcoin-0');
    expect(row.getAttribute('tabindex')).toBeNull();

    await fireEvent.keyDown(row, { key: 's' });
    await fireEvent.keyDown(row, { key: 'r' });
    expect(gotoMock).not.toHaveBeenCalled();
    expect(container.querySelector('[data-testid="chain-group"]')?.getAttribute('tabindex')).toBeNull();
  });

  it('shows the empty state with Add Account CTA when there are no accounts', () => {
    const empty = chainGroupsFromVault([], [], null);
    const { getByTestId, queryByTestId, getByText } = render(WalletHome, {
      props: { groups: empty, loading: false },
    });

    expect(getByTestId('home-empty')).toBeInTheDocument();
    expect(getByText('No accounts yet')).toBeInTheDocument();
    expect(queryByTestId('chain-list')).toBeNull();
    expect(getByTestId('empty-add-account')).toBeInTheDocument();
  });

  it('renders the testnet badge only when testnet_only is on and marks mainnet otherwise', async () => {
    const { getByTestId, rerender, queryByText } = render(WalletHome, {
      props: { groups: sampleChainGroups('14:02'), testnetOnly: true },
    });
    expect(getByTestId('home-summary').textContent).toContain('Testnet Only');

    await rerender({ groups: sampleChainGroups('14:02'), testnetOnly: false });
    expect(getByTestId('home-summary').textContent).toContain('Mainnet Enabled');
    expect(queryByText('Testnet Only')).toBeNull();
  });
});

describe('WalletHome states & actions', () => {
  it('shows the OfflineBanner only when offline after load', () => {
    const { getByRole } = render(WalletHome, {
      props: { groups: sampleChainGroups('14:02'), offline: true, lastUpdated: '14:02' },
    });
    expect(getByRole('status').textContent?.trim()).toBe(
      'Offline — balances may be stale. Last updated 14:02.',
    );
  });

  it('shows a global error callout with Retry wired to onrefresh', async () => {
    const onrefresh = vi.fn();
    const { getByTestId, getByRole } = render(WalletHome, {
      props: {
        groups: sampleChainGroups('14:02'),
        error: 'Something went wrong. Nothing was signed.',
        onrefresh,
      },
    });

    const box = getByTestId('home-error');
    expect(box.textContent).toContain('Something went wrong. Nothing was signed.');
    await fireEvent.click(within(box).getByRole('button', { name: 'Retry' }));
    expect(onrefresh).toHaveBeenCalledTimes(1);
    expect(getByRole('heading', { level: 1, name: 'Portfolio Overview' })).toBeInTheDocument();
  });

  it('renders a per-chain error with Retry while other chains stay usable', async () => {
    const onretry = vi.fn();
    const groups: ChainGroup[] = sampleChainGroups('14:02').map((group) =>
      group.chain === 'btc'
        ? { ...group, state: 'error' as const, balance: '0', error: 'IPC timeout' }
        : group,
    );
    const { container } = render(WalletHome, {
      props: { groups, onretry },
    });

    const btc = chainGroup(container, 'btc');
    expect(btc.textContent).toContain("Couldn't read balance");
    await fireEvent.click(within(btc).getByRole('button', { name: 'Retry' }));
    expect(onretry).toHaveBeenCalledWith('btc');

    const evm = chainGroup(container, 'evm');
    expect(evm.textContent).toContain('13.702');
    expect(within(evm).getByTestId('network-row-polygon').textContent).toContain('128.45');
    expect(evm.querySelectorAll('[data-testid="account-row"]').length).toBeGreaterThan(0);
  });

  it('shows Refresh busy state, blocks duplicate clicks, and calls onrefresh when idle', async () => {
    const onrefresh = vi.fn();
    const { getByTestId, rerender } = render(WalletHome, {
      props: { groups: sampleChainGroups('14:02'), busy: true, onrefresh },
    });
    const refresh = getByTestId('home-refresh').querySelector('button') as HTMLButtonElement;
    expect(refresh).toBeDisabled();
    expect(refresh).toHaveAttribute('aria-busy', 'true');
    await fireEvent.click(refresh);
    expect(onrefresh).not.toHaveBeenCalled();

    await rerender({ groups: sampleChainGroups('14:02'), busy: false, onrefresh });
    await fireEvent.click(refresh);
    expect(onrefresh).toHaveBeenCalledTimes(1);
  });

  it('opens the Add Account dialog and lists its three tabs', async () => {
    const { getByRole, queryByRole, getByText } = render(WalletHome, {
      props: { groups: sampleChainGroups('14:02') },
    });
    expect(queryByRole('dialog')).toBeNull();

    await fireEvent.click(getByText('Add Account'));
    await flush();

    const dialog = getByRole('dialog', { name: 'Add Account' });
    expect(dialog).toBeInTheDocument();
    expect(within(dialog).getByRole('radio', { name: 'Derive from Seed' })).toBeInTheDocument();
    expect(within(dialog).getByRole('radio', { name: 'Watch-Only' })).toBeInTheDocument();
    expect(within(dialog).getByRole('radio', { name: 'Ledger Hardware' })).toBeInTheDocument();
  });

  it('renders the recent activity preview with a View all link', () => {
    const { getByTestId, container } = render(WalletHome, {
      props: { groups: sampleChainGroups('14:02'), recent: sampleRecentActivity() },
    });

    const recent = getByTestId('recent-activity');
    expect(within(recent).getByText('Recent Activity')).toBeInTheDocument();
    expect(within(recent).getByTestId('recent-view-all').getAttribute('href')).toBe('/activity');
    expect(recent.querySelectorAll('[data-testid="activity-row"]')).toHaveLength(2);
    expect(recent.textContent).toContain('Received');
    expect(recent.textContent).toContain('Sent');
    expect(container).toBeInTheDocument();
  });

  it('shows recent-activity skeletons while loading and an empty note when none', async () => {
    const { getByTestId, rerender, queryByTestId } = render(WalletHome, {
      props: { groups: sampleChainGroups('14:02'), recent: [], recentLoading: true },
    });
    expect(getByTestId('recent-loading')).toBeInTheDocument();
    expect(queryByTestId('recent-list')).toBeNull();

    await rerender({ groups: sampleChainGroups('14:02'), recent: [], recentLoading: false });
    expect(getByTestId('recent-empty').textContent).toBe('No recent activity yet.');
    expect(queryByTestId('recent-loading')).toBeNull();
  });
});

describe('WalletHome opt-in fiat display', () => {
  const FIAT_NOW = 1_700_000_120;
  const FIAT = {
    enabled: true,
    currency: 'usd',
    fetched_at: 1_700_000_000,
    source: 'CoinGecko',
    stale: false,
    prices: { btc_usd: 65000, ltc_usd: 80, eth_usd: 3200, xmr_usd: 160 },
  };

  it('hides all fiat values when fiat display is disabled', () => {
    const { queryByTestId, container } = render(WalletHome, {
      props: {
        groups: sampleChainGroups('14:02'),
        fiat: { ...FIAT, enabled: false },
        fiatNow: FIAT_NOW,
      },
    });
    expect(queryByTestId('home-fiat-total')).toBeNull();
    expect(container.querySelectorAll('[data-testid="chain-fiat"]')).toHaveLength(0);
  });

  it('hides all fiat values when the snapshot has no usable prices', () => {
    const { queryByTestId, container } = render(WalletHome, {
      props: {
        groups: sampleChainGroups('14:02'),
        fiat: { ...FIAT, prices: {} },
        fiatNow: FIAT_NOW,
      },
    });
    expect(queryByTestId('home-fiat-total')).toBeNull();
    expect(container.querySelectorAll('[data-testid="chain-fiat"]')).toHaveLength(0);
  });

  it('shows the portfolio total with source + age and per-chain equivalents', () => {
    const { container, getByTestId } = render(WalletHome, {
      props: {
        groups: sampleChainGroups('14:02'),
        fiat: FIAT,
        fiatNow: FIAT_NOW,
      },
    });

    const total = getByTestId('home-fiat-total');
    expect(total.textContent).toContain('≈ $');
    expect(getByTestId('home-fiat-provenance').textContent).toContain('CoinGecko');
    expect(getByTestId('home-fiat-provenance').textContent).toContain('2 min ago');
    expect(total.textContent).not.toContain('Stale');

    const chains = [...container.querySelectorAll<HTMLElement>('[data-testid="chain-fiat"]')];
    expect(chains.length).toBeGreaterThan(0);
    expect(within(chainGroup(container, 'btc')).getByTestId('chain-fiat').textContent).toContain(
      '≈ $27,300.00',
    );
    expect(within(chainGroup(container, 'ltc')).getByTestId('chain-fiat').textContent).toContain(
      '≈ $',
    );
  });

  it('marks stale prices and still shows the cached values', () => {
    const { getByTestId, container } = render(WalletHome, {
      props: {
        groups: sampleChainGroups('14:02'),
        fiat: { ...FIAT, fetched_at: 1_700_000_000 - 600, stale: true },
        fiatNow: FIAT_NOW,
      },
    });
    const total = getByTestId('home-fiat-total');
    expect(total.textContent).toContain('≈ $');
    expect(total.textContent).toContain('Stale');
    expect(getByTestId('home-fiat-provenance').textContent).toContain('12 min ago');
    expect(container.querySelectorAll('[data-testid="chain-fiat"]').length).toBeGreaterThan(0);
  });
});
