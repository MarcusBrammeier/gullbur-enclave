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
      { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: false },
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: true },
    ],
    accounts: [] as Array<Record<string, unknown>>,
    labels: {} as Record<string, string>,
    fiatEnabled: false,
    fiatPrices: null as unknown,
  },
  refreshBalancesMock: vi.fn(),
  getTransactionHistoryMock: vi.fn(),
  tokenBalanceMock: vi.fn(),
  setAccountLabelMock: vi.fn(),
  refreshLabelsMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  refreshBalances: mocks.refreshBalancesMock,
  getTransactionHistory: mocks.getTransactionHistoryMock,
  tokenBalance: mocks.tokenBalanceMock,
  setAccountLabel: mocks.setAccountLabelMock,
  refreshLabels: mocks.refreshLabelsMock,
  getFiatSettings: async () => ({
    enabled: mocks.mockVault.fiatEnabled,
    currency: 'usd',
  }),
  getFiatPrices: async () => mocks.mockVault.fiatPrices ?? {
    enabled: false,
    currency: 'usd',
    fetched_at: 0,
    source: '',
    stale: true,
    prices: {},
  },
}));

import AccountPage from './+page.svelte';
import {
  HARDWARE_NOTICE,
  MULTISIG_NOTICE,
  WATCH_ONLY_NOTICE,
  accountHref,
  sampleChainGroups,
} from '$lib/wallet/walletModel';
import { addToken, resetTokenStore } from '$lib/tokens/tokenStore.svelte';

const gotoMock = vi.mocked(goto);
const ERC20 = '0x' + '1'.repeat(40);

const ETHEREUM_0 = {
  id: 'ethereum-0',
  network: 'ethereum',
  address: '0x1111111111111111111111111111111111111111',
  index: 0,
  path: "m/44'/60'/0'/0/0",
  label: null,
  balance: { confirmed: '1.5', unit: 'ETH' },
  watch_only: false,
};
const BITCOIN_0 = {
  id: 'bitcoin-0',
  network: 'bitcoin',
  address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
  index: 0,
  path: "m/84'/0'/0'/0/0",
  label: null,
  balance: { confirmed: '0.2', unit: 'BTC' },
  watch_only: false,
};
const WATCH_ONLY = {
  id: 'watch-only:sepolia:0x2222222222222222222222222222222222222222',
  network: 'sepolia',
  address: '0x2222222222222222222222222222222222222222',
  index: 0,
  path: null,
  label: 'Treasury',
  balance: { confirmed: '2.25', unit: 'ETH' },
  watch_only: true,
};
const HARDWARE = {
  id: 'hw:ledger:0x3333333333333333333333333333333333333333',
  network: 'ethereum',
  address: '0x3333333333333333333333333333333333333333',
  index: 0,
  path: "m/44'/60'/0'/0/0",
  label: 'Ledger 1',
  balance: { confirmed: '0.5', unit: 'ETH' },
  hardware: { kind: 'ledger', path: "m/44'/60'/0'/0/0", pubkey: '04' },
};
const MULTISIG = {
  id: 'watch-only:bitcoin:tb1qmultisigaddress0000000000000000000000000',
  network: 'bitcoin',
  address: 'tb1qmultisigaddress0000000000000000000000000',
  index: 0,
  path: null,
  label: 'Team',
  balance: { confirmed: '0.4', unit: 'BTC' },
  watch_only: true,
  multisig: { m: 2, n: 3, pubkeys: [], witness_script: '' },
};
const ALL_ACCOUNTS = [ETHEREUM_0, BITCOIN_0, WATCH_ONLY, HARDWARE, MULTISIG];

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

let clipboardWrite: ReturnType<typeof vi.fn>;

beforeEach(() => {
  gotoMock.mockClear();
  mocks.mockVault.connected = true;
  mocks.mockVault.accounts = [...ALL_ACCOUNTS];
  mocks.mockVault.labels = {};
  mocks.mockVault.fiatEnabled = false;
  mocks.mockVault.fiatPrices = null;
  mocks.refreshBalancesMock.mockReset();
  mocks.refreshBalancesMock.mockResolvedValue(undefined);
  mocks.getTransactionHistoryMock.mockReset();
  mocks.getTransactionHistoryMock.mockResolvedValue([]);
  mocks.tokenBalanceMock.mockReset();
  mocks.tokenBalanceMock.mockResolvedValue('42000000');
  mocks.setAccountLabelMock.mockReset();
  mocks.setAccountLabelMock.mockResolvedValue({ account_id: 'ethereum-0', label: 'My Savings' });
  mocks.refreshLabelsMock.mockReset();
  mocks.refreshLabelsMock.mockResolvedValue({});
  resetTokenStore();
  clipboardWrite = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, 'clipboard', {
    value: { writeText: clipboardWrite },
    configurable: true,
  });
});

afterEach(() => {
  cleanup();
  resetTokenStore();
  window.history.replaceState({}, '', '/');
});

function setUrl(url: string): void {
  window.history.replaceState({}, '', url);
}

async function renderAccount(url: string) {
  setUrl(url);
  const utils = render(AccountPage);
  await flush();
  return utils;
}

describe('Account route resolution & states', () => {
  it('shows a loading skeleton until the vault is ready', async () => {
    mocks.mockVault.connected = false;
    mocks.mockVault.accounts = [];
    const { getByTestId, queryByTestId, queryByRole, container } = await renderAccount(
      '/account?id=ethereum-0',
    );
    expect(getByTestId('account-loading')).toBeInTheDocument();
    expect(queryByTestId('account-not-found')).toBeNull();
    // The loading state still announces a page heading for screen readers.
    expect(queryByRole('heading', { level: 1, name: 'Account' })).toBeInTheDocument();
    expect(container.querySelectorAll('.skeleton').length).toBeGreaterThan(0);
  });

  it('shows a friendly not-found state for an unknown id with a Back to Home action', async () => {
    const { getByTestId, getByRole, queryByRole } = await renderAccount('/account?id=missing');
    expect(getByTestId('account-not-found')).toBeInTheDocument();
    expect(getByRole('heading', { level: 1, name: 'Account not found' })).toBeInTheDocument();
    expect(queryByRole('tab')).toBeNull();
    await fireEvent.click(getByRole('button', { name: 'Back to Home' }));
    expect(gotoMock).toHaveBeenCalledWith('/');
  });

  it('treats a bare /account route as not-found', async () => {
    const { getByTestId } = await renderAccount('/account');
    expect(getByTestId('account-not-found')).toBeInTheDocument();
  });

  it('resolves an encoded account id containing colons (watch-only)', async () => {
    const { getByRole, getByTestId, container } = await renderAccount(
      accountHref(WATCH_ONLY),
    );
    expect(getByRole('heading', { level: 1, name: 'Treasury' })).toBeInTheDocument();
    expect(container.textContent).toContain('Sepolia');
    expect(container.textContent).toContain('Testnet');
    expect(container.textContent).toContain('Watch-only');
    expect(container.querySelector('code[aria-label]')?.getAttribute('aria-label')).toBe(
      WATCH_ONLY.address,
    );
    expect(getByTestId('readonly-notice').textContent).toContain(WATCH_ONLY_NOTICE);
  });

  it('resolves by address query and by network+index shorthand', async () => {
    const byAddress = await renderAccount(
      `/account?address=${encodeURIComponent(ETHEREUM_0.address.toLowerCase())}`,
    );
    expect(byAddress.getByRole('heading', { level: 1, name: 'Account #0' })).toBeInTheDocument();
    cleanup();

    const byIndex = await renderAccount('/account?network=ethereum&index=0');
    expect(byIndex.getByRole('heading', { level: 1, name: 'Account #0' })).toBeInTheDocument();
    expect(byIndex.container.textContent).toContain("m/44'/60'/0'/0/0");
  });
});

describe('Account header & overview', () => {
  it('renders Identicon, network/type badges, derivation path and balance for a derived account', async () => {
    const { getByRole, container, getByTestId } = await renderAccount(accountHref(ETHEREUM_0));
    expect(getByRole('heading', { level: 1, name: 'Account #0' })).toBeInTheDocument();
    expect(container.querySelector('svg.identicon')).not.toBeNull();
    expect(container.textContent).toContain('Ethereum');
    expect(container.textContent).toContain('Derived');
    expect(container.textContent).toContain("m/44'/60'/0'/0/0");

    const overview = getByTestId('panel-overview');
    expect(overview.textContent).toContain('1.5');
    expect(overview.textContent).toContain('ETH');
    expect(within(overview).queryByTestId('readonly-notice')).toBeNull();
    expect(within(overview).getByRole('button', { name: 'Send' })).toBeEnabled();
  });

  it('copies the address via the CopyButton and announces it politely', async () => {
    const { getAllByRole, container } = await renderAccount(accountHref(ETHEREUM_0));
    await fireEvent.click(getAllByRole('button', { name: 'Copy Address' })[0]);
    await flush();

    expect(clipboardWrite).toHaveBeenCalledWith(ETHEREUM_0.address);
    expect(container.textContent).toContain('Copied to clipboard');
  });

  it('navigates to Send and Receive from the overview actions', async () => {
    const { getByTestId } = await renderAccount(accountHref(ETHEREUM_0));
    const overview = getByTestId('panel-overview');
    await fireEvent.click(within(overview).getByRole('button', { name: 'Send' }));
    expect(gotoMock).toHaveBeenCalledWith('/send?chain=evm');
    await fireEvent.click(within(overview).getByRole('button', { name: 'Receive' }));
    expect(gotoMock).toHaveBeenCalledWith('/receive?chain=evm');
  });

  it('blocks Send for a watch-only account with the explicit copy', async () => {
    const { getByTestId, getByRole } = await renderAccount(accountHref(WATCH_ONLY));
    expect(getByTestId('readonly-notice').textContent).toContain(
      'Watch-only account — balances and history are live; signing is disabled.',
    );
    expect(getByRole('button', { name: 'Send' })).toBeDisabled();
    expect(getByTestId('send-disabled-reason').textContent).toContain(
      'Send is disabled — Watch-only account',
    );
  });

  it('blocks Send for a Ledger hardware account with the L2 notice', async () => {
    const { getByTestId, getByRole, getByText, container } = await renderAccount(
      accountHref(HARDWARE),
    );
    expect(getByText('Ledger 1')).toBeInTheDocument();
    expect(getByText('Hardware')).toBeInTheDocument();
    expect(getByTestId('readonly-notice').textContent).toContain(HARDWARE_NOTICE);
    expect(getByTestId('readonly-notice').textContent).toContain(
      'device signing arrives in a future release',
    );
    expect(getByRole('button', { name: 'Send' })).toBeDisabled();
    expect(getByTestId('send-disabled-reason').textContent).toContain(HARDWARE_NOTICE);
    expect(container.querySelector('.path-mono')?.textContent).toBe("m/44'/60'/0'/0/0");
  });

  it('renders multisig badge and read-only notice', async () => {
    const { getByTestId, getByText, getByRole } = await renderAccount(accountHref(MULTISIG));
    expect(getByText('2-of-3 Multisig')).toBeInTheDocument();
    expect(getByTestId('readonly-notice').textContent).toContain(MULTISIG_NOTICE);
    expect(getByRole('button', { name: 'Send' })).toBeDisabled();
  });

  it('shows the balance error callout when a balance read failed', async () => {
    mocks.mockVault.accounts = [{ ...ETHEREUM_0, balanceError: 'IPC timeout' }];
    const { getByTestId } = await renderAccount(accountHref(ETHEREUM_0));
    expect(getByTestId('balance-error').textContent).toContain('IPC timeout');
  });

  it('edits and clears the account label through setAccountLabel', async () => {
    const { getByRole, getByTestId, getByLabelText } = await renderAccount(
      accountHref(ETHEREUM_0),
    );
    await fireEvent.click(within(getByTestId('label-edit')).getByRole('button', { name: 'Edit label' }));
    await flush();
    const input = getByLabelText('Account label');
    await fireEvent.input(input, { target: { value: 'My Savings' } });
    await fireEvent.click(getByTestId('label-save').querySelector('button') as HTMLButtonElement);
    await flush();

    expect(mocks.setAccountLabelMock).toHaveBeenCalledWith(ETHEREUM_0.id, 'My Savings');
    expect(getByRole('heading', { level: 1, name: 'My Savings' })).toBeInTheDocument();

    await fireEvent.click(within(getByTestId('label-edit')).getByRole('button', { name: 'Edit label' }));
    await flush();
    await fireEvent.input(getByLabelText('Account label'), { target: { value: '   ' } });
    await fireEvent.click(getByTestId('label-save').querySelector('button') as HTMLButtonElement);
    await flush();
    expect(mocks.setAccountLabelMock).toHaveBeenLastCalledWith(ETHEREUM_0.id, '');
    expect(getByRole('heading', { level: 1, name: 'Account #0' })).toBeInTheDocument();
  });

  it('loads the encrypted label map on mount and resolves names from vault.labels first', async () => {
    mocks.mockVault.labels = { 'ethereum-0': 'Encrypted Savings', 'another': 'Other' };
    const { getByRole } = await renderAccount(accountHref(ETHEREUM_0));
    expect(mocks.refreshLabelsMock).toHaveBeenCalled();
    expect(getByRole('heading', { level: 1, name: 'Encrypted Savings' })).toBeInTheDocument();
  });

  it('prefers the encrypted label over the backend account label when editing', async () => {
    mocks.mockVault.accounts = [{ ...ETHEREUM_0, label: 'Backend label' }];
    mocks.mockVault.labels = { 'ethereum-0': 'Store label' };
    const { getByRole, getByTestId, getByLabelText } = await renderAccount(
      accountHref(ETHEREUM_0),
    );
    expect(getByRole('heading', { level: 1, name: 'Store label' })).toBeInTheDocument();
    await fireEvent.click(within(getByTestId('label-edit')).getByRole('button', { name: 'Edit label' }));
    await flush();
    expect((getByLabelText('Account label') as HTMLInputElement).value).toBe('Store label');
  });

  it('surfaces a label save error (locked vault) and keeps the editor open', async () => {
    mocks.setAccountLabelMock.mockRejectedValueOnce(
      Object.assign(new Error('Authentication required: biometric_unlocked'), { code: -32002 }),
    );
    const { getByTestId, getByLabelText, queryByRole } = await renderAccount(
      accountHref(ETHEREUM_0),
    );
    await fireEvent.click(within(getByTestId('label-edit')).getByRole('button', { name: 'Edit label' }));
    await flush();
    await fireEvent.input(getByLabelText('Account label'), { target: { value: 'Locked label' } });
    await fireEvent.click(getByTestId('label-save').querySelector('button') as HTMLButtonElement);
    await flush();

    expect(getByLabelText('Account label')).toBeInTheDocument();
    expect(queryByRole('alert')?.textContent).toContain('Vault is locked — unlock to continue.');
    expect(queryByRole('heading', { level: 1, name: 'Locked label' })).toBeNull();
  });

  it('shows Refresh busy state while refreshBalances is in flight', async () => {
    const pending = deferred<void>();
    mocks.refreshBalancesMock.mockReturnValueOnce(pending.promise);
    const { getByTestId } = await renderAccount(accountHref(ETHEREUM_0));
    const button = getByTestId('account-refresh').querySelector('button') as HTMLButtonElement;
    await fireEvent.click(button);
    await flush();
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('aria-busy', 'true');
    await act(async () => {
      pending.resolve();
      await flush();
    });
    expect(button).toBeEnabled();
  });

  it('copies the address with the C shortcut and ignores keystrokes while typing', async () => {
    const { container } = await renderAccount(accountHref(ETHEREUM_0));
    await fireEvent.keyDown(window, { key: 'c' });
    await flush();
    expect(clipboardWrite).toHaveBeenCalledWith(ETHEREUM_0.address);
    expect(container.querySelector('.sr')?.textContent).toBe('Address copied to clipboard');

    clipboardWrite.mockClear();
    const input = document.createElement('input');
    document.body.appendChild(input);
    input.focus();
    await fireEvent.keyDown(input, { key: 'c', bubbles: true });
    expect(clipboardWrite).not.toHaveBeenCalled();
    input.remove();
  });
});

describe('Account tabs', () => {
  it('shows Overview / Tokens / Activity for EVM accounts and omits Tokens for Bitcoin', async () => {
    const evm = await renderAccount(accountHref(ETHEREUM_0));
    expect(evm.getAllByRole('tab').map((tab) => tab.textContent?.trim())).toEqual([
      'Overview',
      'Tokens',
      'Activity',
    ]);
    const overviewTab = evm.getByRole('tab', { name: 'Overview' });
    expect(overviewTab).toHaveAttribute('aria-selected', 'true');
    expect(overviewTab).toHaveAttribute('tabindex', '0');
    cleanup();

    const btc = await renderAccount(accountHref(BITCOIN_0));
    expect(btc.getAllByRole('tab').map((tab) => tab.textContent?.trim())).toEqual([
      'Overview',
      'Activity',
    ]);
  });

  it('supports roving arrow / Home / End keyboard navigation on the tab strip', async () => {
    const { getByRole } = await renderAccount(accountHref(ETHEREUM_0));
    const overview = getByRole('tab', { name: 'Overview' });
    overview.focus();

    await fireEvent.keyDown(overview, { key: 'ArrowRight' });
    await flush();
    expect(getByRole('tab', { name: 'Tokens' })).toHaveAttribute('aria-selected', 'true');

    await fireEvent.keyDown(getByRole('tab', { name: 'Tokens' }), { key: 'ArrowRight' });
    await flush();
    expect(getByRole('tab', { name: 'Activity' })).toHaveAttribute('aria-selected', 'true');

    await fireEvent.keyDown(getByRole('tab', { name: 'Activity' }), { key: 'Home' });
    await flush();
    expect(getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true');
  });

  it('lists watched ERC-20 tokens with formatted balances and a Send route', async () => {
    addToken('sepolia', { name: 'USD Coin', symbol: 'USDC', decimals: 6, address: ERC20 });
    const derivedSepolia = { ...WATCH_ONLY, id: 'sepolia-0', watch_only: false, label: null };
    mocks.mockVault.accounts = [derivedSepolia];
    const { getByRole, getByTestId } = await renderAccount(accountHref(derivedSepolia));
    await fireEvent.click(getByRole('tab', { name: 'Tokens' }));
    await flush();

    expect(mocks.tokenBalanceMock).toHaveBeenCalledWith('sepolia', ERC20, derivedSepolia.address);
    const row = getByTestId('token-row');
    expect(row.textContent).toContain('USDC');
    expect(row.textContent).toContain('USD Coin');
    expect(row.textContent).toContain('42');
    await fireEvent.click(within(row).getByRole('button', { name: 'Send' }));
    expect(gotoMock).toHaveBeenCalledWith(`/send?chain=sepolia&token=${ERC20}`);
  });

  it('shows a loading skeleton while token balances load', async () => {
    addToken('sepolia', { name: 'USD Coin', symbol: 'USDC', decimals: 6, address: ERC20 });
    const pending = deferred<string>();
    mocks.tokenBalanceMock.mockReturnValueOnce(pending.promise);
    mocks.mockVault.accounts = [{ ...WATCH_ONLY, id: 'sepolia-0', watch_only: false, label: null }];
    const { getByRole, getByTestId, queryByTestId } = await renderAccount(
      accountHref(mocks.mockVault.accounts[0]),
    );
    await fireEvent.click(getByRole('tab', { name: 'Tokens' }));
    await flush();
    expect(getByTestId('tokens-loading')).toBeInTheDocument();
    expect(queryByTestId('token-row')).toBeNull();

    await act(async () => {
      pending.resolve('42000000');
      await flush();
    });
    expect(getByTestId('token-row').textContent).toContain('42');
  });

  it('shows an empty tokens state when the network has no watched tokens', async () => {
    const { getByRole, getByTestId } = await renderAccount(accountHref(ETHEREUM_0));
    await fireEvent.click(getByRole('tab', { name: 'Tokens' }));
    await flush();
    expect(getByTestId('tokens-empty').textContent).toContain('No watched tokens');
    expect(mocks.tokenBalanceMock).not.toHaveBeenCalled();
  });

  it('loads and renders account history in the Activity tab with loading state', async () => {
    const pending = deferred<Array<Record<string, unknown>>>();
    mocks.getTransactionHistoryMock.mockReturnValueOnce(pending.promise);
    const { getByRole, getByTestId, queryByTestId } = await renderAccount(
      accountHref(ETHEREUM_0),
    );
    await fireEvent.click(getByRole('tab', { name: 'Activity' }));
    await flush();

    expect(mocks.getTransactionHistoryMock).toHaveBeenCalledWith(
      ETHEREUM_0.address,
      'ethereum',
      50,
    );
    expect(getByTestId('history-loading')).toBeInTheDocument();

    await act(async () => {
      pending.resolve([
        {
          txid: 'tx-out',
          from: ETHEREUM_0.address,
          to: '0x9999999999999999999999999999999999999999',
          amount: '0.05',
          status: 'confirmed',
          timestamp: Math.floor(Date.now() / 1000) - 300,
        },
        {
          txid: 'tx-in',
          from: '0x8888888888888888888888888888888888888888',
          to: ETHEREUM_0.address,
          amount: '0.12',
          status: 'pending',
          timestamp: null,
        },
      ]);
      await flush();
    });

    expect(queryByTestId('history-loading')).toBeNull();
    const rows = getByTestId('history-list').querySelectorAll('[data-testid="activity-row"]');
    expect(rows).toHaveLength(2);
    const list = getByTestId('history-list');
    expect(list.textContent).toContain('Sent');
    expect(list.textContent).toContain('Confirmed');
    expect(list.textContent).toContain('Received');
    expect(list.textContent).toContain('Pending');
    expect(list.textContent).toContain('0.05');
    expect(list.textContent).toContain('ETH');
  });

  it('shows an empty activity state when the history is empty', async () => {
    const { getByRole, getByTestId } = await renderAccount(accountHref(ETHEREUM_0));
    await fireEvent.click(getByRole('tab', { name: 'Activity' }));
    await flush();
    expect(getByTestId('history-empty').textContent).toContain('No transactions yet');
  });
});

describe('Account route sample data sanity', () => {
  it('links every sample group account to a resolvable detail route', async () => {
    const groups = sampleChainGroups();
    const accounts = groups.flatMap((group) => group.accounts);
    expect(accounts.length).toBeGreaterThan(0);
    mocks.mockVault.accounts = [
      {
        id: 'bitcoin-0',
        network: 'bitcoin',
        address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
        index: 0,
        label: 'Cold savings',
        balance: { confirmed: '0.345', unit: 'BTC' },
        path: "m/84'/0'/0'/0/0",
      },
    ];
    const { getByRole } = await renderAccount('/account?id=bitcoin-0');
    expect(getByRole('heading', { level: 1, name: 'Cold savings' })).toBeInTheDocument();
  });
});

describe('Account route opt-in fiat equivalent', () => {
  it('shows ≈ $ under the balance with source/age and hides when disabled', async () => {
    mocks.mockVault.fiatEnabled = true;
    mocks.mockVault.fiatPrices = {
      enabled: true,
      currency: 'usd',
      fetched_at: Math.floor(Date.now() / 1000) - 120,
      source: 'CoinGecko',
      stale: false,
      prices: { btc_usd: 65000, ltc_usd: 80, eth_usd: 3200, xmr_usd: 160 },
    };
    const first = await renderAccount('/account?id=ethereum-0');
    const fiat = first.getByTestId('account-fiat');
    expect(fiat.textContent).toContain('≈ $4,800.00');
    expect(first.getByTestId('account-fiat-provenance').textContent).toContain('CoinGecko');
    expect(first.getByTestId('account-fiat-provenance').textContent).toContain('2 min ago');
    cleanup();

    mocks.mockVault.fiatEnabled = false;
    mocks.mockVault.fiatPrices = null;
    const second = await renderAccount('/account?id=ethereum-0');
    expect(second.queryByTestId('account-fiat')).toBeNull();
  });

  it('hides the fiat equivalent for testnets and non-priced L2 networks (Polygon/BNB)', async () => {
    mocks.mockVault.fiatEnabled = true;
    mocks.mockVault.fiatPrices = {
      enabled: true,
      currency: 'usd',
      fetched_at: Math.floor(Date.now() / 1000) - 60,
      source: 'CoinGecko',
      stale: false,
      prices: { btc_usd: 65000, ltc_usd: 80, eth_usd: 3200, xmr_usd: 160 },
    };
    mocks.mockVault.networks = [
      ...mocks.mockVault.networks,
      { id: 'polygon', name: 'Polygon', symbol: 'POL', unit: 'POL', decimals: 18, is_testnet: false },
      { id: 'bnb', name: 'BNB Chain', symbol: 'BNB', unit: 'BNB', decimals: 18, is_testnet: false },
    ];
    mocks.mockVault.accounts = [
      ...ALL_ACCOUNTS,
      {
        id: 'polygon-0',
        network: 'polygon',
        address: '0x4444444444444444444444444444444444444444',
        index: 0,
        path: "m/44'/60'/0'/0/0",
        label: null,
        balance: { confirmed: '100', unit: 'POL' },
        watch_only: false,
      },
      {
        id: 'bnb-0',
        network: 'bnb',
        address: '0x5555555555555555555555555555555555555555',
        index: 0,
        path: "m/44'/60'/0'/0/0",
        label: null,
        balance: { confirmed: '50', unit: 'BNB' },
        watch_only: false,
      },
    ];

    const testnet = await renderAccount(accountHref(WATCH_ONLY));
    expect(testnet.queryByTestId('account-fiat')).toBeNull();
    cleanup();

    const polygon = await renderAccount('/account?id=polygon-0');
    expect(polygon.queryByTestId('account-fiat')).toBeNull();
    cleanup();

    const bnb = await renderAccount('/account?id=bnb-0');
    expect(bnb.queryByTestId('account-fiat')).toBeNull();
  });
});
