import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
  tokenMetadataMock: vi.fn(),
  tokenBalanceMock: vi.fn(),
  guardMainnetActionMock: vi.fn(),
  mockVault: {
    connected: true,
    initialized: true,
    networks: [
      { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: false },
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: true },
      { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, is_testnet: false },
    ],
    accounts: [] as Array<Record<string, unknown>>,
  },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  tokenMetadata: mocks.tokenMetadataMock,
  tokenBalance: mocks.tokenBalanceMock,
}));

vi.mock('$lib/beta/betaGate.svelte', () => ({
  guardMainnetAction: mocks.guardMainnetActionMock,
}));

import TokensPage from './+page.svelte';
import { addToken, resetTokenStore, tokenStore } from '$lib/tokens/tokenStore.svelte';
import { tokenSendHref } from '$lib/tokens/tokenModel';

const gotoMock = vi.mocked(goto);
const TOKEN = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const ACCOUNT_A = '0x1111111111111111111111111111111111111111';
const ACCOUNT_B = '0x3333333333333333333333333333333333333333';
const META = { name: 'USD Coin', symbol: 'USDC', decimals: 6, address: TOKEN };
const ETH_A = { id: 'ethereum-0', network: 'ethereum', address: ACCOUNT_A, index: 0, label: null };
const ETH_B = { id: 'ethereum-1', network: 'ethereum', address: ACCOUNT_B, index: 1, label: 'Treasury' };
const BTC_0 = { id: 'bitcoin-0', network: 'bitcoin', address: 'bc1qtest', index: 0, label: null };

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 14; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  gotoMock.mockClear();
  resetTokenStore();
  localStorage.clear();
  mocks.tokenMetadataMock.mockReset();
  mocks.tokenBalanceMock.mockReset();
  mocks.guardMainnetActionMock.mockReset();
  mocks.guardMainnetActionMock.mockResolvedValue(true);
  mocks.mockVault.accounts = [ETH_A, ETH_B, BTC_0];
  mocks.tokenBalanceMock.mockImplementation(async (_network: string, _token: string, owner: string) =>
    owner === ACCOUNT_A ? '42000000' : '1000000',
  );
});

afterEach(cleanup);

describe('Tokens page — empty and no-account states', () => {
  it('shows the empty watch list with an Add token action and EVM-only network options', async () => {
    const { getByTestId, getByRole, queryByRole } = render(TokensPage);
    expect(getByTestId('tokens-page')).toBeInTheDocument();
    expect(getByTestId('token-empty').textContent).toContain('No tokens yet');

    await fireEvent.click(getByRole('button', { name: 'Add token' }));
    await flush();
    const select = getByRole('combobox', { name: 'Network' }) as HTMLSelectElement;
    expect(select.value).toBe('ethereum');
    expect(getByRole('option', { name: 'Ethereum' })).toBeInTheDocument();
    expect(getByRole('option', { name: 'Sepolia' })).toBeInTheDocument();
    expect(queryByRole('option', { name: 'Bitcoin' })).not.toBeInTheDocument();
  });

  it('shows the no-EVM-accounts state with a Home CTA and no token list', async () => {
    mocks.mockVault.accounts = [BTC_0];
    const { getByTestId, queryByTestId, getByRole, queryByRole } = render(TokensPage);
    await flush();
    expect(getByTestId('token-no-evm').textContent).toContain('No EVM accounts yet');
    expect(queryByTestId('token-empty')).toBeNull();
    expect(queryByTestId('token-list')).toBeNull();
    expect(queryByRole('button', { name: 'Add token' })).toBeNull();

    await fireEvent.click(getByRole('button', { name: 'Go to Home' }));
    expect(gotoMock).toHaveBeenCalledWith('/');
  });
});

describe('Tokens page — add token Dialog', () => {
  it('validates the contract address before any IPC call', async () => {
    const { getByRole, getByLabelText, getByTestId } = render(TokensPage);
    await fireEvent.click(getByRole('button', { name: 'Add token' }));
    await flush();
    await fireEvent.input(getByLabelText('Token contract address'), { target: { value: '0x1234' } });
    await fireEvent.click(getByRole('button', { name: 'Look up token' }));
    await flush();
    expect(getByTestId('token-add-error').textContent).toContain('token contract address');
    expect(mocks.tokenMetadataMock).not.toHaveBeenCalled();
  });

  it('reads metadata, previews name/symbol/decimals and saves the token', async () => {
    mocks.tokenMetadataMock.mockResolvedValue(META);
    const { getByRole, getByLabelText, getByTestId, getAllByTestId, queryByRole } = render(TokensPage);
    await fireEvent.click(getByRole('button', { name: 'Add token' }));
    await flush();
    await fireEvent.input(getByLabelText('Token contract address'), {
      target: { value: ` ${TOKEN} ` },
    });
    await fireEvent.click(getByRole('button', { name: 'Look up token' }));
    await flush();

    expect(mocks.tokenMetadataMock).toHaveBeenCalledWith('ethereum', TOKEN);
    const preview = getByTestId('token-add-preview');
    expect(preview.textContent).toContain('USD Coin');
    expect(preview.textContent).toContain('USDC');
    expect(preview.textContent).toContain('6');
    expect(tokenStore.tokens).toHaveLength(0);

    await fireEvent.click(getByRole('button', { name: 'Save token' }));
    await flush();

    expect(getByTestId('token-added-status').textContent).toContain('Added USD Coin (USDC)');
    expect(getByTestId('token-symbol').textContent).toBe('USDC');
    expect(getByTestId('token-network-badge').textContent).toContain('Ethereum');
    expect(getAllByTestId('token-balance-row')).toHaveLength(2);
    expect(JSON.parse(localStorage.getItem('gullbur_tokens') ?? '[]')).toHaveLength(1);
    expect(queryByRole('dialog')).toBeNull();
  });

  it('refuses a duplicate contract on the same network', async () => {
    addToken('ethereum', META);
    const { getByRole, getByLabelText, getByTestId } = render(TokensPage);
    await flush();
    await fireEvent.click(getByRole('button', { name: 'Add token' }));
    await flush();
    await fireEvent.input(getByLabelText('Token contract address'), { target: { value: TOKEN } });
    await fireEvent.click(getByRole('button', { name: 'Look up token' }));
    await flush();
    expect(getByTestId('token-add-error').textContent).toContain('already in your token list');
    expect(mocks.tokenMetadataMock).not.toHaveBeenCalled();
    expect(tokenStore.tokens).toHaveLength(1);
  });

  it('surfaces a metadata lookup failure without adding anything', async () => {
    mocks.tokenMetadataMock.mockRejectedValue(new Error('execution reverted: no contract'));
    const { getByRole, getByLabelText, getByTestId } = render(TokensPage);
    await fireEvent.click(getByRole('button', { name: 'Add token' }));
    await flush();
    await fireEvent.input(getByLabelText('Token contract address'), { target: { value: TOKEN } });
    await fireEvent.click(getByRole('button', { name: 'Look up token' }));
    await flush();
    expect(getByTestId('token-add-error').textContent).toContain('execution reverted');
    expect(tokenStore.tokens).toHaveLength(0);
  });

  it('clears the metadata preview when the selected network changes', async () => {
    mocks.tokenMetadataMock.mockResolvedValue(META);
    const { getByRole, getByLabelText, getByTestId, queryByTestId } = render(TokensPage);
    await fireEvent.click(getByRole('button', { name: 'Add token' }));
    await flush();
    const network = getByRole('combobox', { name: 'Network' }) as HTMLSelectElement;
    await fireEvent.input(getByLabelText('Token contract address'), { target: { value: TOKEN } });
    await fireEvent.click(getByRole('button', { name: 'Look up token' }));
    await flush();
    expect(getByTestId('token-add-preview')).toBeInTheDocument();

    await fireEvent.change(network, { target: { value: 'sepolia' } });
    await flush();

    expect(network.value).toBe('sepolia');
    expect(queryByTestId('token-add-preview')).toBeNull();
    expect(getByRole('button', { name: 'Save token' })).toBeDisabled();
    expect(tokenStore.tokens).toHaveLength(0);
  });

  it('pre-guards mainnet metadata lookups behind the beta warning', async () => {
    mocks.tokenMetadataMock.mockResolvedValue(META);
    mocks.guardMainnetActionMock.mockResolvedValueOnce(false);
    const { getByRole, getByLabelText, queryByTestId } = render(TokensPage);
    await fireEvent.click(getByRole('button', { name: 'Add token' }));
    await flush();
    await fireEvent.input(getByLabelText('Token contract address'), { target: { value: TOKEN } });
    await fireEvent.click(getByRole('button', { name: 'Look up token' }));
    await flush();

    expect(mocks.guardMainnetActionMock).toHaveBeenCalledWith('ethereum');
    expect(mocks.tokenMetadataMock).not.toHaveBeenCalled();
    expect(queryByTestId('token-add-preview')).toBeNull();

    await fireEvent.click(getByRole('button', { name: 'Look up token' }));
    await flush();
    expect(mocks.tokenMetadataMock).toHaveBeenCalledTimes(1);
  });
});

describe('Tokens page — balances, filter and Send', () => {
  it('groups balances per EVM account and formats raw units by decimals', async () => {
    addToken('ethereum', META);
    const { getAllByTestId, getByTestId } = render(TokensPage);
    await flush();
    expect(getAllByTestId('token-balance-row')).toHaveLength(2);
    const values = getAllByTestId('token-balance-value').map((el) => el.textContent?.trim());
    expect(values).toEqual(['42 USDC', '1 USDC']);
    expect(mocks.tokenBalanceMock).toHaveBeenCalledWith('ethereum', TOKEN, ACCOUNT_A);
    expect(mocks.tokenBalanceMock).toHaveBeenCalledWith('ethereum', TOKEN, ACCOUNT_B);
    expect(mocks.tokenBalanceMock).not.toHaveBeenCalledWith('ethereum', TOKEN, 'bc1qtest');
  });

  it('renders a skeleton while a balance is pending, then the value', async () => {
    addToken('ethereum', META);
    const resolvers: Array<(value: string) => void> = [];
    mocks.tokenBalanceMock.mockImplementation(
      () => new Promise<string>((resolve) => resolvers.push(resolve)),
    );
    const { getAllByTestId } = render(TokensPage);
    await flush();
    expect(getAllByTestId('token-balance-loading')).toHaveLength(2);
    for (const resolve of resolvers) resolve('5000000');
    await flush();
    expect(getAllByTestId('token-balance-value')).toHaveLength(2);
  });

  it('shows a per-account balance error without hiding the other rows', async () => {
    addToken('ethereum', META);
    mocks.tokenBalanceMock.mockImplementation(async (_n: string, _t: string, owner: string) => {
      if (owner === ACCOUNT_B) throw new Error('token_balance RPC failed');
      return '42000000';
    });
    const { getAllByTestId, getByTestId } = render(TokensPage);
    await flush();
    expect(getByTestId('token-balance-error').textContent).toContain('token_balance RPC failed');
    expect(getAllByTestId('token-balance-value')).toHaveLength(1);
  });

  it('refreshes balances when the refresh button is clicked', async () => {
    addToken('ethereum', META);
    const { getByRole, getAllByTestId } = render(TokensPage);
    await flush();
    expect(mocks.tokenBalanceMock).toHaveBeenCalledTimes(2);
    mocks.tokenBalanceMock.mockResolvedValue('99000000');
    await fireEvent.click(getByRole('button', { name: 'Refresh balances' }));
    await flush();
    expect(mocks.tokenBalanceMock).toHaveBeenCalledTimes(4);
    const values = getAllByTestId('token-balance-value').map((el) => el.textContent?.trim());
    expect(values).toEqual(['99 USDC', '99 USDC']);
  });

  it('filters the balances by account', async () => {
    addToken('ethereum', META);
    const { getByLabelText, getAllByTestId } = render(TokensPage);
    await flush();
    await fireEvent.change(getByLabelText('Account filter'), { target: { value: ETH_B.id } });
    await flush();
    expect(getAllByTestId('token-balance-row')).toHaveLength(1);
    expect(getAllByTestId('token-balance-row')[0].textContent).toContain('Treasury');
  });

  it('navigates to /send with token, chain and from query params', async () => {
    addToken('ethereum', META);
    const { getAllByTestId } = render(TokensPage);
    await flush();
    const row = getAllByTestId('token-balance-row')[0];
    await fireEvent.click(within(row).getByRole('button', { name: 'Send' }));
    expect(gotoMock).toHaveBeenCalledTimes(1);
    const href = gotoMock.mock.calls[0][0] as string;
    const url = new URL(href, 'http://localhost');
    expect(url.pathname).toBe('/send');
    expect(url.searchParams.get('token')).toBe(TOKEN);
    expect(url.searchParams.get('chain')).toBe('ethereum');
    expect(url.searchParams.get('from')).toBe(ACCOUNT_A);
    expect(tokenSendHref({ ...META, network: 'ethereum' }, ACCOUNT_A)).toBe(
      `/send?token=${encodeURIComponent(TOKEN)}&chain=ethereum&from=${encodeURIComponent(ACCOUNT_A)}`,
    );
  });

  it('queries only accounts on a token network and explains when the filter hides them', async () => {
    const SEP_ACCOUNT = '0x5555555555555555555555555555555555555555';
    const SEP_TOKEN = '0x' + '9'.repeat(40);
    mocks.mockVault.accounts = [
      ETH_A,
      ETH_B,
      { id: 'sepolia-0', network: 'sepolia', address: SEP_ACCOUNT, index: 0, label: 'Sepolia ops' },
      BTC_0,
    ];
    mocks.tokenBalanceMock.mockImplementation(async (network: string, _token: string, owner: string) => {
      if (network === 'sepolia') return '2000000';
      return owner === ACCOUNT_A ? '42000000' : '1000000';
    });
    addToken('sepolia', { ...META, name: 'Sepolia USD Coin', address: SEP_TOKEN });
    const { getAllByTestId, getByLabelText, getByTestId } = render(TokensPage);
    await flush();

    expect(getAllByTestId('token-item')).toHaveLength(1);
    expect(getByTestId('token-network-badge').textContent).toContain('Sepolia');
    expect(getAllByTestId('token-balance-row')).toHaveLength(1);
    expect(getAllByTestId('token-balance-value')[0].textContent?.trim()).toBe('2 USDC');
    expect(mocks.tokenBalanceMock).toHaveBeenCalledWith('sepolia', SEP_TOKEN, SEP_ACCOUNT);
    expect(mocks.tokenBalanceMock).not.toHaveBeenCalledWith('sepolia', SEP_TOKEN, ACCOUNT_A);

    await fireEvent.change(getByLabelText('Account filter'), { target: { value: ETH_B.id } });
    await flush();
    expect(getByTestId('token-no-accounts').textContent).toContain('No Sepolia accounts to check');
  });
});

describe('Tokens page — remove confirmation Dialog', () => {
  it('requires confirmation before removing a token and supports cancel', async () => {
    addToken('ethereum', META);
    const { getByTestId, getByRole, queryByTestId, queryByRole, getAllByTestId } = render(TokensPage);
    await flush();
    const item = getAllByTestId('token-item')[0];
    await fireEvent.click(within(item).getByRole('button', { name: 'Remove' }));
    await flush();
    expect(getByRole('dialog')).toBeInTheDocument();
    expect(getByTestId('token-remove-symbol').textContent).toBe('USDC');
    expect(queryByTestId('token-empty')).toBeNull();

    await fireEvent.click(within(getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    await flush();
    expect(queryByRole('dialog')).toBeNull();
    expect(getAllByTestId('token-item')).toHaveLength(1);
    expect(tokenStore.tokens).toHaveLength(1);

    await fireEvent.click(
      within(getAllByTestId('token-item')[0]).getByRole('button', { name: 'Remove' }),
    );
    await flush();
    await fireEvent.click(
      within(getByRole('dialog')).getByRole('button', { name: 'Remove token' }),
    );
    await flush();
    expect(queryByTestId('token-item')).toBeNull();
    expect(getByTestId('token-empty')).toBeInTheDocument();
    expect(tokenStore.tokens).toHaveLength(0);
    expect(JSON.parse(localStorage.getItem('gullbur_tokens') ?? '[]')).toEqual([]);
  });

  it('removing one token keeps the others in the watch list', async () => {
    const OTHER = '0x' + '7'.repeat(40);
    addToken('ethereum', META);
    addToken('ethereum', { ...META, name: 'Wrapped Ether', symbol: 'WETH', address: OTHER });
    const { getAllByTestId, getByTestId, getByRole } = render(TokensPage);
    await flush();
    expect(getAllByTestId('token-item')).toHaveLength(2);

    await fireEvent.click(
      within(getAllByTestId('token-item')[0]).getByRole('button', { name: 'Remove' }),
    );
    await flush();
    await fireEvent.click(
      within(getByRole('dialog')).getByRole('button', { name: 'Remove token' }),
    );
    await flush();
    expect(getAllByTestId('token-item')).toHaveLength(1);
    expect(getByTestId('token-symbol').textContent).toBe('WETH');
    expect(tokenStore.tokens.map((t) => t.symbol)).toEqual(['WETH']);
  });
});
