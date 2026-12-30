import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
  tokenMetadataMock: vi.fn(),
  guardMainnetActionMock: vi.fn(),
  mockVault: {
    networks: [
      { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: false },
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: true },
      { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true, is_testnet: false },
    ],
    accounts: [] as Array<Record<string, unknown>>,
  },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  tokenMetadata: mocks.tokenMetadataMock,
}));

vi.mock('$lib/beta/betaGate.svelte', () => ({
  guardMainnetAction: mocks.guardMainnetActionMock,
}));

import TokensCard from './TokensCard.svelte';
import { addToken, resetTokenStore, tokenStore } from './tokenStore.svelte';

const gotoMock = vi.mocked(goto);
const TOKEN = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const ACCOUNT_A = '0x1111111111111111111111111111111111111111';
const META = { name: 'USD Coin', symbol: 'USDC', decimals: 6, address: TOKEN };

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 12; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  gotoMock.mockClear();
  mocks.tokenMetadataMock.mockReset();
  mocks.guardMainnetActionMock.mockReset();
  mocks.guardMainnetActionMock.mockResolvedValue(true);
  resetTokenStore();
  localStorage.clear();
  mocks.mockVault.accounts = [
    { id: 'ethereum-0', network: 'ethereum', address: ACCOUNT_A, index: 0 },
    { id: 'bitcoin-0', network: 'bitcoin', address: 'bc1qtest', index: 0 },
  ];
});

afterEach(cleanup);

describe('TokensCard (capabilities page)', () => {
  it('is a slim watch list — the inline send form is gone', () => {
    const { getByTestId, getByRole, queryByTestId, queryByRole, queryByLabelText, container } = render(TokensCard);
    expect(getByTestId('tokens-card')).toBeInTheDocument();
    expect(getByTestId('token-empty').textContent).toContain('No tokens added yet');
    expect(getByRole('button', { name: 'Add token' })).toBeInTheDocument();
    expect(getByRole('button', { name: 'Manage tokens' })).toBeInTheDocument();

    // Decision #10: no local send form, no recipient/amount fields, no hold-to-sign.
    expect(queryByTestId('send-token-form')).toBeNull();
    expect(queryByTestId('send-token-review')).toBeNull();
    expect(queryByLabelText('Recipient address')).toBeNull();
    expect(queryByRole('button', { name: /Hold to sign/ })).toBeNull();
    expect(container.textContent).not.toContain('Send token');
  });

  it('adds a token through the shared Add Token Dialog', async () => {
    mocks.tokenMetadataMock.mockResolvedValue(META);
    const { getByRole, getByLabelText, getByTestId } = render(TokensCard);
    await fireEvent.click(getByRole('button', { name: 'Add token' }));
    await flush();
    await fireEvent.input(getByLabelText('Token contract address'), { target: { value: TOKEN } });
    await fireEvent.click(getByRole('button', { name: 'Look up token' }));
    await flush();
    expect(getByTestId('token-add-preview').textContent).toContain('USDC');
    await fireEvent.click(getByRole('button', { name: 'Save token' }));
    await flush();

    expect(getByTestId('token-symbol').textContent).toBe('USDC');
    expect(getByTestId('token-item').textContent).toContain('USD Coin');
    expect(getByTestId('token-item').textContent).toContain('Ethereum');
    expect(JSON.parse(localStorage.getItem('gullbur_tokens') ?? '[]')).toHaveLength(1);
  });

  it('confirms before removing a token', async () => {
    addToken('ethereum', META);
    const { getByTestId, getByRole, queryByRole, getAllByTestId } = render(TokensCard);
    await flush();

    await fireEvent.click(within(getAllByTestId('token-item')[0]).getByRole('button', { name: 'Remove USDC' }));
    await flush();
    expect(getByRole('dialog')).toBeInTheDocument();
    expect(tokenStore.tokens).toHaveLength(1);

    await fireEvent.click(within(getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    await flush();
    expect(queryByRole('dialog')).toBeNull();
    expect(getByTestId('token-item')).toBeInTheDocument();

    await fireEvent.click(within(getAllByTestId('token-item')[0]).getByRole('button', { name: 'Remove USDC' }));
    await flush();
    await fireEvent.click(within(getByRole('dialog')).getByRole('button', { name: 'Remove token' }));
    await flush();
    expect(getByTestId('token-empty')).toBeInTheDocument();
    expect(tokenStore.tokens).toHaveLength(0);
  });

  it('links to the dedicated /tokens page', async () => {
    const { getByRole } = render(TokensCard);
    await fireEvent.click(getByRole('button', { name: 'Manage tokens' }));
    expect(gotoMock).toHaveBeenCalledWith('/tokens');
  });
});
