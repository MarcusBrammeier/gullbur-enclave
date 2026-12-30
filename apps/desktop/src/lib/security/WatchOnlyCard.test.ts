import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

const mocks = vi.hoisted(() => ({
  addWatchOnlyAccountMock: vi.fn(),
  mockVault: {
    networks: [
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: true },
      { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true, is_testnet: false },
    ],
    accounts: [] as unknown[],
  },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  addWatchOnlyAccount: mocks.addWatchOnlyAccountMock,
}));

import WatchOnlyCard from './WatchOnlyCard.svelte';
import { WATCH_ONLY_BADGE, WATCH_ONLY_EMPTY_TEXT } from './securityModel';

const ADDRESS = '0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B';

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  mocks.addWatchOnlyAccountMock.mockReset();
  mocks.mockVault.accounts = [];
});

afterEach(cleanup);

describe('WatchOnlyCard — add form, validation errors and badge list', () => {
  it('shows the empty state and the network options from vault.networks', () => {
    const { getByTestId, getByLabelText, getByRole } = render(WatchOnlyCard);

    expect(getByTestId('watch-only-empty').textContent).toBe(WATCH_ONLY_EMPTY_TEXT);
    const select = getByLabelText('Network') as HTMLSelectElement;
    expect(select.value).toBe('sepolia');
    expect(getByRole('option', { name: 'Sepolia' })).toBeInTheDocument();
    expect(getByRole('option', { name: 'Bitcoin' })).toBeInTheDocument();
  });

  it('submits network, address and optional label to vault.add_watch_only_account', async () => {
    mocks.addWatchOnlyAccountMock.mockResolvedValue({
      id: `watch-only:sepolia:${ADDRESS}`,
      network: 'sepolia',
      address: ADDRESS,
      label: 'Cold storage',
      index: 0,
      watch_only: true,
    });
    const { getByLabelText, getByTestId } = render(WatchOnlyCard);

    await fireEvent.input(getByLabelText('Address'), { target: { value: ` ${ADDRESS} ` } });
    await fireEvent.input(getByLabelText('Label (optional)'), { target: { value: 'Cold storage' } });
    await fireEvent.click(getByTestId('watch-only-add'));
    await flush();

    expect(mocks.addWatchOnlyAccountMock).toHaveBeenCalledTimes(1);
    expect(mocks.addWatchOnlyAccountMock).toHaveBeenCalledWith({
      network: 'sepolia',
      address: ADDRESS,
      label: 'Cold storage',
    });
    expect(getByTestId('watch-only-success').textContent).toContain('sepolia');
  });

  it('lists watch-only accounts with a Watch-only badge and ignores derived accounts', () => {
    mocks.mockVault.accounts = [
      {
        id: 'sepolia-0',
        network: 'sepolia',
        address: '0x9858EfFD232B4033E47d90003D41EC34EcaEda94',
        index: 0,
        balance: null,
      },
      {
        id: `watch-only:sepolia:${ADDRESS}`,
        network: 'sepolia',
        address: ADDRESS,
        label: 'Cold storage',
        index: 0,
        balance: null,
        watch_only: true,
      },
    ];
    const { getByTestId, getAllByTestId } = render(WatchOnlyCard);

    expect(getAllByTestId('watch-only-item')).toHaveLength(1);
    expect(getByTestId('watch-only-badge').textContent).toBe(WATCH_ONLY_BADGE);
    expect(getByTestId('watch-only-list').textContent).toContain(ADDRESS);
    expect(getByTestId('watch-only-list').textContent).toContain('Cold storage');
  });

  it('surfaces a validation error from the vault instead of pretending it worked', async () => {
    mocks.addWatchOnlyAccountMock.mockRejectedValue(
      new Error("address is not valid for network 'sepolia'"),
    );
    const { getByLabelText, getByTestId } = render(WatchOnlyCard);

    await fireEvent.input(getByLabelText('Address'), { target: { value: 'not-an-address' } });
    await fireEvent.click(getByTestId('watch-only-add'));
    await flush();

    expect(getByTestId('watch-only-error').textContent).toContain('not valid');
    expect(getByTestId('watch-only-empty')).toBeInTheDocument();
  });
});
