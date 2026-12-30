import { describe, it, expect, beforeEach, vi } from 'vitest';
import { MockIpcClient } from './MockIpcClient';

// Drive the real vault store against the dev-only MockIpcClient (IS_DEMO path).
(window as unknown as { __DEMO__?: boolean }).__DEMO__ = true;
const store = await import('./vault.svelte');

const BTC = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
const EVM = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const LTC = 'ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p';

type PendingBalance = { resolve: (value: unknown) => void; reject: (err: Error) => void };

async function waitForPending(list: PendingBalance[], count: number): Promise<void> {
  for (let i = 0; i < 50 && list.length < count; i += 1) {
    await Promise.resolve();
  }
}

beforeEach(() => {
  vi.restoreAllMocks();
  store.disconnect();
  localStorage.clear();
});

describe('vault store — refreshBalances merge safety', () => {
  it('preserves order and newly added accounts when a refresh is in flight', async () => {
    await store.connect();
    store.vault.accounts = [
      { id: 'btc-0', network: 'bitcoin', address: BTC, index: 0, balance: { confirmed: '0.1' } },
      { id: 'eth-0', network: 'ethereum', address: EVM, index: 0, balance: { confirmed: '1' } },
    ];

    const pending: PendingBalance[] = [];
    const spy = vi.spyOn(MockIpcClient.prototype, 'call').mockImplementation(
      (method: string) =>
        new Promise((resolve, reject) => {
          if (method === 'vault.get_balance') pending.push({ resolve, reject });
          else resolve({});
        }),
    );

    const refresh = store.refreshBalances();
    await waitForPending(pending, 2);
    expect(pending).toHaveLength(2);

    // A new account shows up mid-refresh (e.g. user clicked Add Account).
    store.vault.accounts = [
      ...store.vault.accounts,
      { id: 'ltc-0', network: 'litecoin', address: LTC, index: 0, balance: { confirmed: '5' } },
    ];

    // Resolve out of order to make sure results follow account identity, not response order.
    pending[1].resolve({ confirmed: '2', unit: 'ETH' });
    pending[0].resolve({ confirmed: '0.2', unit: 'BTC' });
    await refresh;

    expect(store.vault.accounts.map((account) => account.id)).toEqual(['btc-0', 'eth-0', 'ltc-0']);
    expect(store.vault.accounts[0].balance).toMatchObject({ confirmed: '0.2' });
    expect(store.vault.accounts[1].balance).toMatchObject({ confirmed: '2' });
    expect(store.vault.accounts[2].balance).toMatchObject({ confirmed: '5' });
    spy.mockRestore();
  });

  it('keeps the existing balance and position when one network read fails', async () => {
    await store.connect();
    store.vault.accounts = [
      { id: 'btc-0', network: 'bitcoin', address: BTC, index: 0, balance: { confirmed: '0.1' } },
      { id: 'eth-0', network: 'ethereum', address: EVM, index: 0, balance: { confirmed: '1' } },
      { id: 'ltc-0', network: 'litecoin', address: LTC, index: 0, balance: { confirmed: '5' } },
    ];

    const spy = vi.spyOn(MockIpcClient.prototype, 'call').mockImplementation(async (method, params) => {
      if (method !== 'vault.get_balance') return {};
      const network = (params as { network?: string }).network;
      if (network === 'ethereum') throw new Error('RPC down');
      return { confirmed: network === 'bitcoin' ? '0.2' : '6' };
    });

    await store.refreshBalances();

    expect(store.vault.accounts.map((account) => account.id)).toEqual(['btc-0', 'eth-0', 'ltc-0']);
    expect(store.vault.accounts[1].balance).toMatchObject({ confirmed: '1' });
    expect(store.vault.accounts[1].balanceError).toBe('RPC down');
    expect(store.vault.accounts[0].balance).toMatchObject({ confirmed: '0.2' });
    expect(store.vault.accounts[2].balance).toMatchObject({ confirmed: '6' });
    spy.mockRestore();
  });

  it('refreshNetworkBalance merges in place without reordering unrelated networks', async () => {
    await store.connect();
    store.vault.accounts = [
      { id: 'eth-0', network: 'ethereum', address: EVM, index: 0, balance: { confirmed: '1' } },
      { id: 'btc-0', network: 'bitcoin', address: BTC, index: 0, balance: { confirmed: '0.1' } },
    ];
    const spy = vi.spyOn(MockIpcClient.prototype, 'call').mockResolvedValue({ confirmed: '9' });

    await store.refreshNetworkBalance('bitcoin');

    expect(store.vault.accounts.map((account) => account.id)).toEqual(['eth-0', 'btc-0']);
    expect(store.vault.accounts[1].balance).toMatchObject({ confirmed: '9' });
    expect(store.vault.accounts[0].balance).toMatchObject({ confirmed: '1' });
    spy.mockRestore();
  });
});
