import { describe, it, expect, beforeEach, vi } from 'vitest';
import { MockIpcClient } from './MockIpcClient';

// Drive the real vault store against the dev-only MockIpcClient (IS_DEMO path).
(window as unknown as { __DEMO__?: boolean }).__DEMO__ = true;
const store = await import('./vault.svelte');

beforeEach(() => {
  vi.restoreAllMocks();
  store.disconnect();
  store.vault.fiatEnabled = false;
  store.vault.fiatPrices = null;
  localStorage.clear();
});

describe('vault store — opt-in fiat price wrappers', () => {
  it('defaults to disabled and never fetches prices while off', async () => {
    await store.connect();
    expect(await store.getFiatSettings()).toEqual({ enabled: false, currency: 'usd' });
    expect(store.vault.fiatEnabled).toBe(false);

    const prices = await store.getFiatPrices();
    expect(prices).toEqual({
      enabled: false,
      currency: 'usd',
      fetched_at: 0,
      source: '',
      stale: true,
      prices: {},
    });
    expect(store.vault.fiatPrices).toEqual(prices);
    // force must not bypass the opt-in gate in the mock either.
    const forced = await store.getFiatPrices(true);
    expect(forced.fetched_at).toBe(0);
    expect(forced.prices).toEqual({});
  });

  it('enables, mirrors state, fetches prices and supports force refresh', async () => {
    await store.connect();
    const on = await store.setFiatEnabled(true);
    expect(on).toEqual({ enabled: true, currency: 'usd' });
    expect(store.vault.fiatEnabled).toBe(true);
    expect(store.vault.fiatPrices).toBeNull();

    const prices = await store.getFiatPrices();
    expect(prices.enabled).toBe(true);
    expect(prices.source).toBe('CoinGecko');
    expect(prices.fetched_at).toBeGreaterThan(0);
    expect(prices.stale).toBe(false);
    expect(prices.prices).toEqual({
      btc_usd: 65000,
      ltc_usd: 80,
      eth_usd: 3200,
      xmr_usd: 160,
    });
    expect(store.vault.fiatPrices).toEqual(prices);

    const forced = await store.getFiatPrices(true);
    expect(forced.enabled).toBe(true);
    expect(forced.fetched_at).toBeGreaterThanOrEqual(prices.fetched_at);

    const off = await store.setFiatEnabled(false);
    expect(off).toEqual({ enabled: false, currency: 'usd' });
    expect(store.vault.fiatEnabled).toBe(false);
    expect(store.vault.fiatPrices).toBeNull();
  });

  it('setFiatEnabled sends the capability token when unlocked', async () => {
    await store.connect();
    store.setCapability('cap-token-123');
    const spy = vi.spyOn(MockIpcClient.prototype, 'call');
    try {
      await store.setFiatEnabled(true);
      const call = spy.mock.calls.find(([method]) => method === 'vault.set_fiat_enabled');
      expect(call).toBeDefined();
      expect(call?.[1]).toEqual({ enabled: true, __capability: 'cap-token-123' });
      // Price reads are Open: no capability token is attached.
      await store.getFiatPrices();
      const priceCall = spy.mock.calls.find(([method]) => method === 'vault.get_fiat_prices');
      expect(priceCall?.[1]).toEqual({});
    } finally {
      spy.mockRestore();
    }
  });

  it('setFiatEnabled surfaces -32002 errors on vault.error and rethrows', async () => {
    await store.connect();
    const spy = vi
      .spyOn(MockIpcClient.prototype, 'call')
      .mockRejectedValue(
        Object.assign(new Error('Authentication required'), { code: -32002 }),
      );
    try {
      await expect(store.setFiatEnabled(true)).rejects.toThrow('Authentication required');
      expect(store.vault.error).toContain('Authentication required');
      expect(store.vault.fiatEnabled).toBe(false);
    } finally {
      spy.mockRestore();
    }
  });

  it('rejects when disconnected', async () => {
    await expect(store.getFiatSettings()).rejects.toThrow('Not connected to vault');
    await expect(store.setFiatEnabled(true)).rejects.toThrow('Not connected to vault');
    await expect(store.getFiatPrices()).rejects.toThrow('Not connected to vault');
  });
});
