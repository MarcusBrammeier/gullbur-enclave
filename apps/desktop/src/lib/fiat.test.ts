import { describe, it, expect } from 'vitest';
import {
  canonicalFiatChain,
  enabledFiatPriceForChain,
  fiatPriceForChain,
  fiatProvenance,
  fiatTotal,
  fiatValueForBalance,
  formatFiat,
  formatFiatAge,
  formatFiatTimestamp,
  hasUsableFiat,
  isFiatStale,
} from './fiat';
import type { FiatPricesResponse } from './types';

const ENABLED: FiatPricesResponse = {
  enabled: true,
  currency: 'usd',
  fetched_at: 1_700_000_000,
  source: 'CoinGecko',
  stale: false,
  prices: { btc_usd: 65000, ltc_usd: 80, eth_usd: 3200, xmr_usd: 160 },
};

const DISABLED: FiatPricesResponse = { ...ENABLED, enabled: false };

describe('fiat helpers — price lookup and opt-in gate', () => {
  it('maps only canonical mainnet networks to a fiat bucket', () => {
    expect(canonicalFiatChain('bitcoin')).toBe('btc');
    expect(canonicalFiatChain('ethereum')).toBe('evm');
    expect(canonicalFiatChain('litecoin')).toBe('ltc');
    expect(canonicalFiatChain('monero')).toBe('xmr');
    expect(canonicalFiatChain('bitcoin', true)).toBeNull();
    expect(canonicalFiatChain('sepolia')).toBeNull();
    expect(canonicalFiatChain('polygon')).toBeNull();
    expect(canonicalFiatChain('bnb')).toBeNull();
    expect(canonicalFiatChain('')).toBeNull();
  });

  it('maps chain families to btc_usd/ltc_usd/eth_usd/xmr_usd', () => {
    expect(fiatPriceForChain('btc', ENABLED.prices)).toBe(65000);
    expect(fiatPriceForChain('ltc', ENABLED.prices)).toBe(80);
    expect(fiatPriceForChain('evm', ENABLED.prices)).toBe(3200);
    expect(fiatPriceForChain('xmr', ENABLED.prices)).toBe(160);
    expect(fiatPriceForChain('btc', {})).toBeNull();
    expect(fiatPriceForChain('evm', { eth_usd: 0 })).toBeNull();
    expect(fiatPriceForChain('evm', { eth_usd: Number.NaN })).toBeNull();
  });

  it('converts positive chain balances and hides zero/unknown', () => {
    expect(fiatValueForBalance('0.5', 65000)).toBe(32500);
    expect(fiatValueForBalance('0', 65000)).toBeNull();
    expect(fiatValueForBalance('abc', 65000)).toBeNull();
    expect(fiatValueForBalance('0.5', null)).toBeNull();
    expect(fiatValueForBalance('0.5', 0)).toBeNull();
  });

  it('never returns a price when fiat display is disabled', () => {
    expect(enabledFiatPriceForChain('btc', ENABLED)).toBe(65000);
    expect(enabledFiatPriceForChain('btc', DISABLED)).toBeNull();
    expect(enabledFiatPriceForChain('btc', null)).toBeNull();
    expect(hasUsableFiat(ENABLED)).toBe(true);
    expect(hasUsableFiat(DISABLED)).toBe(false);
    expect(hasUsableFiat(null)).toBe(false);
    expect(hasUsableFiat({ ...ENABLED, prices: {} })).toBe(false);
  });
});

describe('fiat helpers — formatting and provenance', () => {
  it('formats USD amounts deterministically', () => {
    expect(formatFiat(1234.5)).toBe('$1,234.50');
    expect(formatFiat(0)).toBe('$0.00');
    expect(formatFiat(-12.3)).toBe('-$12.30');
    expect(formatFiat(1000000)).toBe('$1,000,000.00');
    expect(formatFiat(12.3, 'eur')).toBe('EUR 12.30');
    expect(formatFiat(Number.NaN)).toBe('');
  });

  it('formats relative ages', () => {
    const now = 1_700_000_000;
    expect(formatFiatAge(now - 10, now)).toBe('just now');
    expect(formatFiatAge(now - 120, now)).toBe('2 min ago');
    expect(formatFiatAge(now - 3600, now)).toBe('1 hr ago');
    expect(formatFiatAge(now - 2 * 86400, now)).toBe('2 days ago');
    expect(formatFiatAge(0, now)).toBe('');
    expect(formatFiatAge(now - 5, now - 10)).toBe('just now');
    expect(formatFiatTimestamp(1_700_000_000)).toBe('2023-11-14 22:13:20 UTC');
    expect(formatFiatTimestamp(0)).toBe('');
  });

  it('builds source + age provenance and stale state', () => {
    const now = 1_700_000_120;
    expect(fiatProvenance(ENABLED, now)).toBe('CoinGecko · 2 min ago');
    expect(fiatProvenance({ ...ENABLED, source: '' }, now)).toBe('Price source · 2 min ago');
    expect(fiatProvenance({ ...ENABLED, fetched_at: 0 }, now)).toBe('');
    expect(fiatProvenance(null, now)).toBe('');
    expect(isFiatStale(ENABLED, now)).toBe(false);
    expect(isFiatStale(ENABLED, now + 180)).toBe(true);
    expect(isFiatStale({ ...ENABLED, stale: true }, now)).toBe(true);
    expect(isFiatStale({ ...ENABLED, fetched_at: 0 }, now)).toBe(true);
    expect(isFiatStale(null, now)).toBe(true);
  });
});

describe('fiat helpers — portfolio total', () => {
  const groups = [
    { chain: 'btc', balance: '0.5', state: 'ok' },
    { chain: 'evm', balance: '2', state: 'ok' },
    { chain: 'ltc', balance: '10', state: 'ok' },
    { chain: 'xmr', balance: '3', state: 'empty' },
  ];

  it('sums balance × price for priced chains', () => {
    const total = fiatTotal(groups, ENABLED);
    expect(total).toBeCloseTo(0.5 * 65000 + 2 * 3200 + 10 * 80 + 3 * 160, 6);
  });

  it('returns null when disabled or no chain can be priced', () => {
    expect(fiatTotal(groups, DISABLED)).toBeNull();
    expect(fiatTotal(groups, null)).toBeNull();
    expect(fiatTotal([{ chain: 'btc', balance: '1', state: 'ok' }], { ...ENABLED, prices: {} })).toBeNull();
    expect(
      fiatTotal(
        [
          { chain: 'btc', balance: '1', state: 'error' },
          { chain: 'evm', balance: 'nope', state: 'ok' },
        ],
        ENABLED,
      ),
    ).toBeNull();
  });

  it('prices only canonical mainnet networks when a per-network breakdown is present', () => {
    const total = fiatTotal(
      [
        {
          chain: 'evm',
          balance: '2',
          state: 'ok',
          networks: [
            { network: 'ethereum', balance: '2', state: 'ok', priceChain: 'evm', isTestnet: false },
            { network: 'polygon', balance: '100', state: 'ok', priceChain: null, isTestnet: false },
            { network: 'bnb', balance: '50', state: 'ok', priceChain: null, isTestnet: false },
            { network: 'sepolia', balance: '40', state: 'ok', priceChain: null, isTestnet: true },
          ],
        },
      ],
      { ...ENABLED, prices: { eth_usd: 3200 } },
    );
    expect(total).toBeCloseTo(2 * 3200, 6);
  });
});
