/**
 * Pure helpers for the opt-in fiat price display.
 *
 * The backend (`vault.get_fiat_prices`) returns cached CoinGecko USD prices
 * with `fetched_at`, `source`, `stale` and `enabled`. Everything in the UI is
 * gated on `enabled === true` and a usable price: when fiat display is off or
 * the price is missing, callers get `null` and render nothing (no fake `$`).
 */
import type { FiatPriceQuote, FiatPricesResponse } from './types';

export const FIAT_TTL_SECONDS = 300;

export type FiatChain = 'btc' | 'evm' | 'ltc' | 'xmr';

const PRICE_KEYS: Record<FiatChain, keyof FiatPriceQuote> = {
  btc: 'btc_usd',
  evm: 'eth_usd',
  ltc: 'ltc_usd',
  xmr: 'xmr_usd',
};

function usablePrice(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : null;
}

/**
 * Map a vault network id to the canonical fiat price bucket used on Home.
 *
 * Only the four native mainnet networks have a real CoinGecko quote: testnets
 * and EVM L2s such as Polygon/BNB/Arbitrum/Base must never borrow `eth_usd`.
 * Unknown networks return null (hide the fiat line).
 */
export function canonicalFiatChain(
  network: string | null | undefined,
  isTestnet = false,
): FiatChain | null {
  if (isTestnet) return null;
  const id = (network ?? '').trim().toLowerCase();
  if (!id) return null;
  return CANONICAL_NETWORK_PRICE[id] ?? null;
}

/** USD price for a chain family, or null when unavailable/invalid. */
export function fiatPriceForChain(
  chain: FiatChain,
  prices: FiatPriceQuote | null | undefined,
): number | null {
  if (!prices) return null;
  return usablePrice(prices[PRICE_KEYS[chain]]);
}

/** True when fiat display is enabled and at least one usable price exists. */
export function hasUsableFiat(response: FiatPricesResponse | null | undefined): boolean {
  if (!response || response.enabled !== true) return false;
  const prices = response.prices ?? {};
  return (Object.keys(PRICE_KEYS) as FiatChain[]).some(
    (chain) => fiatPriceForChain(chain, prices) !== null,
  );
}

/**
 * Price lookup that honours the opt-in flag: returns null unless fiat display
 * is enabled in the response. Use this for rendering; `fiatPriceForChain` is
 * the raw lookup.
 */
export function enabledFiatPriceForChain(
  chain: FiatChain,
  response: FiatPricesResponse | null | undefined,
): number | null {
  if (!response || response.enabled !== true) return null;
  return fiatPriceForChain(chain, response.prices);
}

/** Format a fiat amount deterministically: `$1,234.56`, `-$12.30`. */
export function formatFiat(value: number, currency = 'usd'): string {
  if (!Number.isFinite(value)) return '';
  const sign = value < 0 ? '-' : '';
  const [whole, fraction] = Math.abs(value).toFixed(2).split('.');
  const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const prefix = currency.toLowerCase() === 'usd' ? '$' : `${currency.toUpperCase()} `;
  return `${sign}${prefix}${grouped}.${fraction}`;
}

/** Human relative age for a `fetched_at` unix timestamp (`2 min ago`). */
export function formatFiatAge(fetchedAt: number, nowSeconds: number): string {
  if (!Number.isFinite(fetchedAt) || fetchedAt <= 0) return '';
  const seconds = Math.max(0, Math.floor(nowSeconds - fetchedAt));
  if (seconds < 60) return 'just now';
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) {
    const hours = Math.floor(seconds / 3600);
    return `${hours} hr ago`;
  }
  const days = Math.floor(seconds / 86400);
  return `${days} ${days === 1 ? 'day' : 'days'} ago`;
}

/**
 * Provenance line: `CoinGecko · 2 min ago` (source falls back to "Price
 * source" only when a cached timestamp exists without a source label).
 * Returns an empty string when no timestamp is available.
 */
export function fiatProvenance(
  response: FiatPricesResponse | null | undefined,
  nowSeconds: number,
): string {
  if (!response || !Number.isFinite(response.fetched_at) || response.fetched_at <= 0) return '';
  const source = response.source?.trim() || 'Price source';
  return `${source} · ${formatFiatAge(response.fetched_at, nowSeconds)}`;
}

/** Deterministic UTC timestamp label for `fetched_at` (`2026-12-29 14:02:00 UTC`). */
export function formatFiatTimestamp(fetchedAt: number): string {
  if (!Number.isFinite(fetchedAt) || fetchedAt <= 0) return '';
  const iso = new Date(fetchedAt * 1000).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

/** True when the response is missing a fresh timestamp or marked stale. */
export function isFiatStale(
  response: FiatPricesResponse | null | undefined,
  nowSeconds: number,
): boolean {
  if (!response) return true;
  if (response.stale) return true;
  if (!Number.isFinite(response.fetched_at) || response.fetched_at <= 0) return true;
  return nowSeconds - response.fetched_at >= FIAT_TTL_SECONDS;
}

/**
 * Fiat value of a displayed chain balance: `null` when no positive price,
 * unparseable balance, or a zero balance (nothing to convert — hide it).
 */
export function fiatValueForBalance(
  balance: string,
  price: number | null | undefined,
): number | null {
  if (price === null || price === undefined || !Number.isFinite(price) || price <= 0) return null;
  const amount = Number(balance);
  if (!Number.isFinite(amount) || amount <= 0) return null;
  return amount * price;
}

export interface FiatTotalNetworkInput {
  network?: string;
  balance: string;
  state?: string;
  priceChain?: string | null;
  isTestnet?: boolean;
}

export interface FiatTotalInput {
  chain: string;
  balance: string;
  state?: string;
  /** Per-network breakdown; when present only mainnet canonical networks price. */
  networks?: readonly FiatTotalNetworkInput[];
}

const CANONICAL_NETWORK_PRICE: Record<string, FiatChain> = {
  bitcoin: 'btc',
  ethereum: 'evm',
  litecoin: 'ltc',
  monero: 'xmr',
};

function networkPriceChain(input: FiatTotalNetworkInput): FiatChain | null {
  if (input.isTestnet) return null;
  if (input.priceChain === null) return null;
  if (input.priceChain && input.priceChain in PRICE_KEYS) {
    return input.priceChain as FiatChain;
  }
  if (input.network && input.network in CANONICAL_NETWORK_PRICE) {
    return CANONICAL_NETWORK_PRICE[input.network] ?? null;
  }
  return null;
}

/**
 * Approximate portfolio total in fiat across chain groups. Groups without a
 * usable price or a parseable balance are skipped; `null` when nothing could
 * be priced (caller hides the total).
 *
 * When a group carries a per-network breakdown (walletModel `networks`), only
 * canonical mainnet networks are priced: Sepolia/testnets and L2s such as
 * POL/BNB never borrow `eth_usd`.
 */
export function fiatTotal(
  groups: readonly FiatTotalInput[],
  response: FiatPricesResponse | null | undefined,
): number | null {
  if (!response || response.enabled !== true) return null;
  let total = 0;
  let priced = false;
  for (const group of groups) {
    if (group.networks && group.networks.length > 0) {
      for (const entry of group.networks) {
        if (entry.state === 'error' || entry.state === 'loading') continue;
        const chain = networkPriceChain(entry);
        if (!chain) continue;
        const price = enabledFiatPriceForChain(chain, response);
        if (price === null) continue;
        const amount = Number(entry.balance);
        if (!Number.isFinite(amount)) continue;
        total += amount * price;
        priced = true;
      }
      continue;
    }
    if (group.state === 'error' || group.state === 'loading') continue;
    const chain = group.chain as FiatChain;
    if (!(chain in PRICE_KEYS)) continue;
    const price = enabledFiatPriceForChain(chain, response);
    if (price === null) continue;
    const amount = Number(group.balance);
    if (!Number.isFinite(amount)) continue;
    total += amount * price;
    priced = true;
  }
  return priced ? total : null;
}
