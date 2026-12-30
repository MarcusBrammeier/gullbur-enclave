/**
 * Receive screen model — pure helpers shared by the route and tests.
 */
import type { Account } from '../types';
import { toBaseUnits } from '../utils';
import { chainFamily, type ChainId } from '../wallet/walletModel';

/** Segmented-control order from the design: btc, evm, ltc, xmr. */
export const RECEIVE_CHAIN_ORDER: readonly ChainId[] = ['btc', 'evm', 'ltc', 'xmr'];

export const ADDRESS_ERROR_TEXT = "Couldn't derive address.";

export type ReceiveState = 'ok' | 'loading' | 'error';

export interface ReceiveAddress {
  state: ReceiveState;
  address: string;
}

export interface ReceiveAccount {
  id: string;
  network: string;
  address: string;
  index?: number;
  watch_only?: boolean;
  hardware?: { kind: 'ledger'; path: string; pubkey: string } | null;
  multisig?: { m: number; n: number } | null;
  label?: string | null;
  balance?: Account['balance'];
}

/** First account whose network belongs to the chain family and has an address. */
export function addressForChain(
  accounts: readonly Pick<Account, 'network' | 'address'>[],
  chain: ChainId,
): string | null {
  const match = accounts.find(
    (account) =>
      chainFamily(account.network) === chain &&
      typeof account.address === 'string' &&
      account.address.trim() !== '',
  );
  return match ? match.address : null;
}

/** Next/previous chain in the segmented order, wrapping at both ends. */
export function adjacentChain(chain: ChainId, delta: -1 | 1): ChainId {
  const index = RECEIVE_CHAIN_ORDER.indexOf(chain);
  const next = (index + delta + RECEIVE_CHAIN_ORDER.length) % RECEIVE_CHAIN_ORDER.length;
  return RECEIVE_CHAIN_ORDER[next];
}

/**
 * Resolve the receive view state for a chain. While the vault store is not
 * ready the screen is loading (no address); once ready, the first matching
 * account's address is used — even offline, since no network is needed — and
 * a family with no address is the error state.
 */
export function deriveAddressState(
  accounts: readonly Pick<Account, 'network' | 'address'>[],
  chain: ChainId,
  storeReady: boolean,
): ReceiveAddress {
  if (!storeReady) return { state: 'loading', address: '' };
  const address = addressForChain(accounts, chain);
  if (address) return { state: 'ok', address };
  return { state: 'error', address: '' };
}

/** Every account on a chain family that has a usable address, in vault order. */
export function accountsForChain(
  accounts: readonly ReceiveAccount[],
  chain: ChainId,
): ReceiveAccount[] {
  return accounts.filter(
    (account) =>
      chainFamily(account.network) === chain &&
      typeof account.address === 'string' &&
      account.address.trim() !== '',
  );
}

/** Pick the account by id or address, falling back to the first on the chain. */
export function selectAccountForChain(
  accounts: readonly ReceiveAccount[],
  chain: ChainId,
  selected?: string | null,
): ReceiveAccount | null {
  const chainAccounts = accountsForChain(accounts, chain);
  if (chainAccounts.length === 0) return null;
  const wanted = (selected ?? '').trim();
  if (wanted) {
    const match = chainAccounts.find(
      (account) => account.id === wanted || account.address === wanted,
    );
    if (match) return match;
  }
  return chainAccounts[0] ?? null;
}

/** "bitcoin-testnet" → "Bitcoin Testnet"; "ethereum" → "Ethereum". */
export function networkDisplayName(network: string): string {
  if (!network) return '';
  return network
    .split(/[-_]/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}

// ── Payment URI builder (BIP-21 / EIP-681 / monero:) ───────────────────────

const URI_SCHEME: Record<ChainId, string> = {
  btc: 'bitcoin',
  ltc: 'litecoin',
  evm: 'ethereum',
  xmr: 'monero',
};

/** Clean a user-typed amount: strip spaces/commas/currency marks. */
export function normalizeRequestAmount(raw: string): string {
  if (raw.includes('-')) return '';
  const cleaned = raw.replace(/[\s,]/g, '').replace(/[^\d.]/g, '');
  if (!/^\d+(?:\.\d+)?$/.test(cleaned)) return '';
  const trimmed = cleaned.replace(/^0+(?=\d)/, '');
  return trimmed;
}

function positiveRequestAmount(raw: string): string {
  const text = normalizeRequestAmount(raw);
  if (!text) return '';
  const value = Number(text);
  if (!Number.isFinite(value) || value <= 0) return '';
  return text;
}

/**
 * Build a payment URI for the selected chain and optional amount.
 * Returns the bare address when there is no valid positive amount.
 *
 * - BIP-21:  bitcoin:<addr>?amount=<btc> · litecoin:<addr>?amount=<ltc>
 * - EIP-681: ethereum:<addr>?value=<wei>
 * - Monero:  monero:<addr>?tx_amount=<xmr>
 */
export function paymentUri(
  chain: ChainId,
  address: string,
  amount = '',
  _network?: string,
): string {
  const addr = address.trim();
  if (!addr) return '';
  const scheme = URI_SCHEME[chain];
  const request = positiveRequestAmount(amount);
  if (!request) return `${scheme}:${addr}`;
  if (chain === 'evm') {
    const wei = toBaseUnits(request, 18);
    if (!wei || wei === '0') return `${scheme}:${addr}`;
    return `${scheme}:${addr}?value=${wei}`;
  }
  if (chain === 'xmr') return `${scheme}:${addr}?tx_amount=${request}`;
  return `${scheme}:${addr}?amount=${request}`;
}

/** QR payload: the payment URI when a request amount is set, else the address. */
export function qrPayload(chain: ChainId, address: string, amount = '', network?: string): string {
  const request = positiveRequestAmount(amount);
  if (!request || !address.trim()) return address.trim();
  return paymentUri(chain, address, request, network);
}

/** Deterministic local HH:MM timestamp for the offline banner. */
export function formatUpdatedAt(date: Date): string {
  const hours = String(date.getHours()).padStart(2, '0');
  const minutes = String(date.getMinutes()).padStart(2, '0');
  return `${hours}:${minutes}`;
}
