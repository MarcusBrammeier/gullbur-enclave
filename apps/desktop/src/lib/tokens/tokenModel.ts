/**
 * ERC-20 token UI model helpers (pure, testable).
 */
import type { TokenMetadata } from '../types';

/** EVM network ids the token surface applies to (mirrors plugin-evm). */
export const EVM_NETWORKS: readonly string[] = [
  'ethereum',
  'arbitrum',
  'optimism',
  'base',
  'polygon',
  'bnb',
  'sepolia',
  'base-sepolia',
];

export function isEvmNetwork(network: string): boolean {
  return EVM_NETWORKS.includes(network);
}

/** Accept only 0x + 40 hex digits (case-insensitive; checksum not required). */
export function isValidTokenAddress(address: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(address.trim());
}

/** Same rule for a recipient address. */
export function isValidEvmAddress(address: string): boolean {
  return isValidTokenAddress(address);
}

/**
 * Render a raw base-unit integer string as a human decimal string using the
 * token's decimals. Pure string/BigInt math — no floats.
 */
export function fromBaseUnits(raw: string, decimals: number): string {
  const text = raw.trim();
  if (!/^\d+$/.test(text)) return '0';
  const d = Math.max(0, Math.min(36, Math.floor(decimals || 0)));
  const value = BigInt(text);
  if (d === 0) return value.toString();
  const padded = value.toString().padStart(d + 1, '0');
  const whole = padded.slice(0, padded.length - d);
  const frac = padded.slice(padded.length - d).replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole;
}

/** A token added to the local watch list. */
export interface SavedToken extends TokenMetadata {
  network: string;
}

/** Stable watch-list key for a token (network + lowercased contract). */
export function tokenKey(token: Pick<SavedToken, 'network' | 'address'>): string {
  return `${token.network}:${token.address.toLowerCase()}`;
}

/** EVM accounts only — the token watch list is ERC-20 (EVM) scoped. */
export function evmAccounts<T extends { network: string }>(accounts: readonly T[]): T[] {
  return accounts.filter((account) => isEvmNetwork(account.network));
}

/** Accounts on the token's network (the ones whose balance we can read). */
export function accountsForToken<T extends { network: string }>(
  accounts: readonly T[],
  token: Pick<SavedToken, 'network'>,
): T[] {
  return accounts.filter((account) => account.network === token.network);
}

/**
 * Deep link into the unified Send flow (decision #10: all ERC-20 sends go
 * through /send, never a local form). `from` preselects the source account.
 */
export function tokenSendHref(
  token: Pick<SavedToken, 'network' | 'address'>,
  fromAddress = '',
): string {
  const params = new URLSearchParams();
  params.set('token', token.address);
  params.set('chain', token.network);
  const from = fromAddress.trim();
  if (from) params.set('from', from);
  return `/send?${params.toString()}`;
}

/** Human network label for badges; falls back to the raw network id. */
export function tokenNetworkLabel(
  network: string,
  networks: readonly { id: string; name?: string }[] = [],
): string {
  return networks.find((entry) => entry.id === network)?.name ?? network;
}
