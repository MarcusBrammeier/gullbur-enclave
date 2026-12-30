/**
 * Local ERC-20 watch list, persisted in localStorage (`gullbur_tokens`).
 *
 * Each entry is the metadata read from the contract via
 * `vault.token_metadata`, plus the EVM network it lives on.
 */
import type { TokenMetadata } from '../types';
import type { SavedToken } from './tokenModel';

const STORAGE_KEY = 'gullbur_tokens';

function readStored(): SavedToken[] {
  if (typeof localStorage === 'undefined') return [];
  try {
    const parsed: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '[]');
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (entry): entry is SavedToken =>
        Boolean(entry) &&
        typeof entry === 'object' &&
        typeof (entry as SavedToken).network === 'string' &&
        typeof (entry as SavedToken).address === 'string' &&
        typeof (entry as SavedToken).name === 'string' &&
        typeof (entry as SavedToken).symbol === 'string' &&
        typeof (entry as SavedToken).decimals === 'number',
    );
  } catch {
    return [];
  }
}

export const tokenStore = $state({ tokens: readStored() as SavedToken[] });

function persist(): void {
  if (typeof localStorage === 'undefined') return;
  localStorage.setItem(STORAGE_KEY, JSON.stringify(tokenStore.tokens));
}

export function hasToken(network: string, address: string): boolean {
  const wanted = address.toLowerCase();
  return tokenStore.tokens.some(
    (token) => token.network === network && token.address.toLowerCase() === wanted,
  );
}

/**
 * Add a token to the watch list. Returns the stored entry, or `null` when the
 * same network+contract is already present.
 */
export function addToken(network: string, metadata: TokenMetadata): SavedToken | null {
  if (hasToken(network, metadata.address)) return null;
  const saved: SavedToken = {
    network,
    address: metadata.address,
    name: metadata.name,
    symbol: metadata.symbol,
    decimals: metadata.decimals,
  };
  tokenStore.tokens = [...tokenStore.tokens, saved];
  persist();
  return saved;
}

export function removeToken(network: string, address: string): void {
  const wanted = address.toLowerCase();
  tokenStore.tokens = tokenStore.tokens.filter(
    (token) => !(token.network === network && token.address.toLowerCase() === wanted),
  );
  persist();
}

/** Test helper: drop every added token from memory and localStorage. */
export function resetTokenStore(): void {
  tokenStore.tokens = [];
  if (typeof localStorage !== 'undefined') localStorage.removeItem(STORAGE_KEY);
}
