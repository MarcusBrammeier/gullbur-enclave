import { describe, it, expect, beforeEach } from 'vitest';
import {
  EVM_NETWORKS,
  accountsForToken,
  evmAccounts,
  fromBaseUnits,
  isEvmNetwork,
  isValidEvmAddress,
  isValidTokenAddress,
  tokenKey,
  tokenNetworkLabel,
  tokenSendHref,
} from './tokenModel';
import { addToken, hasToken, removeToken, resetTokenStore, tokenStore } from './tokenStore.svelte';

const TOKEN = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const META = { name: 'USD Coin', symbol: 'USDC', decimals: 6, address: TOKEN };

describe('tokenModel helpers', () => {
  it('recognises the EVM networks and rejects non-EVM ones', () => {
    for (const id of ['ethereum', 'arbitrum', 'optimism', 'base', 'polygon', 'bnb', 'sepolia', 'base-sepolia']) {
      expect(isEvmNetwork(id)).toBe(true);
    }
    expect(EVM_NETWORKS).toHaveLength(8);
    expect(isEvmNetwork('bitcoin')).toBe(false);
    expect(isEvmNetwork('monero')).toBe(false);
  });

  it('validates 0x + 40 hex addresses', () => {
    expect(isValidTokenAddress(TOKEN)).toBe(true);
    expect(isValidEvmAddress('0x1111111111111111111111111111111111111111')).toBe(true);
    expect(isValidTokenAddress('0x1234')).toBe(false);
    expect(isValidTokenAddress('A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48')).toBe(false);
    expect(isValidEvmAddress('0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz')).toBe(false);
  });

  it('formats raw base units to a decimal string without floats', () => {
    expect(fromBaseUnits('42000000', 6)).toBe('42');
    expect(fromBaseUnits('1000000', 6)).toBe('1');
    expect(fromBaseUnits('123456789', 6)).toBe('123.456789');
    expect(fromBaseUnits('1', 18)).toBe('0.000000000000000001');
    expect(fromBaseUnits('0', 18)).toBe('0');
    expect(fromBaseUnits('1000', 0)).toBe('1000');
    expect(fromBaseUnits('not-a-number', 6)).toBe('0');
  });

  it('builds watch-list keys, EVM account filters and /send deep links', () => {
    const token = { network: 'ethereum', address: TOKEN };
    expect(tokenKey(token)).toBe(`ethereum:${TOKEN.toLowerCase()}`);
    expect(
      tokenKey({ network: 'sepolia', address: '0xABCDEFabcdefABCDEFabcdefABCDEFabcdefABCD' }),
    ).toBe('sepolia:0xabcdefabcdefabcdefabcdefabcdefabcdefabcd');

    const accounts = [
      { id: 'eth-0', network: 'ethereum', address: '0x1' },
      { id: 'btc-0', network: 'bitcoin', address: 'bc1q' },
      { id: 'sep-0', network: 'sepolia', address: '0x2' },
    ];
    expect(evmAccounts(accounts).map((a) => a.id)).toEqual(['eth-0', 'sep-0']);
    expect(accountsForToken(accounts, token).map((a) => a.id)).toEqual(['eth-0']);

    const href = tokenSendHref(token, '0x1111');
    const url = new URL(href, 'http://localhost');
    expect(url.pathname).toBe('/send');
    expect(url.searchParams.get('token')).toBe(TOKEN);
    expect(url.searchParams.get('chain')).toBe('ethereum');
    expect(url.searchParams.get('from')).toBe('0x1111');
    expect(tokenSendHref(token)).toBe(`/send?token=${encodeURIComponent(TOKEN)}&chain=ethereum`);
  });

  it('labels a network from the spec list with a raw-id fallback', () => {
    expect(tokenNetworkLabel('ethereum', [{ id: 'ethereum', name: 'Ethereum' }])).toBe('Ethereum');
    expect(tokenNetworkLabel('sepolia', [{ id: 'ethereum', name: 'Ethereum' }])).toBe('sepolia');
    expect(tokenNetworkLabel('base')).toBe('base');
  });
});

describe('tokenStore', () => {
  beforeEach(() => {
    resetTokenStore();
    localStorage.clear();
  });

  it('adds a token once, persists it and refuses duplicates', () => {
    const saved = addToken('ethereum', META);
    expect(saved).toMatchObject({ network: 'ethereum', symbol: 'USDC', decimals: 6 });
    expect(tokenStore.tokens).toHaveLength(1);
    expect(hasToken('ethereum', TOKEN.toLowerCase())).toBe(true);
    expect(addToken('ethereum', META)).toBeNull();
    expect(tokenStore.tokens).toHaveLength(1);
    const persisted = JSON.parse(localStorage.getItem('gullbur_tokens') ?? '[]');
    expect(persisted).toHaveLength(1);
    expect(persisted[0].symbol).toBe('USDC');
  });

  it('allows the same contract on a different network and removes by network+address', () => {
    addToken('ethereum', META);
    expect(addToken('sepolia', META)).not.toBeNull();
    expect(tokenStore.tokens).toHaveLength(2);
    removeToken('ethereum', TOKEN);
    expect(tokenStore.tokens).toHaveLength(1);
    expect(tokenStore.tokens[0].network).toBe('sepolia');
    expect(JSON.parse(localStorage.getItem('gullbur_tokens') ?? '[]')).toHaveLength(1);
  });
});
