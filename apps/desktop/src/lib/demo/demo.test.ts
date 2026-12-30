import { describe, it, expect } from 'vitest';

import { DEMO_BUILD } from './env';
import {
  vault,
  connect,
  refreshBalances,
  refreshNetworkBalance,
  validateAddress,
  estimateFee,
  sendTransaction,
  generateMnemonic,
} from './vault.demo.svelte';
import { demoTrustFact } from './trustDemo';
import { chainRowsFromVault } from '../wallet/walletModel';
import { addressForChain, RECEIVE_CHAIN_ORDER } from '../receive/receiveModel';
import { REHEARSAL_SEED_PHRASE } from '../onboarding/onboardingModel';

describe('demo build flag', () => {
  it('is false in the normal build/test path', () => {
    expect(DEMO_BUILD).toBe(false);
  });
});

describe('demo vault stub', () => {
  it('connects with one sample account per chain family', async () => {
    await connect();
    expect(vault.connected).toBe(true);
    expect(vault.initialized).toBe(true);
    expect(vault.networks.map((network) => network.id)).toEqual([
      'bitcoin',
      'ethereum',
      'litecoin',
      'monero',
    ]);

    const rows = chainRowsFromVault(vault.networks, vault.accounts, '14:02');
    expect(rows.map((row) => row.state)).toEqual(['ok', 'ok', 'ok', 'ok']);
    expect(rows.map((row) => row.balance)).toEqual(['0.345', '12.452', '42.1', '8.52']);

    for (const chain of RECEIVE_CHAIN_ORDER) {
      expect(addressForChain(vault.accounts, chain)).toBeTruthy();
    }
  });

  it('refreshes without a network and rejects signing/key generation', async () => {
    await connect();
    await refreshBalances();
    await refreshNetworkBalance('bitcoin');
    expect(vault.connected).toBe(true);

    expect(await validateAddress('bc1qexample', 'bitcoin')).toBe(true);
    const fees = await estimateFee('bitcoin', 'bc1qexample', '1');
    expect(fees.map((estimate) => estimate.level)).toEqual(['slow', 'medium', 'fast']);

    await expect(
      sendTransaction({
        from: 'bc1qexample',
        to: 'bc1qexample2',
        amount: '1',
        network: 'bitcoin',
        feeLevel: 'fast',
      }),
    ).rejects.toThrow(/demo build/i);
    await expect(generateMnemonic()).rejects.toThrow(/demo build/i);
  });
});

describe('demo labels + address book sample state', () => {
  it('round-trips in-memory labels and the sample address book', async () => {
    const demo = await import('./vault.demo.svelte');
    await demo.connect();
    expect(await demo.listLabels()).toEqual({});

    const saved = await demo.setAccountLabel('ethereum-0', '  Demo Savings  ');
    expect(saved).toEqual({ account_id: 'ethereum-0', label: 'Demo Savings' });
    expect(demo.vault.labels).toEqual({ 'ethereum-0': 'Demo Savings' });
    expect(await demo.refreshLabels()).toEqual({ 'ethereum-0': 'Demo Savings' });

    const entries = await demo.addressBookList();
    expect(entries.length).toBeGreaterThan(0);

    const added = await demo.addressBookAdd({
      network: 'sepolia',
      address: '0x' + '11'.repeat(20),
      name: '  Carol  ',
    });
    expect(added.name).toBe('Carol');
    expect(added.id).toMatch(/^[0-9a-f]{16}$/);
    expect((await demo.refreshAddressBook()).some((entry) => entry.id === added.id)).toBe(true);

    const removed = await demo.addressBookRemove(added.id);
    expect(removed).toEqual({ success: true, id: added.id });
    await expect(demo.addressBookRemove(added.id)).rejects.toThrow('unknown address book entry');
  });
});

describe('demo pending transactions sample state', () => {
  it('lists sample entries across every status/kind and dismisses one', async () => {
    const demo = await import('./vault.demo.svelte');
    await demo.connect();

    const entries = await demo.listPendingTransactions();
    expect(entries.length).toBeGreaterThanOrEqual(4);
    expect(new Set(entries.map((entry) => entry.status))).toEqual(
      new Set(['pending', 'confirmed', 'dropped']),
    );
    expect(new Set(entries.map((entry) => entry.kind))).toEqual(
      new Set(['native', 'token', 'multisig', 'replace']),
    );
    for (const entry of entries) {
      expect(typeof entry.txid).toBe('string');
      expect(typeof entry.created_at).toBe('number');
    }
    const pendingEntry = entries.find((entry) => entry.status === 'pending')!;
    expect(typeof pendingEntry.last_checked).toBe('number');
    expect(demo.vault.pendingTransactions).toEqual(entries);

    expect(await demo.removePendingTransaction(pendingEntry.txid)).toEqual({
      success: true,
      txid: pendingEntry.txid,
    });
    expect((await demo.refreshPendingTransactions()).some((e) => e.txid === pendingEntry.txid)).toBe(
      false,
    );
    await expect(demo.removePendingTransaction('')).rejects.toThrow('txid must be a non-empty string');
    await expect(demo.removePendingTransaction('ff'.repeat(32))).rejects.toThrow(
      'unknown pending transaction',
    );
  });
});

describe('demo Tor stub', () => {
  it('reports an honest unavailable status and refuses toggles', async () => {
    const demo = await import('./vault.demo.svelte');
    const status = await demo.getTorStatus();
    expect(status).toEqual({
      enabled: false,
      wired: false,
      proxy: null,
      daemon_running: false,
      last_error: 'Tor proxy is not available in the demo build.',
    });
    await expect(demo.setTorEnabled(true)).rejects.toThrow(/demo build/i);
  });
});

describe('demo trust fact', () => {
  it('is unverified with the Demo label and not_checked reason', () => {
    const fact = demoTrustFact();
    expect(fact.state).toBe('unverified');
    expect(fact.label).toBe('Demo');
    if (fact.state === 'unverified') {
      expect(fact.reason).toBe('not_checked');
      expect(fact.summary).toBe('Not verified');
    }
  });
});

describe('rehearsal fixture module', () => {
  it('still exposes the 24-word phrase in the normal build', () => {
    expect(REHEARSAL_SEED_PHRASE.split(' ')).toHaveLength(24);
  });
});

describe('demo fiat price sample state', () => {
  it('defaults off, hides prices and toggles on with deterministic sample prices', async () => {
    const demo = await import('./vault.demo.svelte');
    await demo.connect();
    await demo.setFiatEnabled(false);
    expect(await demo.getFiatSettings()).toEqual({ enabled: false, currency: 'usd' });
    const off = await demo.getFiatPrices();
    expect(off.enabled).toBe(false);
    expect(off.fetched_at).toBe(0);
    expect(off.prices).toEqual({});

    expect(await demo.setFiatEnabled(true)).toEqual({ enabled: true, currency: 'usd' });
    expect(demo.vault.fiatEnabled).toBe(true);
    const on = await demo.getFiatPrices();
    expect(on.enabled).toBe(true);
    expect(on.source).toBe('CoinGecko');
    expect(on.stale).toBe(false);
    expect(on.prices).toEqual({ btc_usd: 65000, ltc_usd: 80, eth_usd: 3200, xmr_usd: 160 });
    expect(demo.vault.fiatPrices).toEqual(on);

    await demo.setFiatEnabled(false);
    expect(demo.vault.fiatEnabled).toBe(false);
    expect(demo.vault.fiatPrices).toBeNull();
  });
});
