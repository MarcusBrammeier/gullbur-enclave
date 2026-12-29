import { describe, it, expect, beforeEach } from 'vitest';

// Drive the real vault store against the dev-only MockIpcClient (IS_DEMO path).
(window as unknown as { __DEMO__?: boolean }).__DEMO__ = true;
const store = await import('./vault.svelte');

const FROM = 'bc1qfrom';
const TOKEN = '0x' + '33'.repeat(20);

function pendingEntry(overrides: Record<string, unknown> = {}) {
  return {
    txid: 'keep-me',
    network: 'bitcoin',
    address: FROM,
    kind: 'native' as const,
    amount: '1000',
    created_at: 1700000000,
    status: 'pending' as const,
    last_checked: null,
    ...overrides,
  };
}

beforeEach(() => {
  store.disconnect();
  localStorage.clear();
});

describe('vault store — pending transaction wrappers', () => {
  it('sendTransaction/list/remove round-trips the PendingTxEntry shape and updates vault state', async () => {
    await store.connect();
    expect(await store.listPendingTransactions()).toEqual([]);
    expect(store.vault.pendingTransactions).toEqual([]);

    const sent = await store.sendTransaction({
      from: FROM,
      to: 'bc1qto',
      amount: '7000',
      network: 'bitcoin',
      feeLevel: 'medium',
    });

    const entries = await store.listPendingTransactions();
    expect(entries).toHaveLength(1);
    const entry = entries[0];
    expect(entry).toMatchObject({
      txid: sent.txid,
      network: 'bitcoin',
      address: FROM,
      kind: 'native',
      amount: '7000',
      status: 'pending',
    });
    expect(typeof entry.created_at).toBe('number');
    expect(entry.created_at).toBeGreaterThan(0);
    expect(typeof entry.last_checked).toBe('number');
    expect(store.vault.pendingTransactions).toEqual(entries);

    const removed = await store.removePendingTransaction(sent.txid);
    expect(removed).toEqual({ success: true, txid: sent.txid });
    expect(store.vault.pendingTransactions).toEqual([]);
    expect(await store.listPendingTransactions()).toEqual([]);

    store.disconnect();
    expect(store.vault.pendingTransactions).toEqual([]);
  });

  it('listPendingTransactions exposes token asset/amount metadata recorded by sendToken', async () => {
    await store.connect();
    const sent = await store.sendToken({
      network: 'ethereum',
      token: TOKEN,
      from: '0x' + '44'.repeat(20),
      to: '0x' + '55'.repeat(20),
      amount: '100',
    });

    const entries = await store.listPendingTransactions();
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      txid: sent.txid,
      network: 'ethereum',
      address: '0x' + '44'.repeat(20),
      kind: 'token',
      amount: '100',
      asset: TOKEN,
      status: 'pending',
    });
  });

  it('removePendingTransaction rejects unknown txids, surfaces the error and keeps state', async () => {
    await store.connect();
    const sent = await store.sendTransaction({
      from: FROM,
      to: 'bc1qto',
      amount: '1000',
      network: 'bitcoin',
      feeLevel: 'fast',
    });
    await store.listPendingTransactions();

    await expect(store.removePendingTransaction('de'.repeat(32))).rejects.toThrow(
      'unknown pending transaction',
    );
    expect(store.vault.error).toContain('unknown pending transaction');
    expect(store.vault.pendingTransactions.map((entry) => entry.txid)).toEqual([sent.txid]);
  });

  it('refreshPendingTransactions keeps the current list when the vault is disconnected', async () => {
    store.vault.pendingTransactions = [pendingEntry()];
    expect(await store.refreshPendingTransactions()).toHaveLength(1);
    expect(store.vault.pendingTransactions[0].txid).toBe('keep-me');
    await expect(store.listPendingTransactions()).rejects.toThrow('Not connected to vault');
  });
});
