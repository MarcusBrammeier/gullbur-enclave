import { describe, it, expect, beforeEach } from 'vitest';

// Drive the real vault store against the dev-only MockIpcClient (IS_DEMO path).
(window as unknown as { __DEMO__?: boolean }).__DEMO__ = true;
const store = await import('./vault.svelte');

const ETH_ADDRESS = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const SEPOLIA_A = '0x' + '11'.repeat(20);
const SEPOLIA_B = '0x' + '22'.repeat(20);

beforeEach(() => {
  store.disconnect();
  localStorage.clear();
});

describe('vault store — encrypted labels wrappers', () => {
  it('connect loads labels and setAccountLabel/listLabels round-trip trimmed values', async () => {
    await store.connect();
    expect(store.vault.connected).toBe(true);
    expect(store.vault.labels).toEqual({});

    const saved = await store.setAccountLabel('ethereum-0', '  Savings vault  ');
    expect(saved).toEqual({ account_id: 'ethereum-0', label: 'Savings vault' });
    expect(store.vault.labels).toEqual({ 'ethereum-0': 'Savings vault' });

    expect(await store.listLabels()).toEqual({ 'ethereum-0': 'Savings vault' });

    const cleared = await store.setAccountLabel('ethereum-0', '   ');
    expect(cleared).toEqual({ account_id: 'ethereum-0', label: '' });
    expect(store.vault.labels).toEqual({});
  });

  it('setAccountLabel rejects invalid input and surfaces the error on the store', async () => {
    await store.connect();
    await expect(store.setAccountLabel('ethereum-0', 'a'.repeat(65))).rejects.toThrow(
      'label must be at most 64 characters',
    );
    expect(store.vault.error).toContain('label must be at most 64 characters');
  });

  it('refreshLabels keeps the existing map when the vault is not connected', async () => {
    store.vault.labels = { keep: 'me' };
    expect(await store.refreshLabels()).toEqual({ keep: 'me' });
  });

  it('migrates legacy localStorage labels only after unlock and clears the key on success', async () => {
    localStorage.setItem(
      store.LEGACY_LABELS_KEY,
      JSON.stringify({
        [ETH_ADDRESS]: '  Legacy Savings  ',
        '0xunknown': 'Nobody',
        '0xempty': '   ',
      }),
    );

    await store.connect();
    // Connect alone is pre-unlock: protected label reads/writes fail, so
    // legacy data must remain untouched.
    expect(localStorage.getItem(store.LEGACY_LABELS_KEY)).not.toBeNull();
    expect(await store.migrateLegacyLabels()).toBe(0);
    expect(localStorage.getItem(store.LEGACY_LABELS_KEY)).not.toBeNull();

    // Post-unlock path: capability installed, then completeUnlock refreshes
    // protected status/labels and migrates legacy entries.
    store.setCapability('demo-capability-token');
    await store.completeUnlock();

    expect(store.vault.labels).toEqual({ 'ethereum-0': 'Legacy Savings' });
    expect(localStorage.getItem(store.LEGACY_LABELS_KEY)).toBeNull();
    expect(await store.listLabels()).toEqual({ 'ethereum-0': 'Legacy Savings' });
  });

  it('does nothing when no legacy labels exist', async () => {
    await store.connect();
    expect(store.vault.labels).toEqual({});
    expect(localStorage.getItem(store.LEGACY_LABELS_KEY)).toBeNull();
  });

  it('keeps legacy labels when the encrypted write fails', async () => {
    localStorage.setItem(
      store.LEGACY_LABELS_KEY,
      JSON.stringify({ [ETH_ADDRESS]: 'Legacy Savings' }),
    );
    await store.connect();
    store.setCapability('demo-capability-token');
    // A label longer than 64 characters fails backend validation after we
    // inject it directly into legacy storage; migration must keep the key.
    localStorage.setItem(
      store.LEGACY_LABELS_KEY,
      JSON.stringify({ [ETH_ADDRESS]: 'x'.repeat(120) }),
    );
    expect(await store.migrateLegacyLabels()).toBe(0);
    expect(localStorage.getItem(store.LEGACY_LABELS_KEY)).not.toBeNull();
  });
});

describe('vault store — encrypted address book wrappers', () => {
  it('addressBookAdd/list/remove match the backend shapes and keep vault.addressBook sorted', async () => {
    await store.connect();
    expect(await store.addressBookList()).toEqual([]);

    const bob = await store.addressBookAdd({ network: 'sepolia', address: SEPOLIA_B, name: '  Bob  ' });
    expect(bob).toMatchObject({ network: 'sepolia', address: SEPOLIA_B, name: 'Bob' });
    expect(bob.id).toMatch(/^[0-9a-f]{16}$/);
    expect(typeof bob.created_at).toBe('number');

    const alice = await store.addressBookAdd({ network: 'sepolia', address: SEPOLIA_A, name: 'Alice' });
    expect(store.vault.addressBook.map((entry) => entry.name)).toEqual(['Alice', 'Bob']);

    // Same (network, address) updates the name and keeps the id.
    const renamed = await store.addressBookAdd({
      network: 'sepolia',
      address: SEPOLIA_A,
      name: 'Alice Updated',
    });
    expect(renamed.id).toBe(alice.id);
    expect(store.vault.addressBook.map((entry) => entry.name)).toEqual(['Alice Updated', 'Bob']);

    expect(await store.refreshAddressBook()).toEqual(store.vault.addressBook);

    const removed = await store.addressBookRemove(bob.id);
    expect(removed).toEqual({ success: true, id: bob.id });
    expect(store.vault.addressBook.map((entry) => entry.name)).toEqual(['Alice Updated']);
    expect(await store.addressBookList()).toEqual([renamed]);
  });

  it('addressBookAdd/remove surface protected errors and leave state untouched', async () => {
    await store.connect();
    await expect(
      store.addressBookAdd({ network: 'sepolia', address: '0x1234', name: 'Bad' }),
    ).rejects.toThrow("address is not valid for network 'sepolia'");
    expect(store.vault.addressBook).toEqual([]);
    expect(store.vault.error).toContain('address is not valid');

    await expect(store.addressBookRemove('deadbeefdeadbeef')).rejects.toThrow(
      'unknown address book entry: deadbeefdeadbeef',
    );
    expect(store.vault.error).toContain('unknown address book entry');
  });

  it('refreshAddressBook keeps the current entries when disconnected', async () => {
    store.vault.addressBook = [
      { id: 'abc', network: 'sepolia', address: SEPOLIA_A, name: 'Keep', created_at: 1 },
    ];
    expect(await store.refreshAddressBook()).toHaveLength(1);
  });
});
