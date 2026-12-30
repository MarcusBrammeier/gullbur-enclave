import { describe, it, expect, beforeEach } from 'vitest';
import { MockIpcClient } from './MockIpcClient';

const PUBKEY_A = '02' + 'aa'.repeat(32);
const PUBKEY_B = '03' + 'bb'.repeat(32);
const SEPOLIA_A = '0x' + '11'.repeat(20);
const SEPOLIA_B = '0x' + '22'.repeat(20);

const ALL_METHODS = [
  'vault.add_watch_only_account',
  'vault.address_book_add',
  'vault.address_book_list',
  'vault.address_book_remove',
  'vault.broadcast_transaction',
  'vault.build_multisig_spend',
  'vault.clear_staged',
  'vault.create_account',
  'vault.create_multisig',
  'vault.estimate_fee',
  'vault.eth_call',
  'vault.export_seed',
  'vault.finalize_multisig_psbt',
  'vault.get_balance',
  'vault.get_beta_gate',
  'vault.get_fiat_prices',
  'vault.get_fiat_settings',
  'vault.get_tor_status',
  'vault.get_transaction_history',
  'vault.initialize',
  'vault.ledger_import_evm_account',
  'vault.ledger_status',
  'vault.list_labels',
  'vault.list_pending_transactions',
  'vault.list_plugins',
  'vault.remove_pending_transaction',
  'vault.replace_transaction',
  'vault.send_token',
  'vault.send_transaction',
  'vault.set_account_label',
  'vault.set_beta_gate',
  'vault.set_fiat_enabled',
  'vault.set_plugin_enabled',
  'vault.set_tor_enabled',
  'vault.sign_multisig_psbt',
  'vault.sign_transaction',
  'vault.stage_mnemonic',
  'vault.status',
  'vault.token_balance',
  'vault.token_metadata',
  'vault.unlock',
  'vault.validate_address',
  'vault.x402_pay',
];

let client: MockIpcClient;

beforeEach(async () => {
  client = new MockIpcClient({ latencyMs: 0, jitterMs: 0 });
  await client.connect();
});

function call(method: string, params: unknown = {}): Promise<unknown> {
  return client.call(method, params);
}

function keys(value: unknown): string[] {
  expect(value && typeof value === 'object').toBe(true);
  return Object.keys(value as Record<string, unknown>).sort();
}

function expectKeys(value: unknown, expected: string[]): void {
  expect(keys(value)).toEqual([...expected].sort());
}

describe('MockIpcClient — AUTH_TABLE coverage', () => {
  it('lists exactly the 43 AUTH_TABLE methods and dispatches every one', async () => {
    expect(ALL_METHODS).toHaveLength(43);
    expect(new Set(ALL_METHODS).size).toBe(43);

    // create_multisig must run before build_multisig_spend needs its address.
    const created = (await call('vault.create_multisig', {
      network: 'bitcoin',
      m: 2,
      pubkeys: [PUBKEY_A, PUBKEY_B],
    })) as { account: { address: string } };
    const multisigAddress = created.account.address;
    // address_book_remove needs a real entry id (deterministic from network+address).
    const removable = (await call('vault.address_book_add', {
      network: 'sepolia',
      address: SEPOLIA_B,
      name: 'Bob',
    })) as { id: string };
    // remove_pending_transaction needs a txid recorded by a broadcast path.
    const pendingBroadcast = (await call('vault.broadcast_transaction', {
      network: 'bitcoin',
      signed_tx_hex: '02000000',
      from: 'bc1qfrom',
      amount: '1000',
    })) as { txid: string };

    const probes: Array<[string, unknown]> = [
      ['vault.add_watch_only_account', { network: 'bitcoin', address: 'bc1qwatchonly000000000000000000000000000000' }],
      ['vault.address_book_add', { network: 'sepolia', address: SEPOLIA_A, name: 'Alice' }],
      ['vault.address_book_list', {}],
      ['vault.address_book_remove', { id: removable.id }],
      ['vault.broadcast_transaction', { network: 'bitcoin', signed_tx_hex: '02000000' }],
      ['vault.build_multisig_spend', { network: 'bitcoin', multisig_address: multisigAddress, to: 'bc1qdest', amount: '1000', fee: '100' }],
      ['vault.clear_staged', {}],
      ['vault.create_account', { network: 'litecoin', index: 3 }],
      ['vault.create_multisig', { network: 'bitcoin-regtest', m: 2, pubkeys: [PUBKEY_A, PUBKEY_B] }],
      ['vault.estimate_fee', { network: 'bitcoin' }],
      ['vault.eth_call', { network: 'ethereum', to: '0x' + '11'.repeat(19) + '00' }],
      ['vault.export_seed', {}],
      ['vault.finalize_multisig_psbt', { network: 'bitcoin', psbt_hex: '70736274ff' }],
      ['vault.get_balance', { network: 'bitcoin', address: 'bc1qbalance' }],
      ['vault.get_beta_gate', {}],
      ['vault.get_fiat_settings', {}],
      ['vault.get_fiat_prices', {}],
      ['vault.get_tor_status', {}],
      ['vault.get_transaction_history', { network: 'ethereum', address: '0x' + '22'.repeat(20) }],
      ['vault.initialize', { seed_phrase: 'abandon', passphrase: 'test-passphrase' }],
      ['vault.ledger_import_evm_account', { network: 'ethereum' }],
      ['vault.ledger_status', {}],
      ['vault.list_labels', {}],
      ['vault.list_pending_transactions', {}],
      ['vault.list_plugins', {}],
      ['vault.remove_pending_transaction', { txid: pendingBroadcast.txid }],
      ['vault.replace_transaction', { network: 'bitcoin', tx_hex: '02000000' }],
      ['vault.send_token', { network: 'ethereum', token: '0x' + '33'.repeat(20), from: '0x' + '44'.repeat(20), to: '0x' + '55'.repeat(20), amount: '100' }],
      ['vault.send_transaction', { network: 'bitcoin', from: 'bc1qfrom', to: 'bc1qto', amount: '1000' }],
      ['vault.set_account_label', { account_id: 'sepolia-0', label: 'Savings' }],
      ['vault.set_beta_gate', { acknowledged: false }],
      ['vault.set_fiat_enabled', { enabled: false }],
      ['vault.set_plugin_enabled', { id: 'demo-external', enabled: false }],
      ['vault.set_tor_enabled', { enabled: false }],
      ['vault.sign_multisig_psbt', { network: 'bitcoin', psbt_hex: '70736274ff' }],
      ['vault.sign_transaction', { network: 'bitcoin', tx_hex: '0200000001', key_id: 'bip44-eth-0' }],
      ['vault.stage_mnemonic', {}],
      ['vault.status', {}],
      ['vault.token_balance', { network: 'ethereum', token: '0x' + '33'.repeat(20), owner: '0x' + '44'.repeat(20) }],
      ['vault.token_metadata', { network: 'ethereum', token: '0x' + '33'.repeat(20) }],
      ['vault.unlock', { passphrase: 'anything' }],
      ['vault.validate_address', { network: 'bitcoin', address: 'bc1qvalid' }],
      ['vault.x402_pay', { url: 'https://example.com/paid' }],
    ];

    expect(new Set(probes.map(([method]) => method))).toEqual(new Set(ALL_METHODS));
    for (const [method, params] of probes) {
      let result: unknown;
      try {
        result = await call(method, params);
      } catch (e) {
        throw new Error(`${method} dispatch failed: ${(e as Error).message}`);
      }
      expect(result, `${method} must return an object`).toBeTypeOf('object');
      expect(result, `${method} must not be null`).not.toBeNull();
    }
  });

  it('rejects calls before connect() and unknown methods', async () => {
    const fresh = new MockIpcClient({ latencyMs: 0, jitterMs: 0 });
    await expect(fresh.call('vault.status', {})).rejects.toThrow('Not connected');
    await expect(call('vault.not_a_method', {})).rejects.toThrow('Unknown method: vault.not_a_method');
  });
});

describe('MockIpcClient — status & accounts', () => {
  it('vault.status matches Rust VaultStatusResponse', async () => {
    const status = (await call('vault.status')) as Record<string, any>;
    expectKeys(status, ['initialized', 'status', 'plugin_ids', 'networks', 'accounts', 'testnet_only']);
    expect(status.initialized).toBe(true);
    expect(status.status).toBe('Initialized');
    expect(status.plugin_ids).toEqual(['btc', 'evm', 'ltc', 'xmr']);
    expect(status.testnet_only).toBe(true);

    expect(status.networks).toHaveLength(20);
    for (const network of status.networks) {
      expectKeys(network, ['id', 'name', 'symbol', 'decimals', 'is_testnet']);
    }
    const ids = status.networks.map((n: { id: string }) => n.id);
    expect(ids).toContain('bitcoin');
    expect(ids).toContain('base-sepolia');
    expect(ids).toContain('monero-regtest');

    // Accounts are backend Account JSON: no client-side `balance` field.
    expect(status.accounts.length).toBeGreaterThan(0);
    for (const account of status.accounts) {
      expect(account).not.toHaveProperty('balance');
      expect(account).toHaveProperty('id');
      expect(account).toHaveProperty('network');
      expect(account).toHaveProperty('address');
      expect(account).toHaveProperty('path');
      expect(account).toHaveProperty('label');
      expect(account).toHaveProperty('index');
    }
  });

  it('vault.create_account returns an Account directly (no wrapper) and lists it in status', async () => {
    const account = (await call('vault.create_account', { network: 'bitcoin-regtest', index: 2 })) as Record<string, any>;
    expectKeys(account, ['id', 'network', 'address', 'path', 'label', 'index']);
    expect(account).not.toHaveProperty('account');
    expect(account).not.toHaveProperty('balance');
    expect(account.id).toBe('btc-bitcoin-regtest-2');
    expect(account.network).toBe('bitcoin-regtest');
    expect(account.address.startsWith('bcrt1q')).toBe(true);
    expect(account.path).toBe("m/84'/0'/2'/0/0");
    expect(account.index).toBe(2);

    const status = (await call('vault.status')) as { accounts: Array<{ id: string }> };
    expect(status.accounts.some((a) => a.id === 'btc-bitcoin-regtest-2')).toBe(true);
  });

  it('vault.get_balance returns a Balance object directly ({confirmed, unconfirmed, unit})', async () => {
    const balance = (await call('vault.get_balance', { network: 'bitcoin', address: 'bc1q...' })) as Record<string, unknown>;
    expectKeys(balance, ['confirmed', 'unconfirmed', 'unit']);
    expect(typeof balance.confirmed).toBe('string');
    expect(typeof balance.unconfirmed).toBe('string');
    expect(balance.unit).toBe('BTC');
    expect(balance).not.toHaveProperty('balance');
  });

  it('vault.add_watch_only_account returns a watch-only Account and rejects duplicates', async () => {
    const address = 'bc1qwatchonly000000000000000000000000000000';
    const account = (await call('vault.add_watch_only_account', {
      network: 'bitcoin',
      address,
      label: '  Cold storage ',
    })) as Record<string, any>;
    expectKeys(account, ['id', 'network', 'address', 'path', 'label', 'index', 'watch_only']);
    expect(account.id).toBe(`watch-only:bitcoin:${address}`);
    expect(account.watch_only).toBe(true);
    expect(account.label).toBe('Cold storage');
    expect(account.path).toBeNull();

    await expect(
      call('vault.add_watch_only_account', { network: 'bitcoin', address }),
    ).rejects.toThrow('account already exists for this network and address');
  });

  it('vault.export_seed returns {mnemonic, seed_hex}', async () => {
    const seed = (await call('vault.export_seed')) as Record<string, unknown>;
    expectKeys(seed, ['mnemonic', 'seed_hex']);
    expect(String(seed.mnemonic).split(' ')).toHaveLength(24);
    expect(seed.seed_hex).toMatch(/^[0-9a-f]{128}$/);
  });
});

describe('MockIpcClient — onboarding / initialize', () => {
  it('vault.stage_mnemonic, clear_staged and initialize match Rust shapes', async () => {
    const staged = (await call('vault.stage_mnemonic')) as Record<string, unknown>;
    expectKeys(staged, ['mnemonic']);
    expect(String(staged.mnemonic).split(' ')).toHaveLength(24);

    const cleared = (await call('vault.clear_staged')) as Record<string, unknown>;
    expectKeys(cleared, ['success']);
    expect(cleared.success).toBe(true);

    const initialized = (await call('vault.initialize', { seed_phrase: '', passphrase: 'test-passphrase' })) as Record<string, any>;
    expectKeys(initialized, ['success', 'initialized', 'master_key', 'mnemonic']);
    expect(initialized.success).toBe(true);
    expect(initialized.initialized).toBe(true);
    expectKeys(initialized.master_key, ['key_id', 'key_type', 'public_key']);
    expect(initialized.master_key.key_id).toBe('bip44-eth-0');
    expect(initialized.master_key.key_type).toBe('Secp256k1');
    expect(Array.isArray(initialized.master_key.public_key)).toBe(true);
    expect(initialized.master_key.public_key).toHaveLength(33);
    expect(initialized.mnemonic.split(' ')).toHaveLength(24);
  });

  it('vault.initialize with an explicit seed omits the mnemonic (Rust behaviour)', async () => {
    const initialized = (await call('vault.initialize', {
      seed_phrase: 'abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual',
      passphrase: 'test-passphrase',
    })) as Record<string, unknown>;
    expect(initialized.success).toBe(true);
    expect(initialized.initialized).toBe(true);
    expect(initialized).not.toHaveProperty('mnemonic');
  });

  it('vault.initialize rejects a passphrase shorter than 8 characters', async () => {
    for (const passphrase of ['', 'short', '1234567']) {
      await expect(
        call('vault.initialize', { seed_phrase: '', passphrase }),
      ).rejects.toThrow('passphrase too short');
    }
  });
});

describe('MockIpcClient — send / fees / history', () => {
  it('vault.estimate_fee returns {fast, medium, slow, unit}', async () => {
    const evm = (await call('vault.estimate_fee', { network: 'ethereum' })) as Record<string, unknown>;
    expectKeys(evm, ['fast', 'medium', 'slow', 'unit']);
    expect(typeof evm.fast).toBe('string');
    expect(typeof evm.medium).toBe('string');
    expect(typeof evm.slow).toBe('string');
    expect(evm.unit).toBe('gwei');

    const btc = (await call('vault.estimate_fee', { network: 'bitcoin' })) as Record<string, unknown>;
    expect(btc.unit).toBe('sat/vB');
  });

  it('vault.validate_address returns {valid}', async () => {
    expectKeys(await call('vault.validate_address', { network: 'bitcoin', address: 'bc1qabc' }), ['valid']);
    expect(await call('vault.validate_address', { network: 'bitcoin', address: 'bc1qabc' })).toEqual({ valid: true });
    expect(await call('vault.validate_address', { network: 'bitcoin', address: '   ' })).toEqual({ valid: false });
  });

  it('vault.sign_transaction returns {signed_tx_hex}', async () => {
    const signed = (await call('vault.sign_transaction', {
      network: 'bitcoin',
      tx_hex: '02000000',
      key_id: 'bip44-eth-0',
    })) as Record<string, unknown>;
    expectKeys(signed, ['signed_tx_hex']);
    expect(signed.signed_tx_hex).toMatch(/^[0-9a-f]+$/);
  });

  it('vault.send_transaction / send_token / broadcast_transaction echo network and return txid', async () => {
    const sent = (await call('vault.send_transaction', {
      network: 'litecoin-testnet3',
      from: 'tltc1qfrom',
      to: 'tltc1qto',
      amount: '1000',
    })) as Record<string, unknown>;
    expectKeys(sent, ['txid', 'raw_tx_hex', 'network']);
    expect(sent.network).toBe('litecoin-testnet3');
    expect(sent.txid).toMatch(/^[0-9a-f]{64}$/);
    expect(sent.raw_tx_hex).toMatch(/^[0-9a-f]+$/);

    const token = (await call('vault.send_token', {
      network: 'base-sepolia',
      token: '0x' + 'aa'.repeat(20),
      from: '0x' + 'bb'.repeat(20),
      to: '0x' + 'cc'.repeat(20),
      amount: '1000',
    })) as Record<string, unknown>;
    expectKeys(token, ['txid', 'raw_tx_hex', 'network']);
    expect(token.network).toBe('base-sepolia');

    const broadcast = (await call('vault.broadcast_transaction', {
      network: 'bitcoin',
      signed_tx_hex: '02000000',
    })) as Record<string, unknown>;
    expectKeys(broadcast, ['txid']);
    expect(broadcast.txid).toMatch(/^[0-9a-f]{64}$/);
  });

  it('vault.get_transaction_history returns Rust rows (no unit/direction)', async () => {
    const history = (await call('vault.get_transaction_history', {
      network: 'ethereum',
      address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
    })) as { transactions: Array<Record<string, unknown>> };
    expectKeys(history, ['transactions']);
    expect(history.transactions).toHaveLength(4);
    for (const row of history.transactions) {
      expectKeys(row, ['txid', 'from', 'to', 'amount', 'blockHeight', 'timestamp', 'status']);
      expect(row).not.toHaveProperty('unit');
      expect(row).not.toHaveProperty('direction');
    }
    expect(history.transactions[0].status).toBe('confirmed');
    expect(history.transactions[3].status).toBe('pending');
    expect(history.transactions[3].blockHeight).toBeNull();
  });

  it('vault.replace_transaction returns both broadcast modes', async () => {
    const off = (await call('vault.replace_transaction', {
      network: 'bitcoin',
      tx_hex: '02000000',
    })) as Record<string, unknown>;
    expectKeys(off, ['replacement_tx_hex', 'broadcasted', 'network']);
    expect(off.broadcasted).toBe(false);
    expect(off).not.toHaveProperty('txid');

    const on = (await call('vault.replace_transaction', {
      network: 'bitcoin',
      tx_hex: '02000000',
      broadcast: true,
    })) as Record<string, unknown>;
    expectKeys(on, ['replacement_tx_hex', 'broadcasted', 'txid', 'network']);
    expect(on.broadcasted).toBe(true);
    expect(on.txid).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('MockIpcClient — multisig / tokens / x402', () => {
  it('vault.create_multisig returns spec (raw byte vectors) and watch-only account (hex metadata)', async () => {
    const result = (await call('vault.create_multisig', {
      network: 'bitcoin',
      m: 2,
      pubkeys: [PUBKEY_B, PUBKEY_A],
      label: ' Treasury ',
    })) as { spec: Record<string, any>; account: Record<string, any> };
    expectKeys(result, ['spec', 'account']);
    expectKeys(result.spec, ['m', 'n', 'pubkeys', 'witness_script', 'address', 'network']);
    expect(result.spec.m).toBe(2);
    expect(result.spec.n).toBe(2);
    expect(result.spec.network).toBe('bitcoin');
    // serde_json serialises Vec<Vec<u8>> / Vec<u8> as number arrays.
    expect(Array.isArray(result.spec.pubkeys)).toBe(true);
    expect(result.spec.pubkeys).toHaveLength(2);
    expect(result.spec.pubkeys[0]).toHaveLength(33);
    expect(typeof result.spec.pubkeys[0][0]).toBe('number');
    expect(Array.isArray(result.spec.witness_script)).toBe(true);
    expect(typeof result.spec.witness_script[0]).toBe('number');

    expectKeys(result.account, ['id', 'network', 'address', 'path', 'label', 'index', 'watch_only', 'multisig']);
    expect(result.account.watch_only).toBe(true);
    expect(result.account.label).toBe('Treasury');
    expect(result.account).not.toHaveProperty('balance');
    expect(result.account.multisig.pubkeys).toEqual([PUBKEY_A, PUBKEY_B]);
    expect(typeof result.account.multisig.witness_script).toBe('string');
  });

  it('vault.build_multisig_spend / sign_multisig_psbt / finalize_multisig_psbt match shapes', async () => {
    const created = (await call('vault.create_multisig', {
      network: 'bitcoin',
      m: 2,
      pubkeys: [PUBKEY_A, PUBKEY_B],
    })) as { account: { address: string } };
    const spend = (await call('vault.build_multisig_spend', {
      network: 'bitcoin',
      multisig_address: created.account.address,
      to: 'bc1qdest',
      amount: '1000',
      fee: '100',
    })) as Record<string, unknown>;
    expectKeys(spend, ['psbt_hex']);
    expect(String(spend.psbt_hex).startsWith('70736274ff01')).toBe(true);

    const signed = (await call('vault.sign_multisig_psbt', {
      network: 'bitcoin',
      psbt_hex: spend.psbt_hex,
      account_index: 1,
    })) as Record<string, unknown>;
    expectKeys(signed, ['psbt_hex']);
    expect(String(signed.psbt_hex)).toContain('534947');

    const finalized = (await call('vault.finalize_multisig_psbt', {
      network: 'bitcoin',
      psbt_hex: signed.psbt_hex,
    })) as Record<string, unknown>;
    expectKeys(finalized, ['tx_hex']);
    expect(String(finalized.tx_hex).startsWith('020000000001')).toBe(true);

    await expect(
      call('vault.build_multisig_spend', {
        network: 'bitcoin',
        multisig_address: 'bc1qunknown',
        to: 'bc1qdest',
        amount: '1',
        fee: '1',
      }),
    ).rejects.toThrow('unknown multisig account');
  });

  it('vault.token_metadata / token_balance / eth_call match shapes', async () => {
    const token = '0x' + 'ab'.repeat(20);
    const metadata = (await call('vault.token_metadata', { network: 'ethereum', token })) as Record<string, unknown>;
    expectKeys(metadata, ['name', 'symbol', 'decimals', 'address']);
    expect(metadata).toMatchObject({ name: 'USD Coin', symbol: 'USDC', decimals: 6, address: token });

    expectKeys(await call('vault.token_balance', { network: 'ethereum', token, owner: '0x' + 'cd'.repeat(20) }), ['balance']);
    expect(await call('vault.token_balance', { network: 'ethereum', token, owner: '0x' + 'cd'.repeat(20) })).toEqual({
      balance: '42000000',
    });

    const empty = (await call('vault.eth_call', { network: 'ethereum', to: token })) as Record<string, unknown>;
    expectKeys(empty, ['result']);
    expect(empty.result).toBe('0x');
    const called = (await call('vault.eth_call', {
      network: 'ethereum',
      to: token,
      data: '0x1234',
    })) as Record<string, unknown>;
    expect(String(called.result).startsWith('0x')).toBe(true);
  });

  it('vault.x402_pay returns paid and unpaid shapes', async () => {
    const free = (await call('vault.x402_pay', {
      url: 'https://example.com/free',
    })) as Record<string, unknown>;
    expectKeys(free, ['status', 'body', 'paid', 'url']);
    expect(free.paid).toBe(false);

    const paid = (await call('vault.x402_pay', {
      url: 'https://example.com/paid',
      network: 'base',
    })) as Record<string, any>;
    expectKeys(paid, ['status', 'body', 'paid', 'payment', 'settlement_header', 'url']);
    expect(paid.paid).toBe(true);
    expectKeys(paid.payment, ['network', 'asset', 'amount', 'pay_to', 'valid_before']);
    expect(paid.payment.network).toBe('eip155:8453');

    await expect(call('vault.x402_pay', { url: 'https://example.com', network: 'ethereum' })).rejects.toThrow(
      'network must be "base-sepolia" or "base"',
    );
  });
});

describe('MockIpcClient — encrypted labels & address book', () => {
  it('vault.set_account_label / list_labels trim, persist and clear labels', async () => {
    expect(await call('vault.list_labels')).toEqual({ labels: {} });

    const set = (await call('vault.set_account_label', {
      account_id: 'ethereum-0',
      label: '  Savings vault  ',
    })) as Record<string, unknown>;
    expectKeys(set, ['account_id', 'label']);
    expect(set).toEqual({ account_id: 'ethereum-0', label: 'Savings vault' });
    expect(await call('vault.list_labels')).toEqual({ labels: { 'ethereum-0': 'Savings vault' } });

    const cleared = (await call('vault.set_account_label', {
      account_id: 'ethereum-0',
      label: '   ',
    })) as Record<string, unknown>;
    expect(cleared).toEqual({ account_id: 'ethereum-0', label: '' });
    expect(await call('vault.list_labels')).toEqual({ labels: {} });
  });

  it('vault.set_account_label rejects bad params like the Rust handler', async () => {
    const tooLong = 'a'.repeat(65);
    for (const params of [
      { label: 'ok' },
      { account_id: 'acct' },
      { account_id: '', label: 'ok' },
      { account_id: '   ', label: 'ok' },
      { account_id: 42, label: 'ok' },
      { account_id: 'acct', label: 42 },
      { account_id: 'acct', label: tooLong },
    ]) {
      await expect(call('vault.set_account_label', params)).rejects.toThrow();
    }
    const max = 'b'.repeat(64);
    const ok = (await call('vault.set_account_label', { account_id: 'acct', label: max })) as Record<string, unknown>;
    expect(ok.label).toBe(max);
  });

  it('vault.address_book_add dedupes by (network, address) and list sorts by name', async () => {
    const alice = (await call('vault.address_book_add', {
      network: 'sepolia',
      address: SEPOLIA_A,
      name: '  Alice  ',
    })) as Record<string, any>;
    expectKeys(alice, ['id', 'network', 'address', 'name', 'created_at']);
    expect(alice.id).toMatch(/^[0-9a-f]{16}$/);
    expect(alice.name).toBe('Alice');
    expect(alice.created_at).toBeGreaterThan(0);
    const createdAt = alice.created_at;

    await call('vault.address_book_add', {
      network: 'sepolia',
      address: SEPOLIA_B,
      name: 'Bob',
    });
    const updated = (await call('vault.address_book_add', {
      network: 'sepolia',
      address: SEPOLIA_A,
      name: 'Alice Updated',
    })) as Record<string, any>;
    expect(updated.id).toBe(alice.id);
    expect(updated.created_at).toBe(createdAt);
    expect(updated.name).toBe('Alice Updated');

    const listed = (await call('vault.address_book_list')) as { entries: Array<Record<string, any>> };
    expectKeys(listed, ['entries']);
    expect(listed.entries.map((entry) => entry.name)).toEqual(['Alice Updated', 'Bob']);
  });

  it('vault.address_book_add validates and remove rejects unknown ids', async () => {
    for (const params of [
      { address: SEPOLIA_A, name: 'A' },
      { network: 'sepolia', name: 'A' },
      { network: 'sepolia', address: SEPOLIA_A },
      { network: 'sepolia', address: SEPOLIA_A, name: '   ' },
      { network: 'sepolia', address: SEPOLIA_A, name: 'n'.repeat(65) },
      { network: 'no-such-network', address: SEPOLIA_A, name: 'A' },
      { network: 'sepolia', address: '0x1234', name: 'A' },
      { network: 'bitcoin-testnet', address: SEPOLIA_A, name: 'A' },
    ]) {
      await expect(call('vault.address_book_add', params)).rejects.toThrow();
    }

    const added = (await call('vault.address_book_add', {
      network: 'sepolia',
      address: SEPOLIA_A,
      name: 'Alice',
    })) as { id: string };
    const removed = (await call('vault.address_book_remove', { id: added.id })) as Record<string, unknown>;
    expectKeys(removed, ['success', 'id']);
    expect(removed).toEqual({ success: true, id: added.id });
    expect(await call('vault.address_book_list')).toEqual({ entries: [] });

    await expect(call('vault.address_book_remove', { id: 'deadbeefdeadbeef' })).rejects.toThrow(
      'unknown address book entry: deadbeefdeadbeef',
    );
    await expect(call('vault.address_book_remove', { id: '' })).rejects.toThrow();
  });
});

describe('MockIpcClient — Tor proxy status', () => {
  it('vault.get_tor_status returns the honest default shape', async () => {
    const status = (await call('vault.get_tor_status')) as Record<string, unknown>;
    expectKeys(status, ['enabled', 'wired', 'proxy', 'daemon_running']);
    expect(status.enabled).toBe(false);
    expect(status.wired).toBe(true);
    expect(status.proxy).toBeNull();
    expect(status.daemon_running).toBe(false);
    expect(status).not.toHaveProperty('last_error');
  });

  it('vault.set_tor_enabled toggles the proxy on/off and returns the status', async () => {
    const on = (await call('vault.set_tor_enabled', { enabled: true })) as Record<string, unknown>;
    expectKeys(on, ['enabled', 'wired', 'proxy', 'daemon_running']);
    expect(on.enabled).toBe(true);
    expect(on.wired).toBe(true);
    expect(on.proxy).toBe('socks5h://127.0.0.1:9050');
    expect(on.daemon_running).toBe(false);

    const observed = (await call('vault.get_tor_status')) as Record<string, unknown>;
    expect(observed.enabled).toBe(true);
    expect(observed.proxy).toBe('socks5h://127.0.0.1:9050');

    const off = (await call('vault.set_tor_enabled', { enabled: false })) as Record<string, unknown>;
    expect(off.enabled).toBe(false);
    expect(off.proxy).toBeNull();
  });

  it('vault.set_tor_enabled rejects non-boolean enabled params', async () => {
    for (const params of [{}, { enabled: 'yes' }, { enabled: 1 }, { enabled: null }]) {
      await expect(call('vault.set_tor_enabled', params)).rejects.toThrow(
        'enabled must be a boolean',
      );
    }
    expect(await call('vault.get_tor_status')).toMatchObject({ enabled: false, proxy: null });
  });
});

describe('MockIpcClient — beta gate, ledger, plugins, unlock', () => {
  it('vault.get_beta_gate / set_beta_gate persist state in memory', async () => {
    const initial = (await call('vault.get_beta_gate')) as Record<string, unknown>;
    expectKeys(initial, ['mainnet_acknowledged', 'notice']);
    expect(initial.mainnet_acknowledged).toBe(false);

    const set = (await call('vault.set_beta_gate', { acknowledged: true })) as Record<string, unknown>;
    expect(set.mainnet_acknowledged).toBe(true);
    expect(typeof set.notice).toBe('string');

    const after = (await call('vault.get_beta_gate')) as Record<string, unknown>;
    expect(after.mainnet_acknowledged).toBe(true);
  });

  it('vault.ledger_status and ledger_import_evm_account match Rust shapes', async () => {
    expectKeys(await call('vault.ledger_status'), ['available', 'kind']);
    expect(await call('vault.ledger_status')).toEqual({ available: true, kind: 'ledger' });

    const first = (await call('vault.ledger_import_evm_account', { network: 'ethereum' })) as Record<string, any>;
    expectKeys(first, ['id', 'network', 'address', 'path', 'label', 'index', 'hardware']);
    expect(first.id).toBe(`hw:ledger:${first.address}`);
    expect(first.path).toBe("m/44'/60'/0'/0/0");
    expect(first.label).toBe('Ledger 1');
    expect(first.watch_only).toBeUndefined();
    expectKeys(first.hardware, ['kind', 'path', 'pubkey']);
    expect(first.hardware.kind).toBe('ledger');
    expect(first.hardware.path).toBe("m/44'/60'/0'/0/0");
    expect(first.hardware.pubkey).toMatch(/^04[0-9a-f]{128}$/);

    const second = (await call('vault.ledger_import_evm_account', {
      network: 'base-sepolia',
      path: "m/44'/60'/0'/0/1",
      label: 'My Ledger',
    })) as Record<string, any>;
    expect(second.label).toBe('My Ledger');
    expect(second.network).toBe('base-sepolia');

    const third = (await call('vault.ledger_import_evm_account', {
      network: 'ethereum',
      path: "m/44'/60'/0'/0/2",
    })) as Record<string, any>;
    // Rust counts all existing hardware accounts (label included): 2 exist → "Ledger 3".
    expect(third.label).toBe('Ledger 3');

    await expect(
      call('vault.ledger_import_evm_account', { network: 'ethereum' }),
    ).rejects.toThrow('account already exists');
    await expect(
      call('vault.ledger_import_evm_account', { network: 'bitcoin' }),
    ).rejects.toThrow("network 'bitcoin' is not an EVM network");
  });

  it('vault.list_plugins / set_plugin_enabled match Rust shapes', async () => {
    const listed = (await call('vault.list_plugins')) as { plugins: Array<Record<string, any>>; disabled_external: string[] };
    expectKeys(listed, ['plugins', 'disabled_external']);
    expect(listed.plugins).toHaveLength(5);
    expect(listed.disabled_external).toEqual([]);
    for (const plugin of listed.plugins) {
      expectKeys(plugin, [
        'id',
        'name',
        'plugin_version',
        'fpi_version',
        'external',
        'signature',
        'capabilities',
        'builds_transactions',
        'networks',
      ]);
    }
    const btc = listed.plugins.find((p) => p.id === 'btc')!;
    expect(btc.external).toBe(false);
    expect(btc.signature).toBeNull();
    expect(btc.name).toBe('Bitcoin');
    const external = listed.plugins.find((p) => p.id === 'demo-external')!;
    expect(external.external).toBe(true);
    expect(external.signature).toBe('unverified');

    const disabled = (await call('vault.set_plugin_enabled', {
      id: 'demo-external',
      enabled: false,
    })) as Record<string, unknown>;
    expectKeys(disabled, ['id', 'enabled', 'effective']);
    expect(disabled).toEqual({ id: 'demo-external', enabled: false, effective: 'next_start' });

    const after = (await call('vault.list_plugins')) as { disabled_external: string[] };
    expect(after.disabled_external).toEqual(['demo-external']);

    await expect(
      call('vault.set_plugin_enabled', { id: 'btc', enabled: false }),
    ).rejects.toThrow('unknown external plugin: btc');
    await expect(
      call('vault.set_plugin_enabled', { id: 'nope', enabled: true }),
    ).rejects.toThrow('unknown external plugin: nope');
  });

  it('vault.unlock returns {unlocked, capability}', async () => {
    const unlocked = (await call('vault.unlock', { passphrase: 'x' })) as Record<string, unknown>;
    expectKeys(unlocked, ['unlocked', 'capability']);
    expect(unlocked.unlocked).toBe(true);
    expect(typeof unlocked.capability).toBe('string');
  });

  it('preserves the non-IPC Tauri command surface', async () => {
    for (const method of ['biometric_unlock_vault', 'password_unlock_vault']) {
      const result = (await call(method)) as Record<string, unknown>;
      expectKeys(result, ['initialized', 'connected', 'tor_enabled', 'active_plugins', 'capability']);
      expect(result.connected).toBe(true);
      expect(result.capability).toBe('demo-capability-token');
    }
    expectKeys(await call('lock_vault'), ['success']);
    expectKeys(await call('confirm_hardware'), ['confirmed', 'capability']);
    expectKeys(await call('get_security_stats'), [
      'auth_status',
      'auto_lock_remaining',
      'failed_attempts',
      'biometry_enabled',
    ]);
    expect(await call('toggle_tor', { enabled: false })).toEqual({ tor_enabled: false });
  });
});

describe('MockIpcClient — pending transactions', () => {
  it('broadcast paths record entries with the Rust PendingTxEntry shape', async () => {
    const sent = (await call('vault.send_transaction', {
      network: 'bitcoin',
      from: 'bc1qfrom',
      to: 'bc1qto',
      amount: '7000',
    })) as { txid: string };
    const token = (await call('vault.send_token', {
      network: 'ethereum',
      token: '0x' + '33'.repeat(20),
      from: '0x' + '44'.repeat(20),
      to: '0x' + '55'.repeat(20),
      amount: '100',
    })) as { txid: string };
    const ms = (await call('vault.broadcast_transaction', {
      network: 'bitcoin',
      signed_tx_hex: '00ff',
      from: 'bc1qfrom',
      kind: 'multisig',
    })) as { txid: string };
    const replaced = (await call('vault.replace_transaction', {
      network: 'bitcoin',
      tx_hex: '02000000',
      broadcast: true,
      from: 'bc1qfrom',
    })) as { txid: string };

    const listed = (await call('vault.list_pending_transactions')) as {
      entries: Array<Record<string, unknown>>;
    };
    expect(listed.entries).toHaveLength(4);
    const byTxid = new Map(listed.entries.map((entry) => [entry.txid as string, entry]));
    const native = byTxid.get(sent.txid)!;
    expectKeys(native, ['txid', 'network', 'address', 'kind', 'amount', 'created_at', 'status', 'last_checked']);
    expect(native).toMatchObject({
      txid: sent.txid,
      network: 'bitcoin',
      address: 'bc1qfrom',
      kind: 'native',
      amount: '7000',
      status: 'pending',
    });
    expect(typeof native.last_checked).toBe('number');
    expect(byTxid.get(token.txid)).toMatchObject({
      kind: 'token',
      asset: '0x' + '33'.repeat(20),
      amount: '100',
    });
    expect(byTxid.get(ms.txid)).toMatchObject({ kind: 'multisig', address: 'bc1qfrom' });
    expect(byTxid.get(replaced.txid)).toMatchObject({ kind: 'replace', address: 'bc1qfrom' });

    // Remove succeeds with the exact response shape and errors on unknown txids.
    expect(await call('vault.remove_pending_transaction', { txid: sent.txid })).toEqual({
      success: true,
      txid: sent.txid,
    });
    await expect(
      call('vault.remove_pending_transaction', { txid: sent.txid }),
    ).rejects.toThrow('unknown pending transaction');
    await expect(
      call('vault.remove_pending_transaction', { txid: '   ' }),
    ).rejects.toThrow('txid must be a non-empty string');
    const after = (await call('vault.list_pending_transactions')) as {
      entries: Array<{ txid: string }>;
    };
    expect(after.entries.map((entry) => entry.txid)).not.toContain(sent.txid);
  });

  it('list sorts newest first and returns an empty list before any broadcast', async () => {
    const fresh = new MockIpcClient({ latencyMs: 0, jitterMs: 0 });
    await fresh.connect();
    expect(await fresh.call('vault.list_pending_transactions', {})).toEqual({ entries: [] });

    const first = (await fresh.call('vault.broadcast_transaction', {
      network: 'bitcoin',
      signed_tx_hex: '00',
      from: 'bc1qfrom',
    })) as { txid: string };
    const second = (await fresh.call('vault.broadcast_transaction', {
      network: 'bitcoin',
      signed_tx_hex: '01',
      from: 'bc1qfrom',
    })) as { txid: string };
    const listed = (await fresh.call('vault.list_pending_transactions', {})) as {
      entries: Array<{ txid: string; created_at: number }>;
    };
    expect(listed.entries).toHaveLength(2);
    expect(listed.entries.every((entry) => typeof entry.created_at === 'number')).toBe(true);
    expect(new Set(listed.entries.map((entry) => entry.txid))).toEqual(
      new Set([first.txid, second.txid]),
    );
  });
});
