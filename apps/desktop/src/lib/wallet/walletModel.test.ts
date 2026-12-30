import { describe, it, expect } from 'vitest';

import {
  BALANCE_ERROR_TEXT,
  EMPTY_STATE_TEXT,
  HARDWARE_NOTICE,
  MULTISIG_NOTICE,
  WATCH_ONLY_NOTICE,
  accountBadge,
  accountBalanceString,
  accountHref,
  accountKind,
  accountName,
  accountReadOnlyNotice,
  accountRow,
  activityItemFromTx,
  chainFamily,
  chainGroupsFromVault,
  chainRowsFromVault,
  nextAccountIndex,
  recentActivityFromHistories,
  relativeTime,
  resolveAccount,
  sampleChainGroups,
  sampleChainRows,
  sampleRecentActivity,
  sendChipFor,
  sendControlVisible,
} from './walletModel';
import type { Account, NetworkSpec, TxRecord } from '../types';

const NETWORKS: NetworkSpec[] = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true },
  { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true },
  { id: 'polygon', name: 'Polygon', symbol: 'POL', unit: 'POL', decimals: 18, active: true },
  { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', unit: 'LTC', decimals: 8, active: true },
  { id: 'monero', name: 'Monero', symbol: 'XMR', unit: 'XMR', decimals: 12, active: true },
];

function acct(
  id: string,
  network: string,
  confirmed: string | null,
  extra: Partial<Account> = {},
): Account {
  return {
    id,
    network,
    address: `addr-${id}`,
    index: 0,
    balance: confirmed === null ? null : { confirmed },
    ...extra,
  };
}

describe('walletModel chainRowsFromVault', () => {
  it('returns four rows in btc, evm, ltc, xmr order with per-network EVM breakdown', () => {
    const rows = chainRowsFromVault(
      NETWORKS,
      [
        acct('bitcoin-0', 'bitcoin', '0.345'),
        acct('ethereum-0', 'ethereum', '12.452'),
        acct('ethereum-1', 'ethereum', '0.08'),
        acct('polygon-0', 'polygon', '128.45'),
        acct('monero-0', 'monero', '8.52'),
      ],
      '14:02',
    );

    expect(rows.map((r) => r.chain)).toEqual(['btc', 'evm', 'ltc', 'xmr']);
    expect(rows.map((r) => r.name)).toEqual(['Bitcoin', 'Ethereum', 'Litecoin', 'Monero']);
    expect(rows.map((r) => r.unit)).toEqual(['BTC', 'ETH', 'LTC', 'XMR']);

    const [btc, evm, ltc, xmr] = rows;
    expect(btc).toMatchObject({ balance: '0.345', state: 'ok', send: 'enabled' });
    // The EVM row total is Ethereum mainnet only; POL stays separate.
    expect(evm).toMatchObject({ balance: '12.532', state: 'ok', send: 'enabled' });
    expect(evm.fiatChain).toBe('evm');
    expect(evm.networks.map((n) => n.network)).toEqual(['ethereum', 'polygon']);
    expect(evm.networks[0]).toMatchObject({
      balance: '12.532',
      unit: 'ETH',
      priceChain: 'evm',
      isTestnet: false,
    });
    expect(evm.networks[1]).toMatchObject({
      balance: '128.45',
      unit: 'POL',
      priceChain: null,
      isTestnet: false,
    });
    // No litecoin account -> empty row, zero balance.
    expect(ltc).toMatchObject({ balance: '0', state: 'empty', send: 'enabled' });
    expect(xmr).toMatchObject({ balance: '8.52', state: 'ok', send: 'enabled' });
    expect(rows.every((r) => r.lastUpdated === '14:02')).toBe(true);
  });

  it('maps empty vault data to four empty rows with default names and units', () => {
    const rows = chainRowsFromVault([], []);
    expect(rows).toHaveLength(4);
    expect(rows.map((r) => r.chain)).toEqual(['btc', 'evm', 'ltc', 'xmr']);
    expect(rows.map((r) => r.unit)).toEqual(['BTC', 'ETH', 'LTC', 'XMR']);
    expect(rows.every((r) => r.state === 'empty' && r.balance === '0')).toBe(true);
    expect(rows.every((r) => r.lastUpdated === null)).toBe(true);
    expect(rows.every((r) => r.send === 'enabled')).toBe(true);
  });

  it('treats a zero confirmed balance as the empty state', () => {
    const rows = chainRowsFromVault(NETWORKS, [acct('bitcoin-0', 'bitcoin', '0')]);
    expect(rows[0].state).toBe('empty');
    expect(rows[0].balance).toBe('0');
  });

  it('marks a row as error only when every account in the family failed', () => {
    const rows = chainRowsFromVault(NETWORKS, [
      acct('bitcoin-0', 'bitcoin', null, { balanceError: 'IPC timeout' }),
      acct('ethereum-0', 'ethereum', '1.5'),
      acct('ethereum-1', 'ethereum', '2', { balanceError: 'RPC down' }),
    ]);

    const [btc, evm] = rows;
    expect(btc).toMatchObject({
      state: 'error',
      balance: '0',
      error: 'IPC timeout',
    });
    // One good account still yields an ok row with the readable balance.
    expect(evm).toMatchObject({ state: 'ok', balance: '1.5' });
    expect(BALANCE_ERROR_TEXT).toBe("Couldn't read balance");
  });

  it('folds known chain families and ignores unknown networks', () => {
    expect(chainFamily('bitcoin-testnet')).toBe('btc');
    expect(chainFamily('ethereum')).toBe('evm');
    expect(chainFamily('polygon')).toBe('evm');
    expect(chainFamily('sepolia')).toBe('evm');
    expect(chainFamily('litecoin-testnet')).toBe('ltc');
    expect(chainFamily('monero-stagenet')).toBe('xmr');
    expect(chainFamily('unknown-chain')).toBeNull();
  });

  it('builds the sample rows with the expected values', () => {
    const rows = sampleChainRows('14:02');
    expect(rows.map((r) => r.balance)).toEqual(['0.345', '12.532', '42.1', '8.52']);
    expect(rows.every((r) => r.state === 'ok')).toBe(true);
  });

  it('keeps L2s and testnets separate from the Ethereum mainnet total and fiat bucket', () => {
    const networks: NetworkSpec[] = [
      ...NETWORKS.map((net) => ({ ...net, is_testnet: false })),
      { id: 'bnb', name: 'BNB Chain', symbol: 'BNB', unit: 'BNB', decimals: 18, active: true, is_testnet: false },
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: true },
    ];
    const rows = chainRowsFromVault(networks, [
      acct('ethereum-0', 'ethereum', '2'),
      acct('polygon-0', 'polygon', '100'),
      acct('bnb-0', 'bnb', '3'),
      acct('sepolia-0', 'sepolia', '7'),
    ]);
    const evm = rows[1];
    expect(evm.balance).toBe('2');
    expect(evm.fiatChain).toBe('evm');
    expect(evm.networks.map((n) => n.network)).toEqual(['ethereum', 'polygon', 'bnb', 'sepolia']);
    expect(evm.networks[0]).toMatchObject({ balance: '2', unit: 'ETH', priceChain: 'evm', isTestnet: false });
    expect(evm.networks[1]).toMatchObject({ balance: '100', unit: 'POL', priceChain: null, isTestnet: false });
    expect(evm.networks[2]).toMatchObject({ balance: '3', unit: 'BNB', priceChain: null, isTestnet: false });
    expect(evm.networks[3]).toMatchObject({ balance: '7', unit: 'ETH', priceChain: null, isTestnet: true });
  });

  it('shows a testnet-only family without assigning it a mainnet fiat price', () => {
    const networks: NetworkSpec[] = [
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: true },
    ];
    const rows = chainRowsFromVault(networks, [acct('sep-0', 'sepolia', '7')]);
    const evm = rows[1];
    expect(evm.balance).toBe('7');
    expect(evm.fiatChain).toBeNull();
    expect(evm.networks).toEqual([
      expect.objectContaining({ network: 'sepolia', isTestnet: true, priceChain: null, balance: '7' }),
    ]);
  });
});

describe('walletModel send chip from the CI matrix', () => {
  it('uses the CI matrix broadcast fact for btc, evm, ltc and xmr', () => {
    for (const chain of ['btc', 'evm', 'ltc', 'xmr'] as const) {
      const fact = sendChipFor(chain);
      expect(fact.state).toBe('verified');
      expect(fact.id).toBe(`${chain}:broadcast`);
      expect(fact.summary).toBe('Verified');
    }
  });

  it('makes the XMR send chip verified with the real evidence test', () => {
    const fact = sendChipFor('xmr');
    expect(fact.state).toBe('verified');
    expect(fact.summary).toBe('Verified');
    expect(fact.label).toBe('XMR Broadcast');
    if (fact.state !== 'verified') throw new Error('expected a verified fact');
    expect(fact.evidence.raw.test).toBe('xmr_broadcast_is_supported');
    expect(fact.evidence.meaning).toContain('xmr_broadcast_is_supported');
  });

  it('shows the Send control for every chain, XMR included', () => {
    expect(sendControlVisible('xmr')).toBe(true);
    expect(sendControlVisible('btc')).toBe(true);
    expect(sendControlVisible('evm')).toBe(true);
    expect(sendControlVisible('ltc')).toBe(true);
  });

  it('exports the exact empty-state sentence', () => {
    expect(EMPTY_STATE_TEXT).toBe('No funds yet. Check Capabilities before depositing.');
  });
});

describe('walletModel account classification', () => {
  it('classifies derived, watch-only, hardware and multisig accounts', () => {
    expect(accountKind(acct('d', 'bitcoin', '1'))).toBe('derived');
    expect(accountKind(acct('w', 'bitcoin', '1', { watch_only: true }))).toBe('watch-only');
    expect(
      accountKind(
        acct('h', 'ethereum', '1', {
          hardware: { kind: 'ledger', path: "m/44'/60'/0'/0/0", pubkey: '04' },
        }),
      ),
    ).toBe('hardware');
    // Multisig accounts are also watch_only — multisig wins.
    expect(
      accountKind(
        acct('m', 'bitcoin', '1', {
          watch_only: true,
          multisig: { m: 2, n: 3, pubkeys: [], witness_script: '' },
        }),
      ),
    ).toBe('multisig');
  });

  it('produces badge labels only for non-derived accounts', () => {
    expect(accountBadge(acct('d', 'bitcoin', '1'))).toBe('');
    expect(accountBadge(acct('w', 'bitcoin', '1', { watch_only: true }))).toBe('Watch-only');
    expect(
      accountBadge(
        acct('h', 'ethereum', '1', {
          hardware: { kind: 'ledger', path: 'm', pubkey: '04' },
        }),
      ),
    ).toBe('Hardware');
    expect(
      accountBadge(
        acct('m', 'bitcoin', '1', {
          watch_only: true,
          multisig: { m: 2, n: 3, pubkeys: [], witness_script: '' },
        }),
      ),
    ).toBe('2-of-3 Multisig');
  });

  it('returns the exact read-only notices and null for derived accounts', () => {
    expect(accountReadOnlyNotice(acct('d', 'bitcoin', '1'))).toBeNull();
    expect(accountReadOnlyNotice(acct('w', 'bitcoin', '1', { watch_only: true }))).toBe(
      'Watch-only account — balances and history are live; signing is disabled.',
    );
    expect(
      accountReadOnlyNotice(
        acct('h', 'ethereum', '1', { hardware: { kind: 'ledger', path: 'm', pubkey: '04' } }),
      ),
    ).toBe('Ledger L2 account — address imported from hardware; device signing arrives in a future release.');
    expect(
      accountReadOnlyNotice(
        acct('m', 'bitcoin', '1', {
          watch_only: true,
          multisig: { m: 2, n: 3, pubkeys: [], witness_script: '' },
        }),
      ),
    ).toBe(MULTISIG_NOTICE);
    expect(WATCH_ONLY_NOTICE).toContain('signing is disabled');
    expect(HARDWARE_NOTICE).toContain('device signing arrives in a future release');
  });

  it('derives account names from labels or kind-aware fallbacks', () => {
    expect(accountName(acct('d', 'bitcoin', '1'))).toBe('Account #0');
    expect(accountName(acct('d', 'bitcoin', '1', { index: 3 }))).toBe('Account #3');
    expect(accountName(acct('d', 'bitcoin', '1', { label: '  Savings ' }))).toBe('Savings');
    expect(accountName(acct('w', 'bitcoin', '1', { watch_only: true }))).toBe('Watch-only account');
    expect(
      accountName(acct('h', 'ethereum', '1', { hardware: { kind: 'ledger', path: 'm', pubkey: '04' } })),
    ).toBe('Ledger account');
  });

  it('builds account rows with kind, unit and send eligibility', () => {
    const derived = accountRow(acct('bitcoin-0', 'bitcoin', '0.5'), NETWORKS);
    expect(derived).toMatchObject({
      kind: 'derived',
      badge: '',
      readOnly: false,
      canSend: true,
      balance: '0.5',
      unit: 'BTC',
    });
    const watch = accountRow(acct('w', 'polygon', '2', { watch_only: true }), NETWORKS);
    expect(watch).toMatchObject({
      kind: 'watch-only',
      badge: 'Watch-only',
      readOnly: true,
      canSend: false,
      unit: 'POL',
    });
    expect(watch.notice).toBe(WATCH_ONLY_NOTICE);
    expect(accountBalanceString(acct('n', 'bitcoin', null))).toBe('0');
  });

  it('groups accounts under the four chains while preserving totals', () => {
    const groups = chainGroupsFromVault(
      NETWORKS,
      [
        acct('bitcoin-0', 'bitcoin', '0.345'),
        acct('bitcoin-1', 'bitcoin', '0.075', { watch_only: true }),
        acct('ethereum-0', 'ethereum', '1'),
        acct('polygon-0', 'polygon', '2', { watch_only: true }),
      ],
      '14:02',
    );
    expect(groups.map((group) => group.chain)).toEqual(['btc', 'evm', 'ltc', 'xmr']);
    expect(groups[0].balance).toBe('0.42');
    expect(groups[0].accounts.map((a) => a.id)).toEqual(['bitcoin-0', 'bitcoin-1']);
    expect(groups[1].balance).toBe('1');
    expect(groups[1].networks.map((n) => n.network)).toEqual(['ethereum', 'polygon']);
    expect(groups[1].accounts.map((a) => a.kind)).toEqual(['derived', 'watch-only']);
    expect(groups[2].accounts).toEqual([]);
    expect(groups[0].lastUpdated).toBe('14:02');
  });

  it('resolves account names and group rows from the encrypted label map first', () => {
    const labelled = acct('bitcoin-0', 'bitcoin', '0.5', { label: 'Backend label' });
    expect(accountName(labelled, { 'bitcoin-0': '  Vault label  ' })).toBe('Vault label');
    // Empty/whitespace override falls back to the backend account label.
    expect(accountName(labelled, { 'bitcoin-0': '   ' })).toBe('Backend label');
    const row = accountRow(labelled, NETWORKS, { 'bitcoin-0': 'Vault label' });
    expect(row.name).toBe('Vault label');
    expect(row.label).toBe('Vault label');

    const groups = chainGroupsFromVault(
      NETWORKS,
      [labelled, acct('ethereum-0', 'ethereum', '1')],
      null,
      { 'bitcoin-0': 'Cold storage', 'ethereum-0': 'Spending' },
    );
    const btc = groups.find((group) => group.chain === 'btc');
    const evm = groups.find((group) => group.chain === 'evm');
    expect(btc?.accounts[0].name).toBe('Cold storage');
    expect(evm?.accounts[0].name).toBe('Spending');

    // A missing override keeps the existing default name.
    const unlabelled = chainGroupsFromVault(NETWORKS, [acct('ethereum-1', 'ethereum', '1')], null, {});
    expect(unlabelled.find((group) => group.chain === 'evm')?.accounts[0].name).toBe('Account #0');
  });

  it('computes the next derivation index from derived accounts only', () => {
    const accounts = [
      acct('bitcoin-0', 'bitcoin', '1', { index: 0 }),
      acct('bitcoin-2', 'bitcoin', '1', { index: 2 }),
      acct('w', 'bitcoin', '1', { index: 9, watch_only: true }),
      acct('ethereum-0', 'ethereum', '1', { index: 0 }),
    ];
    expect(nextAccountIndex(accounts, 'bitcoin')).toBe(3);
    expect(nextAccountIndex(accounts, 'ethereum')).toBe(1);
    expect(nextAccountIndex(accounts, 'litecoin')).toBe(0);
  });

  it('builds encoded account hrefs and resolves ids, addresses and network+index', () => {
    const watchId = 'watch-only:sepolia:0xAbC';
    const accounts = [
      acct('ethereum-1', 'ethereum', '1', { index: 1, address: '0xAbC' }),
      acct(watchId, 'sepolia', '2', { watch_only: true, address: '0xDef', label: 'Treasury' }),
    ];
    expect(accountHref('watch-only:sepolia:0xAbC')).toBe(
      `/account?id=${encodeURIComponent(watchId)}`,
    );
    expect(resolveAccount(accounts, { id: watchId })?.id).toBe(watchId);
    expect(resolveAccount(accounts, { id: encodeURIComponent(watchId) })?.id).toBe(watchId);
    expect(resolveAccount(accounts, { id: '0xdef' })?.id).toBe(watchId);
    expect(resolveAccount(accounts, { id: 'ethereum:1' })?.id).toBe('ethereum-1');
    expect(resolveAccount(accounts, { address: '0xabc' })?.id).toBe('ethereum-1');
    expect(resolveAccount(accounts, { address: '0xDef', network: 'sepolia' })?.id).toBe(watchId);
    expect(resolveAccount(accounts, { network: 'ethereum', index: '1' })?.id).toBe('ethereum-1');
    expect(resolveAccount(accounts, { id: 'nope' })).toBeNull();
    expect(resolveAccount(accounts, {})).toBeNull();
  });
});

describe('walletModel recent activity', () => {
  const account = acct('ethereum-0', 'ethereum', '1', { address: '0xMe' });
  const tx = (over: Partial<TxRecord>): TxRecord => ({
    txid: 'tx-1',
    from: '0xMe',
    to: '0xOther',
    amount: '0.5',
    status: 'confirmed',
    timestamp: 1_700_000_000,
    ...over,
  });

  it('derives direction, counterparty and unit from a raw history row', () => {
    const sent = activityItemFromTx(tx({}), account);
    expect(sent.direction).toBe('sent');
    expect(sent.counterparty).toBe('0xOther');
    expect(sent.unit).toBe('ETH');
    expect(sent.key).toBe('ethereum:tx-1');

    const received = activityItemFromTx(tx({ txid: 'tx-2', from: '0xCafe', to: '0xME' }), account);
    expect(received.direction).toBe('received');
    expect(received.counterparty).toBe('0xCafe');
  });

  it('merges histories newest-first, dedupes by network+txid and applies the limit', () => {
    const merged = recentActivityFromHistories(
      [
        {
          account,
          transactions: [
            tx({ txid: 'old', timestamp: 300 }),
            tx({ txid: 'new', timestamp: 900 }),
            tx({ txid: 'old', timestamp: 300 }),
          ],
        },
        {
          account: acct('bitcoin-0', 'bitcoin', '1', { address: 'bc1qme' }),
          transactions: [tx({ txid: 'mid', timestamp: 600, from: '', to: 'bc1qme' })],
        },
      ],
      2,
    );
    expect(merged.map((item) => item.txid)).toEqual(['new', 'mid']);
    expect(merged[1].direction).toBe('received');
    expect(merged[1].unit).toBe('BTC');
  });

  it('formats relative times and pending timestamps', () => {
    const now = 1_700_000_000_000;
    expect(relativeTime(null, now)).toBe('Pending');
    expect(relativeTime(Math.floor(now / 1000) - 10, now)).toBe('just now');
    expect(relativeTime(Math.floor(now / 1000) - 300, now)).toBe('5m ago');
    expect(relativeTime(Math.floor(now / 1000) - 7_200, now)).toBe('2h ago');
    expect(relativeTime(Math.floor(now / 1000) - 172_800, now)).toBe('2d ago');
  });

  it('provides deterministic sample groups and recent activity for demos', () => {
    const groups = sampleChainGroups('14:02');
    expect(groups).toHaveLength(4);
    expect(groups[0].accounts.map((a) => a.kind)).toEqual(['derived', 'multisig']);
    expect(groups[1].accounts.map((a) => a.kind)).toEqual(['derived', 'hardware', 'watch-only']);
    expect(groups.every((group) => group.lastUpdated === '14:02')).toBe(true);
    expect(sampleRecentActivity(1_700_000_000_000)).toHaveLength(2);
  });
});
