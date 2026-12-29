import { describe, it, expect } from 'vitest';
import type { Account } from '$lib/types';
import {
  MULTISIG_COSIGNER_NOTE,
  MULTISIG_MAX_KEYS,
  MULTISIG_NETWORKS,
  bytesToHex,
  describeMultisigError,
  hexToBytes,
  isMultisigNetwork,
  mOfN,
  multisigAccounts,
  multisigNetworkLabel,
  multisigSpecHex,
  parsePubkeyLines,
  satsToBtc,
  shortenAddress,
  validateBroadcastForm,
  validateCreateMultisigForm,
  validateFinalizeForm,
  validateSignForm,
  validateSpendForm,
} from './multisigModel';

const PUBKEY_A = '02' + 'ab'.repeat(32);
const PUBKEY_B = '03' + 'cd'.repeat(32);
const WITNESS = '52' + '21' + PUBKEY_A + '21' + PUBKEY_B + '52ae';
const ADDRESS = 'bcrt1q' + 'q'.repeat(58);

const MULTISIG_ACCOUNT: Account = {
  id: `watch-only:bitcoin-regtest:${ADDRESS}`,
  network: 'bitcoin-regtest',
  address: ADDRESS,
  index: 0,
  balance: null,
  label: 'Treasury',
  watch_only: true,
  multisig: { m: 2, n: 2, pubkeys: [PUBKEY_A, PUBKEY_B], witness_script: WITNESS },
};

describe('multisigModel networks and helpers', () => {
  it('exposes the four Bitcoin networks with labels and the cosigner note', () => {
    expect(MULTISIG_NETWORKS.map((entry) => entry.id)).toEqual([
      'bitcoin',
      'bitcoin-testnet',
      'bitcoin-signet',
      'bitcoin-regtest',
    ]);
    expect(multisigNetworkLabel('bitcoin')).toBe('Bitcoin');
    expect(multisigNetworkLabel('bitcoin-testnet')).toBe('Bitcoin Testnet');
    expect(multisigNetworkLabel('bitcoin-signet')).toBe('Bitcoin Signet');
    expect(multisigNetworkLabel('bitcoin-regtest')).toBe('Bitcoin Regtest');
    expect(multisigNetworkLabel('ethereum')).toBe('ethereum');
    expect(isMultisigNetwork('bitcoin-regtest')).toBe(true);
    expect(isMultisigNetwork('ethereum')).toBe(false);
    expect(MULTISIG_COSIGNER_NOTE).toBe(
      'Sign on each cosigner device with the same PSBT, then finalize.',
    );
  });

  it('filters accounts with multisig metadata and formats m-of-n', () => {
    const plainWatch: Account = {
      id: 'watch-only:bitcoin:bc1qwatch',
      network: 'bitcoin',
      address: 'bc1qwatch',
      index: 0,
      balance: null,
      watch_only: true,
    };
    const derived: Account = {
      id: 'bitcoin-0',
      network: 'bitcoin',
      address: 'bc1qderived',
      index: 0,
      balance: null,
    };
    expect(multisigAccounts([plainWatch, derived, MULTISIG_ACCOUNT])).toEqual([
      MULTISIG_ACCOUNT,
    ]);
    expect(mOfN(2, 3)).toBe('2-of-3');
    expect(shortenAddress(ADDRESS)).toBe(`${ADDRESS.slice(0, 10)}…${ADDRESS.slice(-6)}`);
    expect(shortenAddress('short')).toBe('short');
    expect(describeMultisigError(new Error(' boom '))).toBe('boom');
    expect(describeMultisigError('', 'fallback')).toBe('fallback');
    expect(describeMultisigError(null)).toBe('Multisig request failed.');
  });
});

describe('parsePubkeyLines', () => {
  it('accepts one compressed key per line, ignoring blanks and normalizing case', () => {
    const parsed = parsePubkeyLines(`\n ${PUBKEY_B.toUpperCase()} \n\n ${PUBKEY_A} \n`);
    expect(parsed).toEqual({ ok: true, pubkeys: [PUBKEY_B, PUBKEY_A] });
  });

  it('rejects empty input, non-hex, wrong length, bad prefix, duplicates and too many keys', () => {
    expect(parsePubkeyLines(' \n ')).toEqual({
      ok: false,
      error: 'Add at least one compressed public key (one per line).',
    });
    expect(parsePubkeyLines('zz')).toEqual({ ok: false, error: 'Public key 1 is not valid hex.' });
    expect(parsePubkeyLines('02'.repeat(20))).toEqual({
      ok: false,
      error: 'Public key 1 must be a 33-byte compressed key (66 hex characters).',
    });
    const uncompressed = '04' + 'ab'.repeat(32);
    expect(parsePubkeyLines(uncompressed)).toEqual({
      ok: false,
      error: 'Public key 1 must start with 02 or 03 (compressed key).',
    });
    expect(parsePubkeyLines(`${PUBKEY_A}\n${PUBKEY_A.toUpperCase()}`)).toEqual({
      ok: false,
      error: 'Public key 2 is a duplicate.',
    });
    const tooMany = Array.from({ length: MULTISIG_MAX_KEYS + 1 }, (_, i) => {
      const prefix = i % 2 === 0 ? '02' : '03';
      const body = (i + 1).toString(16).padStart(2, '0').repeat(32);
      return prefix + body;
    }).join('\n');
    expect(parsePubkeyLines(tooMany)).toEqual({
      ok: false,
      error: `A multisig supports at most ${MULTISIG_MAX_KEYS} public keys.`,
    });
  });
});

describe('validateCreateMultisigForm', () => {
  it('builds a trimmed create request with an optional label', () => {
    const result = validateCreateMultisigForm({
      network: 'bitcoin-regtest',
      m: ' 2 ',
      pubkeys: `${PUBKEY_B}\n${PUBKEY_A}`,
      label: '  Treasury  ',
    });
    expect(result).toEqual({
      ok: true,
      request: {
        network: 'bitcoin-regtest',
        m: 2,
        pubkeys: [PUBKEY_B, PUBKEY_A],
        label: 'Treasury',
      },
    });

    const unlabelled = validateCreateMultisigForm({
      network: 'bitcoin',
      m: 1,
      pubkeys: PUBKEY_A,
      label: '   ',
    });
    expect(unlabelled).toEqual({
      ok: true,
      request: { network: 'bitcoin', m: 1, pubkeys: [PUBKEY_A] },
    });
  });

  it('rejects bad networks, m values and m greater than n', () => {
    const base = { network: 'bitcoin', m: '2', pubkeys: `${PUBKEY_A}\n${PUBKEY_B}` };
    expect(validateCreateMultisigForm({ ...base, network: 'ethereum' })).toEqual({
      ok: false,
      error: 'Choose a Bitcoin network.',
    });
    expect(validateCreateMultisigForm({ ...base, m: '' })).toEqual({
      ok: false,
      error: 'Enter the number of signatures required (m).',
    });
    expect(validateCreateMultisigForm({ ...base, m: 'two' })).toEqual({
      ok: false,
      error: 'm must be a whole number.',
    });
    expect(validateCreateMultisigForm({ ...base, m: '0' })).toEqual({
      ok: false,
      error: `m must be between 1 and ${MULTISIG_MAX_KEYS}.`,
    });
    expect(validateCreateMultisigForm({ ...base, m: '17' })).toEqual({
      ok: false,
      error: `m must be between 1 and ${MULTISIG_MAX_KEYS}.`,
    });
    expect(validateCreateMultisigForm({ ...base, m: '3' })).toEqual({
      ok: false,
      error: 'm=3 cannot exceed the 2 public keys provided.',
    });
  });
});

describe('validateSpendForm', () => {
  it('builds a spend request from the selected account with normalized sats', () => {
    expect(
      validateSpendForm({
        account: MULTISIG_ACCOUNT,
        to: ' bcrt1qdest ',
        amount: ' 0050000 ',
        fee: '1000',
      }),
    ).toEqual({
      ok: true,
      request: {
        network: 'bitcoin-regtest',
        multisig_address: ADDRESS,
        to: 'bcrt1qdest',
        amount: '50000',
        fee: '1000',
      },
    });
  });

  it('rejects missing/non-multisig accounts, empty recipients and bad amounts/fees', () => {
    const base = { account: MULTISIG_ACCOUNT, to: 'bcrt1qdest', amount: '50000', fee: '1000' };
    expect(validateSpendForm({ ...base, account: null })).toEqual({
      ok: false,
      error: 'Select a multisig account.',
    });
    const plain: Account = { ...MULTISIG_ACCOUNT, multisig: undefined };
    expect(validateSpendForm({ ...base, account: plain })).toEqual({
      ok: false,
      error: 'The selected account is not a multisig account.',
    });
    const wrongNetwork: Account = { ...MULTISIG_ACCOUNT, network: 'ethereum' };
    expect(validateSpendForm({ ...base, account: wrongNetwork })).toEqual({
      ok: false,
      error: 'Unsupported multisig network: ethereum.',
    });
    expect(validateSpendForm({ ...base, to: '   ' })).toEqual({
      ok: false,
      error: 'Enter the recipient address.',
    });
    expect(validateSpendForm({ ...base, amount: '' })).toEqual({
      ok: false,
      error: 'Enter the amount in sats.',
    });
    expect(validateSpendForm({ ...base, amount: '1.5' })).toEqual({
      ok: false,
      error: 'Amount must be a whole number of satoshis.',
    });
    expect(validateSpendForm({ ...base, amount: '0' })).toEqual({
      ok: false,
      error: 'Amount must be greater than zero.',
    });
    expect(validateSpendForm({ ...base, amount: '99999999999999999999999999' })).toEqual({
      ok: false,
      error: 'Amount is too large.',
    });
    expect(validateSpendForm({ ...base, fee: '' })).toEqual({
      ok: false,
      error: 'Enter the fee in sats.',
    });
    expect(validateSpendForm({ ...base, fee: '-1' })).toEqual({
      ok: false,
      error: 'Fee must be a whole number of satoshis.',
    });
    expect(validateSpendForm({ ...base, fee: '0' })).toEqual({
      ok: false,
      error: 'Fee must be greater than zero.',
    });
  });
});

describe('validateSignForm', () => {
  it('defaults account_index to 0 and accepts explicit non-negative integers', () => {
    expect(validateSignForm({ network: 'bitcoin', psbtHex: ' AB12 ' })).toEqual({
      ok: true,
      request: { network: 'bitcoin', psbt_hex: 'ab12', account_index: 0 },
    });
    expect(
      validateSignForm({ network: 'bitcoin-regtest', psbtHex: 'ab12', accountIndex: ' 2 ' }),
    ).toEqual({
      ok: true,
      request: { network: 'bitcoin-regtest', psbt_hex: 'ab12', account_index: 2 },
    });
    expect(validateSignForm({ network: 'bitcoin', psbtHex: 'ab12', accountIndex: '' })).toEqual({
      ok: true,
      request: { network: 'bitcoin', psbt_hex: 'ab12', account_index: 0 },
    });
  });

  it('rejects bad networks, empty/non-hex/odd PSBT and bad account indexes', () => {
    const base = { network: 'bitcoin', psbtHex: 'ab12', accountIndex: '0' };
    expect(validateSignForm({ ...base, network: 'ethereum' })).toEqual({
      ok: false,
      error: 'Choose a Bitcoin network.',
    });
    expect(validateSignForm({ ...base, psbtHex: '' })).toEqual({
      ok: false,
      error: 'Enter the PSBT hex.',
    });
    expect(validateSignForm({ ...base, psbtHex: 'zz' })).toEqual({
      ok: false,
      error: 'PSBT hex must be hex characters only.',
    });
    expect(validateSignForm({ ...base, psbtHex: 'abc' })).toEqual({
      ok: false,
      error: 'PSBT hex must have an even number of hex characters.',
    });
    expect(validateSignForm({ ...base, psbtHex: '0xab' })).toEqual({
      ok: false,
      error: 'PSBT hex must be hex without a 0x prefix.',
    });
    expect(validateSignForm({ ...base, accountIndex: '-1' })).toEqual({
      ok: false,
      error: 'Account index must be a whole number (0 or greater).',
    });
    expect(validateSignForm({ ...base, accountIndex: '1.5' })).toEqual({
      ok: false,
      error: 'Account index must be a whole number (0 or greater).',
    });
    expect(validateSignForm({ ...base, accountIndex: '99999999999999999999' })).toEqual({
      ok: false,
      error: 'Account index is too large.',
    });
  });
});

describe('wire MultisigSpec normalization (byte arrays → hex)', () => {
  it('converts the serde byte-array spec into display hex strings', () => {
    const spec = {
      m: 2,
      n: 2,
      pubkeys: [hexToBytes(PUBKEY_A), hexToBytes(PUBKEY_B)],
      witness_script: hexToBytes(WITNESS),
      address: ADDRESS,
      network: 'bitcoin-regtest',
    };
    expect(spec.pubkeys).toHaveLength(2);
    expect(spec.pubkeys[0]).toHaveLength(33);
    expect(spec.pubkeys[0][0]).toBe(0x02);
    expect(spec.witness_script[0]).toBe(0x52);

    expect(multisigSpecHex(spec)).toEqual({
      m: 2,
      n: 2,
      pubkeys: [PUBKEY_A, PUBKEY_B],
      witness_script: WITNESS,
      address: ADDRESS,
      network: 'bitcoin-regtest',
    });
    expect(multisigSpecHex(null)).toBeNull();
  });

  it('round-trips bytesToHex/hexToBytes and rejects malformed bytes', () => {
    expect(bytesToHex([0, 1, 15, 16, 255])).toBe('00010f10ff');
    expect(hexToBytes('00010F10FF')).toEqual([0, 1, 15, 16, 255]);
    expect(hexToBytes('0x00ff')).toEqual([0, 255]);
    expect(() => bytesToHex([256])).toThrow(/invalid byte/);
    expect(() => bytesToHex([-1])).toThrow(/invalid byte/);
    expect(() => bytesToHex([1.5])).toThrow(/invalid byte/);
    expect(() => hexToBytes('abc')).toThrow(/even number/);
    expect(() => hexToBytes('zz')).toThrow(/even number/);
  });

  it('tolerates an already-hex spec shape and formats sats to BTC without floats', () => {
    expect(
      multisigSpecHex({
        m: 1,
        n: 1,
        pubkeys: [PUBKEY_A.toUpperCase()],
        witness_script: WITNESS.toUpperCase(),
        address: ADDRESS,
        network: 'bitcoin',
      }),
    ).toMatchObject({ pubkeys: [PUBKEY_A], witness_script: WITNESS });

    expect(satsToBtc('50000')).toBe('0.0005');
    expect(satsToBtc('100000000')).toBe('1');
    expect(satsToBtc('123456789')).toBe('1.23456789');
    expect(satsToBtc('')).toBe('0');
    expect(satsToBtc('1.5')).toBe('0');
  });
});

describe('validateFinalizeForm and validateBroadcastForm', () => {
  it('builds finalize and broadcast requests', () => {
    expect(validateFinalizeForm({ network: 'bitcoin-signet', psbtHex: ' CDEF ' })).toEqual({
      ok: true,
      request: { network: 'bitcoin-signet', psbt_hex: 'cdef' },
    });
    expect(validateBroadcastForm({ network: 'bitcoin', txHex: ' AABB ' })).toEqual({
      ok: true,
      request: { network: 'bitcoin', tx_hex: 'aabb' },
    });
  });

  it('rejects bad networks and hex', () => {
    expect(validateFinalizeForm({ network: 'ethereum', psbtHex: 'ab' })).toEqual({
      ok: false,
      error: 'Choose a Bitcoin network.',
    });
    expect(validateFinalizeForm({ network: 'bitcoin', psbtHex: '' })).toEqual({
      ok: false,
      error: 'Enter the PSBT hex.',
    });
    expect(validateBroadcastForm({ network: 'ethereum', txHex: 'ab' })).toEqual({
      ok: false,
      error: 'Choose a Bitcoin network.',
    });
    expect(validateBroadcastForm({ network: 'bitcoin', txHex: 'zz' })).toEqual({
      ok: false,
      error: 'Transaction hex must be hex characters only.',
    });
    expect(validateBroadcastForm({ network: 'bitcoin', txHex: 'abc' })).toEqual({
      ok: false,
      error: 'Transaction hex must have an even number of hex characters.',
    });
  });
});
