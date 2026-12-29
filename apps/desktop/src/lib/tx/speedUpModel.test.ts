import { describe, it, expect } from 'vitest';
import {
  RBF_NETWORKS,
  RBF_NETWORK_IDS,
  RBF_NOTE,
  describeSpeedUpError,
  isRbfNetwork,
  normalizeTxHex,
  parseFeeRate,
  rbfNetworkLabel,
  validateSpeedUpForm,
} from './speedUpModel';

const TX_HEX = '020000000001' + 'ab'.repeat(50);

describe('speedUpModel networks', () => {
  it('lists exactly the BTC/LTC RBF networks in order', () => {
    expect([...RBF_NETWORK_IDS]).toEqual([
      'bitcoin',
      'bitcoin-testnet',
      'bitcoin-regtest',
      'litecoin',
      'litecoin-testnet3',
      'litecoin-testnet4',
    ]);
    expect(RBF_NETWORKS).toHaveLength(6);
    expect(isRbfNetwork('bitcoin')).toBe(true);
    expect(isRbfNetwork('litecoin-testnet4')).toBe(true);
    expect(isRbfNetwork('ethereum')).toBe(false);
    expect(rbfNetworkLabel('bitcoin-regtest')).toBe('Bitcoin Regtest');
    expect(RBF_NOTE).toContain(
      'Only unconfirmed transactions that signal replace-by-fee (RBF) can be bumped',
    );
  });
});

describe('speedUpModel validation', () => {
  it('normalizes pasted whitespace and returns a broadcast request', () => {
    expect(normalizeTxHex(`0200 ${'ab'.repeat(4)}\n`)).toBe(`0200${'ab'.repeat(4)}`);
    const result = validateSpeedUpForm({
      network: 'bitcoin',
      tx_hex: ` ${TX_HEX.slice(0, 20)}\n${TX_HEX.slice(20)} `,
      fee_rate: ' 12.5 ',
      broadcast: true,
    });
    expect(result).toEqual({
      ok: true,
      request: { network: 'bitcoin', tx_hex: TX_HEX, fee_rate: 12.5, broadcast: true },
    });
  });

  it('omits an empty fee rate and supports broadcast:false', () => {
    expect(
      validateSpeedUpForm({
        network: 'litecoin',
        tx_hex: TX_HEX,
        fee_rate: '',
        broadcast: false,
      }),
    ).toEqual({
      ok: true,
      request: { network: 'litecoin', tx_hex: TX_HEX, broadcast: false },
    });
  });

  it('rejects missing, 0x-prefixed, non-hex and odd-length transaction hex', () => {
    const base = { network: 'bitcoin', tx_hex: TX_HEX, fee_rate: '', broadcast: true };
    expect(validateSpeedUpForm({ ...base, tx_hex: '  ' })).toEqual({
      ok: false,
      error: 'Paste the signed transaction hex.',
    });
    expect(validateSpeedUpForm({ ...base, tx_hex: `0x${TX_HEX}` })).toEqual({
      ok: false,
      error: 'Paste raw transaction hex without a 0x prefix.',
    });
    expect(validateSpeedUpForm({ ...base, tx_hex: 'zz' })).toEqual({
      ok: false,
      error: 'Transaction hex must be hex characters with an even number of digits.',
    });
    expect(validateSpeedUpForm({ ...base, tx_hex: TX_HEX.slice(0, -1) })).toEqual({
      ok: false,
      error: 'Transaction hex must be hex characters with an even number of digits.',
    });
  });

  it('validates the optional fee rate', () => {
    expect(parseFeeRate('')).toEqual({ ok: true, value: undefined });
    expect(parseFeeRate('1')).toEqual({ ok: true, value: 1 });
    expect(parseFeeRate('12.5')).toEqual({ ok: true, value: 12.5 });
    expect(parseFeeRate('0').ok).toBe(false);
    expect(parseFeeRate('-1').ok).toBe(false);
    expect(parseFeeRate('abc').ok).toBe(false);
    expect(parseFeeRate('NaN').ok).toBe(false);
  });

  it('rejects unknown networks', () => {
    expect(
      validateSpeedUpForm({
        network: 'ethereum',
        tx_hex: TX_HEX,
        fee_rate: '',
        broadcast: true,
      }),
    ).toEqual({ ok: false, error: 'Choose a Bitcoin or Litecoin network.' });
  });
});

describe('speedUpModel error copy', () => {
  it('explains the RBF requirement and keeps the original unchanged', () => {
    expect(
      describeSpeedUpError(new Error('Fee bump failed: transaction does not signal replace-by-fee')),
    ).toContain('Only unconfirmed RBF-signalling transactions can be bumped');

    const denied = describeSpeedUpError(new Error('User denied: not now'));
    expect(denied).toBe(
      'Fee bump not approved: User denied: not now. The original transaction is unchanged.',
    );
    expect(describeSpeedUpError(new Error('Broadcast failed: rejected'))).toBe(
      'Broadcast failed: rejected',
    );
    expect(describeSpeedUpError('')).toBe('Fee bump request failed.');
  });
});
