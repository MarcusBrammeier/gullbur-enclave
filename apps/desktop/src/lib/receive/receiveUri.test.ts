import { describe, it, expect } from 'vitest';
import {
  accountsForChain,
  formatUpdatedAt,
  networkDisplayName,
  normalizeRequestAmount,
  paymentUri,
  qrPayload,
  selectAccountForChain,
  type ReceiveAccount,
} from './receiveModel';
import { qrPngFilename } from './qrPng';

const BTC = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
const LTC = 'ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p';
const EVM = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const XMR = '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A';

describe('receiveModel — payment URI builders', () => {
  it('returns the bare bitcoin address when no amount is requested', () => {
    expect(paymentUri('btc', BTC)).toBe(`bitcoin:${BTC}`);
    expect(paymentUri('btc', BTC, '')).toBe(`bitcoin:${BTC}`);
    expect(paymentUri('btc', BTC, '0')).toBe(`bitcoin:${BTC}`);
  });

  it('builds a BIP-21 bitcoin URI with amount', () => {
    expect(paymentUri('btc', BTC, '0.001')).toBe(`bitcoin:${BTC}?amount=0.001`);
    expect(paymentUri('btc', BTC, '1,000.5')).toBe(`bitcoin:${BTC}?amount=1000.5`);
  });

  it('builds a BIP-21 litecoin URI with amount', () => {
    expect(paymentUri('ltc', LTC, '2.5')).toBe(`litecoin:${LTC}?amount=2.5`);
  });

  it('builds an EIP-681 ethereum URI with value in wei', () => {
    expect(paymentUri('evm', EVM, '1.5')).toBe(
      `ethereum:${EVM}?value=1500000000000000000`,
    );
    expect(paymentUri('evm', EVM, '0.000000000000000001')).toBe(`ethereum:${EVM}?value=1`);
  });

  it('builds a monero URI with tx_amount', () => {
    expect(paymentUri('xmr', XMR, '0.25')).toBe(`monero:${XMR}?tx_amount=0.25`);
  });

  it('never emits a value for an invalid or zero amount', () => {
    expect(paymentUri('btc', BTC, 'abc')).toBe(`bitcoin:${BTC}`);
    expect(paymentUri('evm', EVM, '0')).toBe(`ethereum:${EVM}`);
    expect(paymentUri('evm', EVM, '-1')).toBe(`ethereum:${EVM}`);
    expect(paymentUri('btc', '')).toBe('');
  });

  it('qrPayload uses the address unless a positive amount is present', () => {
    expect(qrPayload('btc', BTC)).toBe(BTC);
    expect(qrPayload('btc', BTC, '0.001')).toBe(`bitcoin:${BTC}?amount=0.001`);
    expect(qrPayload('evm', EVM, '0.5')).toBe(`ethereum:${EVM}?value=500000000000000000`);
    expect(qrPayload('btc', BTC, '0.0')).toBe(BTC);
  });

  it('normalizeRequestAmount strips commas, spaces and currency marks', () => {
    expect(normalizeRequestAmount(' 0.001 ')).toBe('0.001');
    expect(normalizeRequestAmount('1,234.5')).toBe('1234.5');
    expect(normalizeRequestAmount('0.001 BTC')).toBe('0.001');
    expect(normalizeRequestAmount('1.2.3')).toBe('');
    expect(normalizeRequestAmount('')).toBe('');
  });
});

describe('receiveModel — account picker helpers', () => {
  const accounts: ReceiveAccount[] = [
    { id: 'btc-0', network: 'bitcoin', address: BTC, index: 0 },
    { id: 'btc-1', network: 'bitcoin', address: 'bc1qsecondaddress', index: 1 },
    { id: 'eth-0', network: 'ethereum', address: EVM, index: 0 },
    { id: 'watch-btc', network: 'bitcoin', address: '', index: 2, watch_only: true },
  ];

  it('accountsForChain keeps only usable addresses on the chain family', () => {
    expect(accountsForChain(accounts, 'btc').map((a) => a.id)).toEqual(['btc-0', 'btc-1']);
    expect(accountsForChain(accounts, 'ltc')).toEqual([]);
  });

  it('selectAccountForChain picks by id, by address, then falls back to the first', () => {
    expect(selectAccountForChain(accounts, 'btc', 'btc-1')?.id).toBe('btc-1');
    expect(selectAccountForChain(accounts, 'btc', 'bc1qsecondaddress')?.id).toBe('btc-1');
    expect(selectAccountForChain(accounts, 'btc', 'missing')?.id).toBe('btc-0');
    expect(selectAccountForChain(accounts, 'btc', '')?.id).toBe('btc-0');
    expect(selectAccountForChain(accounts, 'xmr', '')).toBeNull();
  });

  it('networkDisplayName title-cases hyphenated network ids', () => {
    expect(networkDisplayName('bitcoin-testnet')).toBe('Bitcoin Testnet');
    expect(networkDisplayName('ethereum')).toBe('Ethereum');
    expect(networkDisplayName('')).toBe('');
  });

  it('formatUpdatedAt returns a zero-padded HH:MM timestamp', () => {
    expect(formatUpdatedAt(new Date(2026, 0, 1, 9, 5))).toBe('09:05');
    expect(formatUpdatedAt(new Date(2026, 0, 1, 14, 32))).toBe('14:32');
  });

  it('qrPngFilename is stable and filename-safe', () => {
    expect(qrPngFilename('btc', BTC)).toBe('gullbur-btc-bc1qar0s.png');
    expect(qrPngFilename('evm', EVM)).toBe('gullbur-evm-0xd8dA6B.png');
  });
});
