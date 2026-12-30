import { describe, it, expect } from 'vitest';
import {
  CONTRACT_CALL_DECODE_MODES,
  chunkHexWords,
  decodeUint256Words,
  formatContractResult,
  formatHexWords,
  hexByteLength,
  hexToUtf8,
  hexWordCount,
  isValidContractCallData,
  stripHexPrefix,
} from './contractCallModel';

const WORD_1 = `${'0'.repeat(63)}1`;
const WORD_2 = `${'0'.repeat(62)}2a`;

describe('contractCallModel — validation and chunking', () => {
  it('accepts 0x-prefixed hex only and exposes the three decode modes', () => {
    expect(isValidContractCallData('0x')).toBe(true);
    expect(isValidContractCallData(' 0x313ce567 ')).toBe(true);
    expect(isValidContractCallData('313ce567')).toBe(false);
    expect(isValidContractCallData('0xzz')).toBe(false);
    expect(CONTRACT_CALL_DECODE_MODES.map((mode) => mode.value)).toEqual(['raw', 'utf8', 'uint256']);
  });

  it('strips the 0x prefix and counts bytes/words', () => {
    expect(stripHexPrefix('0xabcd')).toBe('abcd');
    expect(stripHexPrefix(' 0xABCD ')).toBe('ABCD');
    expect(hexByteLength('0x' + 'ab'.repeat(32))).toBe(32);
    expect(hexWordCount(`0x${WORD_1}${WORD_2}`)).toBe(2);
    expect(hexWordCount('0x')).toBe(0);
  });

  it('chunks hex into 32-byte words, keeping a short trailing chunk', () => {
    expect(chunkHexWords(`0x${WORD_1}${WORD_2}`)).toEqual([WORD_1, WORD_2]);
    expect(chunkHexWords('0x1234')).toEqual(['1234']);
    expect(chunkHexWords('0x')).toEqual([]);
    expect(formatHexWords(`0x${WORD_1}${WORD_2}`)).toEqual([`0x${WORD_1}`, `0x${WORD_2}`]);
  });

  it('formats raw, uint256 and UTF-8 results with best-effort decoding', () => {
    expect(formatContractResult(`0x${WORD_1}${WORD_2}`, 'uint256')).toEqual(['1', '42']);
    expect(formatContractResult('0x48656c6c6f', 'utf8')).toEqual(['Hello']);
    expect(formatContractResult(`0x${WORD_1}`, 'raw')).toEqual([`0x${WORD_1}`]);
    expect(formatContractResult('0x', 'raw')).toEqual([]);
    expect(formatContractResult('0x0000', 'utf8')).toEqual(['(no printable UTF-8 text)']);
  });

  it('decodes UTF-8 ABI strings with zero padding and strips control bytes', () => {
    const abiString =
      '0x' +
      '0'.repeat(62) +
      '20' +
      '0'.repeat(63) +
      '5' +
      '48656c6c6f' +
      '0'.repeat(54);
    expect(hexToUtf8(abiString)).toBe('Hello');
    expect(hexToUtf8('0x')).toBe('');
    expect(hexToUtf8('0xzz')).toBe('');
  });

  it('returns an em dash for a non-hex word in uint256 mode', () => {
    expect(decodeUint256Words('0xzz')).toEqual(['—']);
    expect(decodeUint256Words('0x')).toEqual([]);
  });
});
