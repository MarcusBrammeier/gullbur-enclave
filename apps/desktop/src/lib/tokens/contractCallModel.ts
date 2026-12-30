/**
 * Contract Call (`eth_call`) display helpers — pure, zero dependencies.
 *
 * EVM return data is a flat hex string whose natural unit is the 32-byte ABI
 * word. These helpers chunk hex into words for the mono viewer, count bytes,
 * and best-effort decode a result as UTF-8 or as one uint256 per word.
 */

export const CONTRACT_CALL_WORD_BYTES = 32;

export const CONTRACT_CALL_DECODE_MODES = [
  { value: 'raw', label: 'Raw' },
  { value: 'utf8', label: 'UTF-8' },
  { value: 'uint256', label: 'uint256' },
] as const;

export type ContractCallDecodeMode = (typeof CONTRACT_CALL_DECODE_MODES)[number]['value'];

/** `0x` followed by zero or more hex characters (what `vault.eth_call` accepts). */
export function isValidContractCallData(value: string): boolean {
  return /^0x[0-9a-fA-F]*$/.test(value.trim());
}

export function stripHexPrefix(hex: string): string {
  const text = hex.trim();
  return text.startsWith('0x') || text.startsWith('0X') ? text.slice(2) : text;
}

/** Number of whole bytes represented by a hex string (partial trailing nibble ignored). */
export function hexByteLength(hex: string): number {
  return Math.floor(stripHexPrefix(hex).length / 2);
}

/** Number of 32-byte (or custom) words a hex string spans. */
export function hexWordCount(hex: string, wordBytes = CONTRACT_CALL_WORD_BYTES): number {
  const body = stripHexPrefix(hex);
  if (!body) return 0;
  return Math.ceil(body.length / (Math.max(1, wordBytes) * 2));
}

/**
 * Split a hex string into word-sized chunks without the 0x prefix. A short
 * final chunk is kept as-is so nothing is silently dropped.
 */
export function chunkHexWords(hex: string, wordBytes = CONTRACT_CALL_WORD_BYTES): string[] {
  const body = stripHexPrefix(hex);
  if (!body) return [];
  const size = Math.max(1, wordBytes) * 2;
  const words: string[] = [];
  for (let i = 0; i < body.length; i += size) {
    words.push(body.slice(i, i + size));
  }
  return words;
}

/** Raw-mode display lines: one 0x-prefixed word per line. */
export function formatHexWords(hex: string, wordBytes = CONTRACT_CALL_WORD_BYTES): string[] {
  return chunkHexWords(hex, wordBytes).map((word) => `0x${word}`);
}

/** Best-effort hex → bytes; empty when the input is not valid hex. */
export function hexToBytes(hex: string): number[] {
  const body = stripHexPrefix(hex);
  if (!body || !/^[0-9a-fA-F]+$/.test(body)) return [];
  const even = body.length % 2 === 0 ? body : body.slice(0, -1);
  const bytes: number[] = [];
  for (let i = 0; i < even.length; i += 2) {
    bytes.push(Number.parseInt(even.slice(i, i + 2), 16));
  }
  return bytes;
}

/**
 * Best-effort UTF-8 decode. ABI-encoded strings carry zero padding and offset
 * words, so NULs and non-printable control characters are stripped before
 * trimming. Returns '' when there is nothing printable.
 */
export function hexToUtf8(hex: string): string {
  const bytes = hexToBytes(hex);
  if (bytes.length === 0) return '';
  let text: string;
  try {
    if (typeof TextDecoder !== 'undefined') {
      text = new TextDecoder('utf-8', { fatal: false }).decode(Uint8Array.from(bytes));
    } else {
      text = bytes.map((byte) => String.fromCharCode(byte)).join('');
    }
  } catch {
    text = bytes.map((byte) => String.fromCharCode(byte)).join('');
  }
  return text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
}

/** Decode each word as an unsigned base-10 integer (BigInt, never floats). */
export function decodeUint256Words(hex: string, wordBytes = CONTRACT_CALL_WORD_BYTES): string[] {
  return chunkHexWords(hex, wordBytes).map((word) => {
    if (!/^[0-9a-fA-F]+$/.test(word)) return '—';
    try {
      return BigInt(`0x${word}`).toString(10);
    } catch {
      return '—';
    }
  });
}

/** Lines rendered by the result viewer for the chosen decode mode. */
export function formatContractResult(
  hex: string,
  mode: ContractCallDecodeMode,
  wordBytes = CONTRACT_CALL_WORD_BYTES,
): string[] {
  const text = hex.trim();
  if (!text || stripHexPrefix(text) === '') return [];
  if (mode === 'utf8') {
    const decoded = hexToUtf8(text);
    return [decoded || '(no printable UTF-8 text)'];
  }
  if (mode === 'uint256') {
    return decodeUint256Words(text, wordBytes);
  }
  return formatHexWords(text, wordBytes);
}
