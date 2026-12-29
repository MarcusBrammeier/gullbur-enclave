/**
 * Deterministic identicon pattern for an address (P0b).
 *
 * A tiny FNV-1a hash + xorshift stream drives a 5×5 mirror-symmetric grid.
 * Pure and synchronous so SSR/tests/renderers agree without crypto APIs.
 */

export const IDENTICON_GRID = 5 as const;
export const IDENTICON_BITS = 15 as const;

/** FNV-1a 32-bit over the trimmed lowercase address, with a final avalanche. */
export function hashAddress(input: string): number {
  const text = (input ?? '').trim().toLowerCase();
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  hash ^= hash >>> 16;
  hash = Math.imul(hash, 0x85ebca6b) >>> 0;
  hash ^= hash >>> 13;
  hash = Math.imul(hash, 0xc2b2ae35) >>> 0;
  hash ^= hash >>> 16;
  return hash >>> 0;
}

function xorshiftBits(seed: number, count: number): boolean[] {
  let state = (seed || 0x9e3779b9) >>> 0;
  const bits: boolean[] = [];
  for (let i = 0; i < count; i += 1) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    bits.push((state & 1) === 1);
  }
  return bits;
}

/** 25 booleans, row-major, horizontally mirrored around the centre column. */
export function identiconCells(address: string): boolean[] {
  const seed = hashAddress(address);
  const bits = xorshiftBits(seed, IDENTICON_BITS);
  // Never render an empty tile: guarantee the centre cell lights up.
  if (!bits.some(Boolean)) bits[7] = true;
  const cells: boolean[] = [];
  for (let row = 0; row < IDENTICON_GRID; row += 1) {
    for (let col = 0; col < IDENTICON_GRID; col += 1) {
      const sourceCol = col > 2 ? 4 - col : col;
      cells.push(bits[row * 3 + sourceCol]);
    }
  }
  return cells;
}
