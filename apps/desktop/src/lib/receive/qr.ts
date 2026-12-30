/**
 * Receive QR helpers — pure and testable.
 *
 * The QR matrix comes from the `qrcode` package's encoder (no canvas): the
 * component renders it as inline SVG path geometry, and the tests rebuild an
 * RGBA bitmap from the exact same rendered matrix so `jsqr` can prove the
 * decoded payload matches the displayed address byte for byte.
 */
import * as QRCode from 'qrcode';
import type { ChainId } from '../wallet/walletModel';

export interface QrMatrix {
  size: number;
  modules: boolean[][];
}

export interface QrRgba {
  data: Uint8ClampedArray;
  width: number;
  height: number;
}

/** Encode text into the QR module matrix (error correction level M). */
export function qrMatrix(text: string): QrMatrix {
  const qr = QRCode.create(text, { errorCorrectionLevel: 'M' });
  const size = qr.modules.size;
  const data = qr.modules.data;
  const modules: boolean[][] = [];
  for (let row = 0; row < size; row += 1) {
    const cells: boolean[] = [];
    for (let col = 0; col < size; col += 1) {
      cells.push(Boolean(data[row * size + col]));
    }
    modules.push(cells);
  }
  return { size, modules };
}

/** SVG path geometry for every dark module (one unit square per module). */
export function qrPath(matrix: QrMatrix): string {
  const parts: string[] = [];
  for (let row = 0; row < matrix.size; row += 1) {
    for (let col = 0; col < matrix.size; col += 1) {
      if (matrix.modules[row][col]) parts.push(`M${col} ${row}h1v1h-1z`);
    }
  }
  return parts.join('');
}

/** Row-major "0"/"1" rows joined by "/" — the exact rendered matrix as data. */
export function qrModulesAttr(matrix: QrMatrix): string {
  return matrix.modules.map((row) => row.map((on) => (on ? '1' : '0')).join('')).join('/');
}

/** Inverse of qrModulesAttr; throws if the shape does not match `size`. */
export function qrMatrixFromRows(rows: string, size: number): QrMatrix {
  const lines = rows.split('/');
  if (lines.length !== size) throw new Error('QR module rows do not match size');
  const modules = lines.map((line) => {
    if (line.length !== size) throw new Error('QR module row does not match size');
    return [...line].map((ch) => ch === '1');
  });
  return { size, modules };
}

/**
 * Build a black-on-white RGBA bitmap from a matrix, with a quiet zone and a
 * pixel scale suitable for jsqr. Tests decode this; nothing in the product
 * path paints pixels.
 */
export function qrRgba(
  matrix: QrMatrix,
  options: { scale?: number; quietZone?: number } = {},
): QrRgba {
  const scale = options.scale ?? 8;
  const quiet = options.quietZone ?? 4;
  const dimension = (matrix.size + quiet * 2) * scale;
  const data = new Uint8ClampedArray(dimension * dimension * 4);
  data.fill(255);
  for (let row = 0; row < matrix.size; row += 1) {
    for (let col = 0; col < matrix.size; col += 1) {
      if (!matrix.modules[row][col]) continue;
      const x0 = (col + quiet) * scale;
      const y0 = (row + quiet) * scale;
      for (let dy = 0; dy < scale; dy += 1) {
        for (let dx = 0; dx < scale; dx += 1) {
          const index = ((y0 + dy) * dimension + (x0 + dx)) * 4;
          data[index] = 0;
          data[index + 1] = 0;
          data[index + 2] = 0;
          data[index + 3] = 255;
        }
      }
    }
  }
  return { data, width: dimension, height: dimension };
}

/** Flip one module (used by tests to prove a wrong matrix cannot decode). */
export function mutateMatrix(matrix: QrMatrix, row: number, col: number): QrMatrix {
  const modules = matrix.modules.map((cells) => [...cells]);
  if (row >= 0 && row < matrix.size && col >= 0 && col < matrix.size) {
    modules[row][col] = !modules[row][col];
  }
  return { size: matrix.size, modules };
}

/**
 * Public sample addresses for the screenshot/demo helper. Clearly labelled
 * sample data: never derived from a seed and never for holding funds.
 * - btc: BIP173 valid mainnet bech32 address
 * - evm: 40-hex public address (vitalik.eth)
 * - ltc: valid mainnet bech32 address
 * - xmr: 95-character Monero standard address
 */
const SAMPLE_ADDRESSES: Record<ChainId, string> = {
  btc: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
  evm: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
  ltc: 'ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p',
  xmr: '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A',
};

/** Deterministic sample address for the demo/screenshot helper only. */
export function sampleAddress(chain: ChainId): string {
  return SAMPLE_ADDRESSES[chain];
}
