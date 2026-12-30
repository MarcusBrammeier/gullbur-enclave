/**
 * QR PNG export for Receive (P1c).
 *
 * Paints the same module matrix `QrCode.svelte` renders into a crisp
 * black-on-white canvas and returns a PNG data URL (no external deps).
 */
import { qrMatrix } from './qr';

export const QR_PNG_PIXEL_SIZE = 512;

/** Render `value` as a black-on-white QR PNG data URL. */
export function qrPngDataUrl(value: string, pixelSize = QR_PNG_PIXEL_SIZE): string {
  const matrix = qrMatrix(value);
  const quiet = 4;
  const total = matrix.size + quiet * 2;
  const scale = Math.max(1, Math.floor(pixelSize / total));
  const dimension = total * scale;

  const canvas = document.createElement('canvas');
  canvas.width = dimension;
  canvas.height = dimension;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Canvas 2D unavailable');
  ctx.fillStyle = 'white';
  ctx.fillRect(0, 0, dimension, dimension);
  ctx.fillStyle = 'black';
  for (let row = 0; row < matrix.size; row += 1) {
    for (let col = 0; col < matrix.size; col += 1) {
      if (!matrix.modules[row][col]) continue;
      ctx.fillRect((col + quiet) * scale, (row + quiet) * scale, scale, scale);
    }
  }
  return canvas.toDataURL('image/png');
}

/** Stable download filename, e.g. `gullbur-btc-bc1qar0s.png`. */
export function qrPngFilename(chain: string, address: string): string {
  const prefix = address.replace(/[^A-Za-z0-9]/g, '').slice(0, 8) || 'address';
  return `gullbur-${chain}-${prefix}.png`;
}

/** Trigger a browser download of the QR PNG; returns false when canvas fails. */
export function downloadQrPng(value: string, filename: string): boolean {
  try {
    const url = qrPngDataUrl(value);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.rel = 'noopener';
    document.body.appendChild(link);
    link.click();
    link.remove();
    return true;
  } catch {
    return false;
  }
}
