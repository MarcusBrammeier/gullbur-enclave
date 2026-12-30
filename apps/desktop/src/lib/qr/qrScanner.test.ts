import { describe, it, expect, vi, afterEach } from 'vitest';
import { qrMatrix, qrRgba } from '$lib/receive/qr';
import { decodeQrFromImageData, decodeQrFile } from './qrImage';

const PAYLOAD = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';

type CreateBitmap = typeof globalThis.createImageBitmap;

const originalCreateBitmap = globalThis.createImageBitmap;
const originalGetContext = HTMLCanvasElement.prototype.getContext;

afterEach(() => {
  if (originalCreateBitmap) {
    globalThis.createImageBitmap = originalCreateBitmap;
  } else {
    delete (globalThis as { createImageBitmap?: unknown }).createImageBitmap;
  }
  HTMLCanvasElement.prototype.getContext = originalGetContext;
  vi.restoreAllMocks();
});

describe('qrImage — decode QR bitmaps', () => {
  it('decodes a generated QR bitmap to the exact payload', () => {
    const rgba = qrRgba(qrMatrix(PAYLOAD));
    expect(decodeQrFromImageData(rgba)).toBe(PAYLOAD);
  });

  it('returns null for a blank bitmap and for malformed dimensions', () => {
    const width = 64;
    const height = 64;
    const blank = new Uint8ClampedArray(width * height * 4).fill(255);
    expect(decodeQrFromImageData({ data: blank, width, height })).toBeNull();
    expect(decodeQrFromImageData({ data: blank, width: 0, height })).toBeNull();
    expect(decodeQrFromImageData({ data: new Uint8ClampedArray(4), width, height })).toBeNull();
  });

  it('loads an image Blob through canvas and decodes it with jsQR', async () => {
    const rgba = qrRgba(qrMatrix(PAYLOAD));
    const bitmap = { width: rgba.width, height: rgba.height } as ImageBitmap;
    const createBitmap = vi.fn().mockResolvedValue(bitmap);
    (globalThis as { createImageBitmap?: CreateBitmap }).createImageBitmap = createBitmap as unknown as CreateBitmap;

    const drawImage = vi.fn();
    HTMLCanvasElement.prototype.getContext = vi.fn().mockReturnValue({
      drawImage,
      getImageData: () => ({ data: rgba.data, width: rgba.width, height: rgba.height }),
    }) as unknown as typeof HTMLCanvasElement.prototype.getContext;

    const blob = new File(['fake-png'], 'qr.png', { type: 'image/png' });
    const result = await decodeQrFile(blob);

    expect(result).toBe(PAYLOAD);
    expect(createBitmap).toHaveBeenCalledWith(blob);
    expect(drawImage).toHaveBeenCalledWith(bitmap, 0, 0);
  });

  it('returns null when the image contains no QR code', async () => {
    const blank = new Uint8ClampedArray(32 * 32 * 4).fill(255);
    const bitmap = { width: 32, height: 32 } as ImageBitmap;
    (globalThis as { createImageBitmap?: CreateBitmap }).createImageBitmap = vi
      .fn()
      .mockResolvedValue(bitmap) as unknown as CreateBitmap;
    HTMLCanvasElement.prototype.getContext = vi.fn().mockReturnValue({
      drawImage: vi.fn(),
      getImageData: () => ({ data: blank, width: 32, height: 32 }),
    }) as unknown as typeof HTMLCanvasElement.prototype.getContext;

    expect(await decodeQrFile(new Blob(['blank'], { type: 'image/png' }))).toBeNull();
  });

  it('returns null for an empty Blob without touching the canvas', async () => {
    expect(await decodeQrFile(new Blob([]))).toBeNull();
  });

  it('rejects oversized image files before decoding', async () => {
    const huge = { size: 8 * 1024 * 1024 + 1 } as Blob;
    await expect(decodeQrFile(huge)).rejects.toThrow(/too large/i);
  });

  it('rejects images wider/taller than 4096px', async () => {
    const bitmap = { width: 5000, height: 32 } as ImageBitmap;
    (globalThis as { createImageBitmap?: CreateBitmap }).createImageBitmap = vi
      .fn()
      .mockResolvedValue(bitmap) as unknown as CreateBitmap;
    await expect(decodeQrFile(new Blob(['wide'], { type: 'image/png' }))).rejects.toThrow(
      /4096/,
    );
  });

  it('rejects images whose decoded pixel buffer exceeds 8MB', async () => {
    const bitmap = { width: 1500, height: 1500 } as ImageBitmap;
    (globalThis as { createImageBitmap?: CreateBitmap }).createImageBitmap = vi
      .fn()
      .mockResolvedValue(bitmap) as unknown as CreateBitmap;
    await expect(decodeQrFile(new Blob(['big'], { type: 'image/png' }))).rejects.toThrow(
      /too large/i,
    );
  });

  it('decodeQrFromImageData ignores bitmaps over the dimension/decompressed caps', () => {
    expect(
      decodeQrFromImageData({
        data: new Uint8ClampedArray(16),
        width: 5000,
        height: 1,
      }),
    ).toBeNull();
  });
});
