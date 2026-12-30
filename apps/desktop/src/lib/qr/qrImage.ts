/**
 * Camera-less QR image decoding (P1c).
 *
 * The Send recipient field opens a scanner dialog that reads an image file or
 * a pasted image and decodes it with the existing `platform.decodeQr` (jsQR)
 * helper. No camera is requested.
 */
import { decodeQrBitmap } from '$lib/platform';

/** Hard caps so a hostile image cannot exhaust memory before jsQR runs. */
export const MAX_QR_IMAGE_DIMENSION = 4096;
export const MAX_QR_IMAGE_BYTES = 8 * 1024 * 1024;

export interface QrImageData {
  data: Uint8ClampedArray;
  width: number;
  height: number;
}

/** Decode a QR code from an ImageData-shaped bitmap; null when none is found. */
export function decodeQrFromImageData(image: QrImageData): string | null {
  if (!image || image.width <= 0 || image.height <= 0) return null;
  if (image.width > MAX_QR_IMAGE_DIMENSION || image.height > MAX_QR_IMAGE_DIMENSION) return null;
  if (image.width * image.height * 4 > MAX_QR_IMAGE_BYTES) return null;
  if (!image.data || image.data.length < image.width * image.height * 4) return null;
  return decodeQrBitmap({ data: image.data, width: image.width, height: image.height });
}

type ImageSource = CanvasImageSource & { width: number; height: number };

async function loadImageSource(file: Blob): Promise<ImageSource> {
  const scope = globalThis as unknown as {
    createImageBitmap?: (blob: Blob) => Promise<ImageBitmap>;
  };
  if (typeof scope.createImageBitmap === 'function') {
    const bitmap = await scope.createImageBitmap(file);
    return bitmap as unknown as ImageSource;
  }
  if (
    typeof Image === 'undefined' ||
    typeof URL === 'undefined' ||
    typeof URL.createObjectURL !== 'function'
  ) {
    throw new Error('Image decoding unavailable');
  }
  const url = URL.createObjectURL(file);
  try {
    const image = new Image();
    await new Promise<void>((resolve, reject) => {
      image.onload = () => resolve();
      image.onerror = () => reject(new Error('Could not load image.'));
      image.src = url;
    });
    return image as unknown as ImageSource;
  } finally {
    URL.revokeObjectURL(url);
  }
}

/** Load an image Blob/File into a canvas and decode its QR payload. */
export async function decodeQrFile(file: Blob): Promise<string | null> {
  if (!file || file.size === 0) return null;
  if (file.size > MAX_QR_IMAGE_BYTES) {
    throw new Error('Image is too large to decode safely (max 8 MB).');
  }
  const source = await loadImageSource(file);
  const width = source.width;
  const height = source.height;
  if (!width || !height) return null;
  if (width > MAX_QR_IMAGE_DIMENSION || height > MAX_QR_IMAGE_DIMENSION) {
    throw new Error(`Image dimensions exceed the ${MAX_QR_IMAGE_DIMENSION}px limit.`);
  }
  if (width * height * 4 > MAX_QR_IMAGE_BYTES) {
    throw new Error('Decoded image is too large to decode safely (max 8 MB).');
  }

  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) throw new Error('Canvas 2D unavailable');
  ctx.drawImage(source, 0, 0);
  const imageData = ctx.getImageData(0, 0, width, height);
  return decodeQrFromImageData({
    data: imageData.data,
    width: imageData.width,
    height: imageData.height,
  });
}
