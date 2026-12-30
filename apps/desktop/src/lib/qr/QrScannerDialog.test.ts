import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

const { decodeQrFileMock } = vi.hoisted(() => ({ decodeQrFileMock: vi.fn() }));

vi.mock('./qrImage', () => ({ decodeQrFile: decodeQrFileMock }));

import QrScannerDialog from './QrScannerDialog.svelte';

const PAYLOAD = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function settle(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 6; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

describe('QrScannerDialog', () => {
  it('renders the dialog with a file input and paste affordance when open', async () => {
    const { getByTestId, getByRole } = render(QrScannerDialog, {
      props: { open: true, onscan: vi.fn() },
    });
    await settle();

    expect(getByTestId('qr-scanner-dialog')).toBeInTheDocument();
    expect(getByTestId('qr-file-input')).toHaveAttribute('type', 'file');
    expect(getByTestId('qr-file-input')).toHaveAttribute('accept', 'image/*');
    expect(getByRole('button', { name: /Paste image/ })).toBeInTheDocument();
  });

  it('decodes an uploaded QR image file and forwards the payload', async () => {
    decodeQrFileMock.mockResolvedValue(PAYLOAD);
    const onscan = vi.fn();
    const { getByTestId } = render(QrScannerDialog, {
      props: { open: true, onscan },
    });
    await settle();

    const input = getByTestId('qr-file-input') as HTMLInputElement;
    const file = new File(['qr'], 'qr.png', { type: 'image/png' });
    Object.defineProperty(input, 'files', { value: [file], configurable: true });
    await fireEvent.change(input);
    await settle();

    expect(decodeQrFileMock).toHaveBeenCalledTimes(1);
    expect(onscan).toHaveBeenCalledWith(PAYLOAD);
  });

  it('shows an error when the image has no QR code', async () => {
    decodeQrFileMock.mockResolvedValue(null);
    const onscan = vi.fn();
    const { getByTestId } = render(QrScannerDialog, {
      props: { open: true, onscan },
    });
    await settle();

    const input = getByTestId('qr-file-input') as HTMLInputElement;
    const file = new File(['blank'], 'blank.png', { type: 'image/png' });
    Object.defineProperty(input, 'files', { value: [file], configurable: true });
    await fireEvent.change(input);
    await settle();

    expect(getByTestId('qr-scanner-error').textContent).toContain('No QR code found');
    expect(onscan).not.toHaveBeenCalled();
  });

  it('shows an error when the image cannot be read', async () => {
    decodeQrFileMock.mockRejectedValue(new Error('decode failed'));
    const onscan = vi.fn();
    const { getByTestId } = render(QrScannerDialog, {
      props: { open: true, onscan },
    });
    await settle();

    const input = getByTestId('qr-file-input') as HTMLInputElement;
    const file = new File(['bad'], 'bad.png', { type: 'image/png' });
    Object.defineProperty(input, 'files', { value: [file], configurable: true });
    await fireEvent.change(input);
    await settle();

    expect(getByTestId('qr-scanner-error').textContent).toContain('Could not read');
    expect(onscan).not.toHaveBeenCalled();
  });

  it('accepts a pasted address / payment URI text', async () => {
    const onscan = vi.fn();
    render(QrScannerDialog, { props: { open: true, onscan } });
    await settle();

    const paste = new Event('paste', { bubbles: true }) as ClipboardEvent;
    Object.defineProperty(paste, 'clipboardData', {
      value: {
        files: [],
        items: [],
        getData: () => `bitcoin:${PAYLOAD}?amount=0.001`,
      },
    });
    await act(async () => {
      window.dispatchEvent(paste);
      await tick();
    });

    expect(onscan).toHaveBeenCalledWith(`bitcoin:${PAYLOAD}?amount=0.001`);
  });

  it('ignores paste events while closed', async () => {
    const onscan = vi.fn();
    render(QrScannerDialog, { props: { open: false, onscan } });
    await settle();

    const paste = new Event('paste', { bubbles: true }) as ClipboardEvent;
    Object.defineProperty(paste, 'clipboardData', {
      value: { files: [], items: [], getData: () => PAYLOAD },
    });
    await act(async () => {
      window.dispatchEvent(paste);
      await tick();
    });

    expect(onscan).not.toHaveBeenCalled();
  });

  it('closes via Escape and reports through onclose', async () => {
    const onclose = vi.fn();
    const { queryByTestId } = render(QrScannerDialog, {
      props: { open: true, onscan: vi.fn(), onclose },
    });
    await settle();
    expect(queryByTestId('qr-scanner-dialog')).toBeInTheDocument();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await settle();

    expect(onclose).toHaveBeenCalledTimes(1);
    expect(queryByTestId('qr-scanner-dialog')).toBeNull();
  });

  it('reads an image from the clipboard when Paste image is clicked', async () => {
    decodeQrFileMock.mockResolvedValue(PAYLOAD);
    const onscan = vi.fn();
    const blob = new Blob(['img'], { type: 'image/png' });
    const originalClipboard = Object.getOwnPropertyDescriptor(window.navigator, 'clipboard');
    Object.defineProperty(window.navigator, 'clipboard', {
      value: {
        read: vi.fn().mockResolvedValue([
          { types: ['image/png'], getType: vi.fn().mockResolvedValue(blob) },
        ]),
      },
      configurable: true,
    });

    try {
      const { getByTestId } = render(QrScannerDialog, {
        props: { open: true, onscan },
      });
      await settle();
      await fireEvent.click(getByTestId('qr-paste-image'));
      await settle();

      expect(onscan).toHaveBeenCalledWith(PAYLOAD);
    } finally {
      if (originalClipboard) {
        Object.defineProperty(window.navigator, 'clipboard', originalClipboard);
      } else {
        Reflect.deleteProperty(window.navigator, 'clipboard');
      }
    }
  });
});
