import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';
import jsQR from 'jsqr';

import { mockVault, resetMockVault } from '../../test/mockVault.svelte.ts';
import { inspector } from '$lib/shell/inspector.svelte';
import { viewport } from '$lib/shell/viewport.svelte';
import { CAPABILITIES_SEEN_KEY } from '$lib/onboarding/onboardingModel';
import { qrMatrixFromRows, qrRgba, sampleAddress, type QrMatrix } from '$lib/receive/qr';
import type { ChainId } from '$lib/wallet/walletModel';

vi.mock('$lib/vault.svelte', () => ({ vault: mockVault }));

const { default: ReceivePage } = await import('./+page.svelte');

const gotoMock = vi.mocked(goto);

const ADDRESSES: Record<ChainId, string> = {
  btc: sampleAddress('btc'),
  evm: sampleAddress('evm'),
  ltc: sampleAddress('ltc'),
  xmr: sampleAddress('xmr'),
};

function seedAccounts(): void {
  mockVault.connected = true;
  mockVault.initialized = true;
  mockVault.networks = [
    { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true },
    { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true },
    { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', unit: 'LTC', decimals: 8, active: true },
    { id: 'monero', name: 'Monero', symbol: 'XMR', unit: 'XMR', decimals: 12, active: true },
  ];
  mockVault.accounts = (Object.keys(ADDRESSES) as ChainId[]).map((chain) => ({
    id: `${chain}-0`,
    network: { btc: 'bitcoin', evm: 'ethereum', ltc: 'litecoin', xmr: 'monero' }[chain],
    address: ADDRESSES[chain],
    index: 0,
    balance: { confirmed: '0' },
  }));
}

let writeText: ReturnType<typeof vi.fn>;
let originalClipboard: PropertyDescriptor | undefined;

beforeEach(() => {
  localStorage.clear();
  localStorage.setItem(CAPABILITIES_SEEN_KEY, '1');
  resetMockVault();
  seedAccounts();
  gotoMock.mockClear();
  inspector.open = false;
  inspector.fact = null;
  viewport.width = 1440;
  writeText = vi.fn().mockResolvedValue(undefined);
  originalClipboard = Object.getOwnPropertyDescriptor(window.navigator, 'clipboard');
  Object.defineProperty(window.navigator, 'clipboard', {
    value: { writeText },
    configurable: true,
  });
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  viewport.width = 1440;
  inspector.open = false;
  inspector.fact = null;
  localStorage.clear();
  if (originalClipboard) {
    Object.defineProperty(window.navigator, 'clipboard', originalClipboard);
  } else {
    Reflect.deleteProperty(window.navigator, 'clipboard');
  }
});

async function settled(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 12; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

function decodeRenderedQr(container: HTMLElement): string | null {
  const tile = container.querySelector<HTMLElement>('[data-testid="qr"]');
  if (!tile) throw new Error('missing QR tile');
  const size = Number(tile.dataset.modulesSize);
  const matrix: QrMatrix = qrMatrixFromRows(tile.dataset.modules ?? '', size);
  const rgba = qrRgba(matrix);
  const result = jsQR(rgba.data, rgba.width, rgba.height);
  return result ? result.data : null;
}

describe('Receive route — capabilities gate', () => {
  it('redirects to onboarding and renders no address or QR before capabilities are seen', async () => {
    localStorage.clear();
    const { container, queryByTestId } = render(ReceivePage);
    await settled();

    expect(gotoMock).toHaveBeenCalledWith('/onboarding');
    expect(queryByTestId('qr')).toBeNull();
    expect(queryByTestId('receive-address')).toBeNull();
    expect(container.textContent).not.toContain(ADDRESSES.btc);
  });
});

describe('Receive route — address and QR', () => {
  it('decodes the rendered QR to the displayed address byte for byte on every chain', async () => {
    const utils = render(ReceivePage);
    await settled();

    for (const chain of ['btc', 'evm', 'ltc', 'xmr'] as ChainId[]) {
      await fireEvent.click(utils.getByTestId(`chain-${chain}`));
      await tick();

      expect(utils.getByTestId('chain-' + chain)).toHaveAttribute('aria-pressed', 'true');
      const displayed = utils.getByTestId('receive-address').textContent ?? '';
      expect(displayed).toBe(ADDRESSES[chain]);

      const decoded = decodeRenderedQr(utils.container);
      expect(decoded, `jsqr failed to decode the ${chain} QR`).not.toBeNull();
      expect(decoded).toBe(displayed);
      expect(
        Buffer.from(decoded as string, 'utf8').equals(Buffer.from(displayed, 'utf8')),
      ).toBe(true);
    }
  });

  it('switches chains with ArrowLeft/ArrowRight and wraps around', async () => {
    const utils = render(ReceivePage);
    await settled();
    expect(utils.getByTestId('receive-address').textContent).toBe(ADDRESSES.btc);

    await fireEvent.keyDown(window, { key: 'ArrowRight' });
    await tick();
    expect(utils.getByTestId('chain-evm')).toHaveAttribute('aria-pressed', 'true');
    expect(utils.getByTestId('receive-address').textContent).toBe(ADDRESSES.evm);

    await fireEvent.keyDown(window, { key: 'ArrowLeft' });
    await tick();
    expect(utils.getByTestId('chain-btc')).toHaveAttribute('aria-pressed', 'true');

    await fireEvent.keyDown(window, { key: 'ArrowLeft' });
    await tick();
    expect(utils.getByTestId('chain-xmr')).toHaveAttribute('aria-pressed', 'true');
    expect(utils.getByTestId('receive-address').textContent).toBe(ADDRESSES.xmr);
  });

  it('uses the 200px QR on phone widths and 240px on desktop', async () => {
    const utils = render(ReceivePage);
    await settled();
    expect(utils.getByTestId('qr').dataset.size).toBe('240');

    viewport.width = 390;
    await tick();
    expect(utils.getByTestId('qr').dataset.size).toBe('200');

    viewport.width = 1440;
    await tick();
    expect(utils.getByTestId('qr').dataset.size).toBe('240');
  });

  it('shows no XMR read-only sentence for Monero and its verified trust chip', async () => {
    const utils = render(ReceivePage);
    await settled();
    expect(utils.queryByTestId('xmr-read-only')).toBeNull();

    await fireEvent.click(utils.getByTestId('chain-xmr'));
    await tick();
    expect(utils.queryByTestId('xmr-read-only')).toBeNull();
    expect(utils.container.textContent).not.toContain(
      'Sending is not available in this release.',
    );
    expect(utils.getByLabelText('XMR send: Verified, show evidence')).toBeInTheDocument();

    await fireEvent.click(utils.getByTestId('chain-btc'));
    await tick();
    expect(utils.queryByTestId('xmr-read-only')).toBeNull();
  });
});

describe('Receive route — copy', () => {
  it('copies on click, swaps the label to Copied and reverts after two seconds', async () => {
    const utils = render(ReceivePage);
    await settled();
    const displayed = utils.getByTestId('receive-address').textContent ?? '';
    expect(displayed).toBe(ADDRESSES.btc);

    vi.useFakeTimers();
    await fireEvent.click(utils.getByRole('button', { name: 'Copy' }));
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
      await tick();
    });

    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText).toHaveBeenCalledWith(displayed);
    expect(utils.getByRole('button', { name: 'Copied' })).toBeInTheDocument();

    await act(async () => {
      vi.advanceTimersByTime(1999);
    });
    expect(utils.getByRole('button', { name: 'Copied' })).toBeInTheDocument();

    await act(async () => {
      vi.advanceTimersByTime(1);
      await Promise.resolve();
      await tick();
    });
    expect(utils.getByRole('button', { name: 'Copy' })).toBeInTheDocument();
  });

  it('copies on the C key', async () => {
    const utils = render(ReceivePage);
    await settled();

    await fireEvent.keyDown(window, { key: 'c' });
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
      await tick();
    });

    expect(writeText).toHaveBeenCalledWith(ADDRESSES.btc);
    expect(utils.getByRole('button', { name: 'Copied' })).toBeInTheDocument();
  });
});

describe('Receive route — states', () => {
  it('shows a loading square with no address while the store is not ready', async () => {
    mockVault.initialized = false;
    const utils = render(ReceivePage);
    await settled();

    expect(utils.getByTestId('qr-loading')).toBeInTheDocument();
    expect(utils.queryByTestId('qr')).toBeNull();
    expect(utils.queryByTestId('receive-address')).toBeNull();
    expect(utils.queryByRole('button', { name: 'Copy' })).toBeNull();
  });

  it('shows the error sentence when no address can be derived for the chain', async () => {
    mockVault.accounts = mockVault.accounts.filter((a: { network: string }) => a.network === 'bitcoin');
    const utils = render(ReceivePage);
    await settled();

    await fireEvent.click(utils.getByTestId('chain-evm'));
    await tick();

    expect(utils.getByTestId('receive-error').textContent).toBe("Couldn't derive address.");
    expect(utils.queryByTestId('qr')).toBeNull();
    expect(utils.queryByTestId('receive-address')).toBeNull();
    expect(utils.queryByRole('button', { name: 'Copy' })).toBeNull();
  });

  it('keeps showing the address with the offline banner when disconnected', async () => {
    mockVault.connected = false;
    const utils = render(ReceivePage);
    await settled();

    expect(utils.getByTestId('receive-address').textContent).toBe(ADDRESSES.btc);
    expect(utils.getByTestId('qr')).toBeInTheDocument();
    expect(utils.getByRole('status').textContent).toContain('Offline — balances may be stale.');
  });
});

describe('Receive route — trust chip', () => {
  it('opens the shared evidence panel with the send fact for the selected chain', async () => {
    const utils = render(ReceivePage);
    await settled();

    expect(utils.getByTestId('receive-trust-row')).toBeInTheDocument();
    await fireEvent.click(utils.getByLabelText('BTC send: Verified, show evidence'));
    expect(inspector.open).toBe(true);
    expect(inspector.fact?.id).toBe('btc:broadcast');
    expect(inspector.fact?.state).toBe('verified');

    await fireEvent.click(utils.getByTestId('chain-xmr'));
    await tick();
    await fireEvent.click(utils.getByLabelText('XMR send: Verified, show evidence'));
    expect(inspector.open).toBe(true);
    expect(inspector.fact?.id).toBe('xmr:broadcast');
    expect(inspector.fact?.state).toBe('verified');
    expect(inspector.fact?.summary).toBe('Verified');
  });
});
