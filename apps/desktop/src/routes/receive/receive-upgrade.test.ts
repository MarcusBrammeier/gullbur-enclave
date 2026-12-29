import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import jsQR from 'jsqr';

import { mockVault, resetMockVault } from '../../test/mockVault.svelte.ts';
import { inspector } from '$lib/shell/inspector.svelte';
import { viewport } from '$lib/shell/viewport.svelte';
import { CAPABILITIES_SEEN_KEY } from '$lib/onboarding/onboardingModel';
import { qrMatrixFromRows, qrRgba, sampleAddress, type QrMatrix } from '$lib/receive/qr';
import type { ChainId } from '$lib/wallet/walletModel';

vi.mock('$lib/vault.svelte', () => ({ vault: mockVault }));

const { default: ReceivePage } = await import('./+page.svelte');

const ADDRESSES: Record<ChainId, string> = {
  btc: sampleAddress('btc'),
  evm: sampleAddress('evm'),
  ltc: sampleAddress('ltc'),
  xmr: sampleAddress('xmr'),
};
const BTC_SECOND = 'bc1qsecondaccountaddress00000000000000000000000000';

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
  inspector.open = false;
  inspector.fact = null;
  viewport.width = 1440;
  window.history.replaceState({}, '', '/receive');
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
  vi.restoreAllMocks();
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

async function enterAmount(utils: Awaited<ReturnType<typeof render>>, value: string): Promise<void> {
  const input = utils.getByLabelText('Request amount (optional)') as HTMLInputElement;
  await fireEvent.input(input, { target: { value } });
  await tick();
}

describe('Receive upgrade — account picker', () => {
  it('shows an account picker when a chain has multiple accounts and switches address + QR', async () => {
    mockVault.accounts = [
      ...mockVault.accounts,
      { id: 'btc-1', network: 'bitcoin', address: BTC_SECOND, index: 1, balance: { confirmed: '0' } },
    ];
    const utils = render(ReceivePage);
    await settled();

    expect(utils.getByTestId('receive-account-picker')).toBeInTheDocument();
    expect(utils.getByTestId('receive-address').textContent).toBe(ADDRESSES.btc);
    expect(decodeRenderedQr(utils.container)).toBe(ADDRESSES.btc);

    const select = utils.getByLabelText('Account') as HTMLSelectElement;
    await fireEvent.change(select, { target: { value: 'btc-1' } });
    await settled();

    expect(utils.getByTestId('receive-address').textContent).toBe(BTC_SECOND);
    expect(decodeRenderedQr(utils.container)).toBe(BTC_SECOND);
    expect(utils.getByTestId('receive-account-meta').textContent).toContain('Bitcoin');
  });

  it('hides the picker when the chain has one account', async () => {
    const utils = render(ReceivePage);
    await settled();
    expect(utils.queryByTestId('receive-account-picker')).toBeNull();
  });

  it('pre-selects the account from ?account= query param', async () => {
    mockVault.accounts = [
      ...mockVault.accounts,
      { id: 'btc-1', network: 'bitcoin', address: BTC_SECOND, index: 1, balance: { confirmed: '0' } },
    ];
    window.history.replaceState({}, '', '/receive?account=btc-1');
    const utils = render(ReceivePage);
    await settled();

    expect(utils.getByTestId('receive-address').textContent).toBe(BTC_SECOND);
    expect((utils.getByLabelText('Account') as HTMLSelectElement).value).toBe('btc-1');
  });

  it('shows a watch-only badge for a watch-only account', async () => {
    mockVault.accounts = [
      { id: 'watch-btc', network: 'bitcoin', address: ADDRESSES.btc, index: 0, watch_only: true, balance: { confirmed: '0' } },
    ];
    const utils = render(ReceivePage);
    await settled();
    expect(utils.getByTestId('receive-account-badge').textContent).toContain('Watch-only');
  });

  it('shows a hardware read-only badge for a Ledger account', async () => {
    mockVault.accounts = [
      {
        id: 'hw-evm',
        network: 'ethereum',
        address: ADDRESSES.evm,
        index: 0,
        hardware: { kind: 'ledger', path: "m/44'/60'/0'/0/0", pubkey: '02ff' },
        balance: { confirmed: '0' },
      },
    ];
    const utils = render(ReceivePage);
    await settled();
    await fireEvent.click(utils.getByTestId('chain-evm'));
    await settled();
    expect(utils.getByTestId('receive-account-badge').textContent).toContain('Hardware');
    expect(utils.getByTestId('receive-account-badge').textContent).toContain('Read-only');
  });
});

describe('Receive upgrade — payment URI builder', () => {
  it('encodes a BIP-21 bitcoin URI into the QR when an amount is entered', async () => {
    const utils = render(ReceivePage);
    await settled();
    await enterAmount(utils, '0.001');

    expect(decodeRenderedQr(utils.container)).toBe(`bitcoin:${ADDRESSES.btc}?amount=0.001`);
    expect(utils.getByTestId('receive-address').textContent).toBe(ADDRESSES.btc);
  });

  it('encodes a litecoin URI after switching chains', async () => {
    const utils = render(ReceivePage);
    await settled();
    await fireEvent.click(utils.getByTestId('chain-ltc'));
    await tick();
    await enterAmount(utils, '2');

    expect(decodeRenderedQr(utils.container)).toBe(`litecoin:${ADDRESSES.ltc}?amount=2`);
  });

  it('encodes an EIP-681 ethereum URI with value in wei', async () => {
    const utils = render(ReceivePage);
    await settled();
    await fireEvent.click(utils.getByTestId('chain-evm'));
    await tick();
    await enterAmount(utils, '0.5');

    expect(decodeRenderedQr(utils.container)).toBe(
      `ethereum:${ADDRESSES.evm}?value=500000000000000000`,
    );
  });

  it('encodes a monero URI with tx_amount', async () => {
    const utils = render(ReceivePage);
    await settled();
    await fireEvent.click(utils.getByTestId('chain-xmr'));
    await tick();
    await enterAmount(utils, '0.25');

    expect(decodeRenderedQr(utils.container)).toBe(`monero:${ADDRESSES.xmr}?tx_amount=0.25`);
  });

  it('keeps the bare address in the QR when the amount is cleared or invalid', async () => {
    const utils = render(ReceivePage);
    await settled();
    await enterAmount(utils, '0.001');
    expect(decodeRenderedQr(utils.container)).toContain('bitcoin:');

    await enterAmount(utils, 'abc');
    expect(decodeRenderedQr(utils.container)).toBe(ADDRESSES.btc);
  });

  it('reads ?chain= and ?amount= deep links and prefills the builder', async () => {
    window.history.replaceState({}, '', '/receive?chain=ltc&amount=2');
    const utils = render(ReceivePage);
    await settled();

    expect(utils.getByTestId('chain-ltc')).toHaveAttribute('aria-pressed', 'true');
    expect((utils.getByLabelText('Request amount (optional)') as HTMLInputElement).value).toBe('2');
    expect(decodeRenderedQr(utils.container)).toBe(`litecoin:${ADDRESSES.ltc}?amount=2`);
  });
});

describe('Receive upgrade — PNG download and copy', () => {
  it('downloads a PNG rendered from the QR matrix', async () => {
    const fillRect = vi.fn();
    const getContext = vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
      fillStyle: '',
      fillRect,
    } as unknown as CanvasRenderingContext2D);
    const toDataURL = vi
      .spyOn(HTMLCanvasElement.prototype, 'toDataURL')
      .mockReturnValue('data:image/png;base64,AAAA');
    let clickedDownload = '';
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      clickedDownload = this.download;
    });

    const utils = render(ReceivePage);
    await settled();
    await fireEvent.click(utils.getByRole('button', { name: 'Download PNG' }));
    await tick();

    expect(getContext).toHaveBeenCalledWith('2d');
    expect(fillRect).toHaveBeenCalled();
    expect(toDataURL).toHaveBeenCalledWith('image/png');
    expect(clickedDownload).toBe('gullbur-btc-bc1qar0s.png');
  });

  it('hides the PNG button when no address is available', async () => {
    mockVault.accounts = mockVault.accounts.filter((a: { network: string }) => a.network === 'bitcoin');
    const utils = render(ReceivePage);
    await settled();
    await fireEvent.click(utils.getByTestId('chain-evm'));
    await settled();

    expect(utils.getByTestId('receive-error')).toBeInTheDocument();
    expect(utils.queryByRole('button', { name: 'Download PNG' })).toBeNull();
  });

  it('CopyButton copies the address and announces it politely', async () => {
    const utils = render(ReceivePage);
    await settled();
    await fireEvent.click(utils.getByRole('button', { name: 'Copy' }));
    await settled();

    expect(writeText).toHaveBeenCalledWith(ADDRESSES.btc);
    expect(utils.getByText('Copied to clipboard')).toBeInTheDocument();
    expect(utils.getByRole('button', { name: 'Copied' })).toBeInTheDocument();
  });

  it('still copies on the C shortcut and announces it', async () => {
    const utils = render(ReceivePage);
    await settled();
    await fireEvent.keyDown(window, { key: 'c' });
    await settled();

    expect(writeText).toHaveBeenCalledWith(ADDRESSES.btc);
    expect(utils.getByText('Copied to clipboard')).toBeInTheDocument();
  });
});

describe('Receive upgrade — offline freshness', () => {
  it('passes a real lastUpdated timestamp to the OfflineBanner', async () => {
    mockVault.connected = false;
    const utils = render(ReceivePage);
    await settled();

    const status = utils.getByRole('status').textContent ?? '';
    expect(status).toContain('Offline — balances may be stale.');
    expect(status).toMatch(/Last updated \d{2}:\d{2}\./);
  });
});
