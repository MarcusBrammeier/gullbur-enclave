import { describe, it, expect, afterEach } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';
import jsQR from 'jsqr';

import QrCode from './QrCode.svelte';
import {
  mutateMatrix,
  qrMatrix,
  qrMatrixFromRows,
  qrModulesAttr,
  qrPath,
  qrRgba,
  sampleAddress,
  type QrMatrix,
} from './qr';
import {
  ADDRESS_ERROR_TEXT,
  RECEIVE_CHAIN_ORDER,
  addressForChain,
  adjacentChain,
  deriveAddressState,
} from './receiveModel';
import type { ChainId } from '../wallet/walletModel';

afterEach(cleanup);

function decodeMatrix(matrix: QrMatrix): string | null {
  const rgba = qrRgba(matrix);
  const result = jsQR(rgba.data, rgba.width, rgba.height);
  return result ? result.data : null;
}

function renderedMatrix(container: HTMLElement): QrMatrix {
  const tile = container.querySelector<HTMLElement>('[data-testid="qr"]');
  if (!tile) throw new Error('missing QR tile');
  const size = Number(tile.dataset.modulesSize);
  const rows = tile.dataset.modules ?? '';
  return qrMatrixFromRows(rows, size);
}

/** Flatten a 10x10 block over the top-left finder pattern: decoding must fail. */
function breakFinder(matrix: QrMatrix): QrMatrix {
  const modules = matrix.modules.map((row, r) =>
    row.map((on, c) => (r < 10 && c < 10 ? false : on)),
  );
  return { size: matrix.size, modules };
}

describe('QR matrix and inline SVG render', () => {
  it('encodes each chain sample address so jsQR decodes it back byte for byte', () => {
    for (const chain of RECEIVE_CHAIN_ORDER) {
      const address = sampleAddress(chain);
      const { container, unmount } = render(QrCode, { props: { value: address } });
      const matrix = renderedMatrix(container);
      const decoded = decodeMatrix(matrix);
      expect(decoded, `jsqr failed to decode the ${chain} QR`).not.toBeNull();
      expect(decoded).toBe(address);
      expect(
        Buffer.from(decoded as string, 'utf8').equals(Buffer.from(address, 'utf8')),
      ).toBe(true);
      unmount();
    }
  });

  it('decodes a long bech32 address byte for byte', () => {
    const longBech32 = 'bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3';
    const { container } = render(QrCode, { props: { value: longBech32 } });
    const decoded = decodeMatrix(renderedMatrix(container));
    expect(decoded).toBe(longBech32);
    expect(
      Buffer.from(decoded as string, 'utf8').equals(Buffer.from(longBech32, 'utf8')),
    ).toBe(true);
  });

  it('guards that decoding is real: a matrix with a broken finder does not yield the address', () => {
    const address = sampleAddress('btc');
    const { container } = render(QrCode, { props: { value: address } });
    const matrix = renderedMatrix(container);
    const broken = breakFinder(matrix);
    expect(decodeMatrix(broken)).not.toBe(address);
    const single = mutateMatrix(matrix, 0, 0);
    expect(qrModulesAttr(single)).not.toBe(qrModulesAttr(matrix));
  });

  it('renders the exact encoded matrix as data attributes, an inline SVG path and no canvas', () => {
    const address = sampleAddress('xmr');
    const { container, getByTestId } = render(QrCode, { props: { value: address, size: 200 } });
    const tile = getByTestId('qr');
    const expected = qrMatrix(address);
    expect(tile.dataset.size).toBe('200');
    expect(Number(tile.dataset.modulesSize)).toBe(expected.size);
    expect(tile.dataset.modules).toBe(qrModulesAttr(expected));
    expect(renderedMatrix(container)).toEqual(expected);
    expect(container.querySelector('canvas')).toBeNull();
    const path = container.querySelector('svg path');
    expect(path?.getAttribute('d')).toBe(qrPath(expected));
    expect(path?.getAttribute('d')?.startsWith('M')).toBe(true);
    expect(container.querySelector('svg')?.getAttribute('viewBox')).toBe(
      `0 0 ${expected.size} ${expected.size}`,
    );
  });

  it('defaults to the 240 tile and honours 200', () => {
    const a = render(QrCode, { props: { value: sampleAddress('btc') } });
    expect(a.getByTestId('qr').dataset.size).toBe('240');
    a.unmount();
    const b = render(QrCode, { props: { value: sampleAddress('btc'), size: 200 } });
    expect(b.getByTestId('qr').dataset.size).toBe('200');
  });
});

describe('sampleAddress', () => {
  it('returns distinct well-formed public sample addresses for each chain', () => {
    const btc = sampleAddress('btc');
    const evm = sampleAddress('evm');
    const ltc = sampleAddress('ltc');
    const xmr = sampleAddress('xmr');

    expect(btc).toMatch(/^bc1q[0-9a-z]{38}$/);
    expect(ltc).toMatch(/^ltc1q[0-9a-z]{38}$/);
    expect(evm).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(xmr).toHaveLength(95);
    expect(xmr).toMatch(/^[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}$/);
    expect(new Set([btc, evm, ltc, xmr]).size).toBe(4);
  });
});

describe('receiveModel', () => {
  const accounts = [
    { network: 'bitcoin-testnet', address: 'tb1qbtc' },
    { network: 'ethereum-sepolia', address: '0xevm1' },
    { network: 'polygon', address: '0xevm2' },
    { network: 'litecoin-testnet', address: 'tltc1qltc' },
    { network: 'monero-stagenet', address: '5xmr' },
  ];

  it('keeps the design chain order btc, evm, ltc, xmr', () => {
    expect(RECEIVE_CHAIN_ORDER).toEqual(['btc', 'evm', 'ltc', 'xmr']);
  });

  it('resolves an address per chain family, including testnets and EVM L2s', () => {
    expect(addressForChain(accounts, 'btc')).toBe('tb1qbtc');
    expect(addressForChain(accounts, 'evm')).toBe('0xevm1');
    expect(addressForChain(accounts, 'ltc')).toBe('tltc1qltc');
    expect(addressForChain(accounts, 'xmr')).toBe('5xmr');
    expect(addressForChain([], 'btc')).toBeNull();
    expect(addressForChain([{ network: 'bitcoin', address: '   ' }], 'btc')).toBeNull();
  });

  it('steps and wraps around the chain order', () => {
    expect(adjacentChain('btc', 1)).toBe('evm');
    expect(adjacentChain('xmr', 1)).toBe('btc');
    expect(adjacentChain('btc', -1)).toBe('xmr');
    expect(adjacentChain('ltc', -1)).toBe('evm');
  });

  it('derives ok, loading and error states', () => {
    expect(deriveAddressState(accounts, 'btc', true)).toEqual({ state: 'ok', address: 'tb1qbtc' });
    expect(deriveAddressState(accounts, 'btc', false)).toEqual({ state: 'loading', address: '' });
    expect(deriveAddressState([], 'btc', false)).toEqual({ state: 'loading', address: '' });
    expect(deriveAddressState([], 'btc', true)).toEqual({ state: 'error', address: '' });
    expect(deriveAddressState([{ network: 'bitcoin', address: 'bc1' }], 'xmr', true)).toEqual({
      state: 'error',
      address: '',
    });
    expect(ADDRESS_ERROR_TEXT).toBe("Couldn't derive address.");
  });
});

describe('sample chain ids', () => {
  it('covers all four chain ids', () => {
    const chains: ChainId[] = ['btc', 'evm', 'ltc', 'xmr'];
    expect(chains.map((chain) => sampleAddress(chain)).every(Boolean)).toBe(true);
  });
});
