import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

const mocks = vi.hoisted(() => ({
  replaceMock: vi.fn(),
  mockVault: { networks: [] as unknown[] },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  replaceTransaction: mocks.replaceMock,
}));

import SpeedUpCard from './SpeedUpCard.svelte';
import { RBF_NETWORKS } from './speedUpModel';

const TX_HEX = '020000000001' + 'ab'.repeat(50);
const REPLACEMENT_HEX = '020000000001' + 'cd'.repeat(50);
const TXID = 'ef'.repeat(32);

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

const originalClipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');

beforeEach(() => {
  mocks.replaceMock.mockReset();
});

afterEach(() => {
  cleanup();
  if (originalClipboard) {
    Object.defineProperty(navigator, 'clipboard', originalClipboard);
  } else {
    delete (navigator as unknown as { clipboard?: unknown }).clipboard;
  }
});

describe('SpeedUpCard — form defaults and RBF copy', () => {
  it('lists the BTC/LTC RBF networks, defaults broadcast on and explains the RBF limit', () => {
    const { getByLabelText, getByTestId, getByRole, queryByRole } = render(SpeedUpCard);

    const network = getByLabelText('Network') as HTMLSelectElement;
    expect(network.value).toBe('bitcoin');
    for (const entry of RBF_NETWORKS) {
      expect(getByRole('option', { name: entry.label })).toBeInTheDocument();
    }
    expect(queryByRole('option', { name: 'Ethereum' })).not.toBeInTheDocument();

    const broadcast = getByTestId('speedup-broadcast') as HTMLInputElement;
    expect(broadcast.checked).toBe(true);
    expect(getByLabelText('Broadcast replacement')).toBeInTheDocument();
    expect(getByTestId('speedup-rbf-note').textContent).toContain(
      'Only unconfirmed transactions that signal replace-by-fee (RBF) can be bumped',
    );
    expect(getByLabelText('Fee rate (sat/vB, optional)')).toBeInTheDocument();
  });

  it('rejects invalid transaction hex and fee rates before calling the vault', async () => {
    const { getByLabelText, getByTestId } = render(SpeedUpCard);
    const tx = getByLabelText('Transaction hex');

    await fireEvent.input(tx, { target: { value: 'zz' } });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();
    expect(getByTestId('speedup-error').textContent).toContain('hex characters');
    expect(mocks.replaceMock).not.toHaveBeenCalled();

    await fireEvent.input(tx, { target: { value: `0x${TX_HEX}` } });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();
    expect(getByTestId('speedup-error').textContent).toContain('without a 0x prefix');
    expect(mocks.replaceMock).not.toHaveBeenCalled();

    await fireEvent.input(tx, { target: { value: TX_HEX } });
    await fireEvent.input(getByLabelText('Fee rate (sat/vB, optional)'), { target: { value: '0' } });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();
    expect(getByTestId('speedup-error').textContent).toContain('greater than zero');
    expect(mocks.replaceMock).not.toHaveBeenCalled();
  });
});

describe('SpeedUpCard — replacement results', () => {
  it('sends network, tx_hex, fee_rate and broadcast:true and shows txid + hex', async () => {
    mocks.replaceMock.mockResolvedValue({
      replacement_tx_hex: REPLACEMENT_HEX,
      broadcasted: true,
      txid: TXID,
      network: 'bitcoin',
    });
    const { getByLabelText, getByTestId } = render(SpeedUpCard);

    await fireEvent.input(getByLabelText('Transaction hex'), { target: { value: ` ${TX_HEX} ` } });
    await fireEvent.input(getByLabelText('Fee rate (sat/vB, optional)'), {
      target: { value: '12.5' },
    });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();

    expect(mocks.replaceMock).toHaveBeenCalledWith({
      network: 'bitcoin',
      tx_hex: TX_HEX,
      fee_rate: 12.5,
      broadcast: true,
    });
    expect(getByTestId('speedup-result')).toBeInTheDocument();
    expect(getByTestId('speedup-broadcasted').textContent).toBe('Broadcast');
    expect(getByTestId('speedup-txid').textContent).toBe(TXID);
    expect(getByTestId('speedup-replacement-hex').textContent).toBe(REPLACEMENT_HEX);
    expect(getByTestId('speedup-broadcast-note').textContent).toContain('was broadcast');
  });

  it('omits fee_rate when blank and supports broadcast:false without a txid', async () => {
    mocks.replaceMock.mockResolvedValue({
      replacement_tx_hex: REPLACEMENT_HEX,
      broadcasted: false,
      network: 'litecoin-testnet4',
    });
    const { getByLabelText, getByTestId, queryByTestId } = render(SpeedUpCard);

    await fireEvent.change(getByLabelText('Network'), { target: { value: 'litecoin-testnet4' } });
    await fireEvent.input(getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.click(getByTestId('speedup-broadcast'));
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();

    expect(mocks.replaceMock).toHaveBeenCalledWith({
      network: 'litecoin-testnet4',
      tx_hex: TX_HEX,
      broadcast: false,
    });
    expect(mocks.replaceMock.mock.calls[0][0]).not.toHaveProperty('fee_rate');
    expect(getByTestId('speedup-broadcasted').textContent).toBe('Not broadcast');
    expect(getByTestId('speedup-broadcast-note').textContent).toContain('was not broadcast');
    expect(getByTestId('speedup-replacement-hex').textContent).toBe(REPLACEMENT_HEX);
    expect(queryByTestId('speedup-txid')).not.toBeInTheDocument();
  });

  it('copies the replacement txid and hex to the clipboard', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });
    mocks.replaceMock.mockResolvedValue({
      replacement_tx_hex: REPLACEMENT_HEX,
      broadcasted: true,
      txid: TXID,
      network: 'bitcoin',
    });
    const { getByLabelText, getByTestId } = render(SpeedUpCard);

    await fireEvent.input(getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();

    await fireEvent.click(getByTestId('speedup-copy-txid'));
    await flush();
    expect(writeText).toHaveBeenCalledWith(TXID);
    expect(getByTestId('speedup-copy-txid').textContent).toBe('Copied');

    await fireEvent.click(getByTestId('speedup-copy-hex'));
    await flush();
    expect(writeText).toHaveBeenCalledWith(REPLACEMENT_HEX);
    expect(getByTestId('speedup-copy-hex').textContent).toBe('Copied');
  });
});

describe('SpeedUpCard — error states', () => {
  it('explains that a non-RBF transaction cannot be bumped', async () => {
    mocks.replaceMock.mockRejectedValue(
      new Error('Fee bump failed: transaction does not signal replace-by-fee'),
    );
    const { getByLabelText, getByTestId, queryByTestId } = render(SpeedUpCard);

    await fireEvent.input(getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();

    const error = getByTestId('speedup-error').textContent ?? '';
    expect(error).toContain('replace-by-fee');
    expect(error).toContain('Only unconfirmed RBF-signalling transactions can be bumped');
    expect(queryByTestId('speedup-result')).not.toBeInTheDocument();
  });

  it('surfaces a denied approval with the original transaction unchanged', async () => {
    mocks.replaceMock.mockRejectedValue(new Error('User denied: not now'));
    const { getByLabelText, getByTestId } = render(SpeedUpCard);

    await fireEvent.input(getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();

    const error = getByTestId('speedup-error').textContent ?? '';
    expect(error).toContain('Fee bump not approved');
    expect(error).toContain('User denied: not now');
    expect(error).toContain('original transaction is unchanged');
  });
});
