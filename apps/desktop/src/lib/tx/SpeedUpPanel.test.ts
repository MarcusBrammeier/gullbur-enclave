import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import type { VaultReplaceTransactionResponse } from '$lib/types';
import type { SpeedUpContext } from './speedUpModel';

const mocks = vi.hoisted(() => ({
  replaceMock: vi.fn(),
  mockVault: { networks: [] as unknown[] },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  replaceTransaction: mocks.replaceMock,
}));

import SpeedUpPanel from './SpeedUpPanel.svelte';
import { RBF_NOTE, RBF_PENDING_TEXT, RBF_TIMEOUT_COPY } from './speedUpModel';

const TX_HEX = '020000000001' + 'ab'.repeat(50);
const REPLACEMENT_HEX = '020000000001' + 'cd'.repeat(50);
const TXID = 'ef'.repeat(32);

const CONTEXT: SpeedUpContext = {
  network: 'bitcoin-testnet',
  txid: '1'.repeat(64),
  from: 'tb1qsourceaddress',
  accountIndex: 3,
  accountLabel: 'Test account',
};

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  mocks.replaceMock.mockReset();
});

afterEach(() => {
  cleanup();
});

describe('SpeedUpPanel contextual mode', () => {
  it('prefills the network and source account and keeps the RBF-only copy', () => {
    const { getByTestId, queryByTestId } = render(SpeedUpPanel, { props: { context: CONTEXT } });
    expect(getByTestId('speedup-panel').dataset.mode).toBe('contextual');
    expect(getByTestId('speedup-context-network').textContent).toBe('Bitcoin Testnet');
    expect(getByTestId('speedup-context-account').textContent).toContain('Test account');
    expect(getByTestId('speedup-context-account').textContent).toContain('tb1qsourceaddress');
    expect(getByTestId('speedup-context').textContent).toContain(CONTEXT.txid);
    expect(getByTestId('speedup-rbf-note').textContent).toBe(RBF_NOTE);
    expect(queryByTestId('speedup-network')).toBeNull();
  });

  it('validates the pasted transaction hex and fee rate before calling replace_transaction', async () => {
    const { getByTestId, getByLabelText } = render(SpeedUpPanel, { props: { context: CONTEXT } });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();
    expect(getByTestId('speedup-error').textContent).toContain('Paste the signed transaction hex.');
    expect(mocks.replaceMock).not.toHaveBeenCalled();

    await fireEvent.input(getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.input(getByLabelText('Fee rate (sat/vB, optional)'), { target: { value: '-2' } });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();
    expect(getByTestId('speedup-error').textContent).toContain('positive number in sat/vB');
    expect(mocks.replaceMock).not.toHaveBeenCalled();
  });

  it('submits network, hex, fee rate, broadcast and the source account_index', async () => {
    mocks.replaceMock.mockResolvedValue({
      replacement_tx_hex: REPLACEMENT_HEX,
      broadcasted: true,
      txid: TXID,
      network: 'bitcoin-testnet',
    } satisfies VaultReplaceTransactionResponse);
    const onreplaced = vi.fn();
    const { getByTestId, getByLabelText } = render(SpeedUpPanel, {
      props: { context: CONTEXT, onreplaced },
    });

    await fireEvent.input(getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.input(getByLabelText('Fee rate (sat/vB, optional)'), {
      target: { value: '15' },
    });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();

    expect(mocks.replaceMock).toHaveBeenCalledWith({
      network: 'bitcoin-testnet',
      tx_hex: TX_HEX,
      fee_rate: 15,
      broadcast: true,
      account_index: 3,
    });
    expect(onreplaced).toHaveBeenCalledWith(
      expect.objectContaining({ txid: TXID, broadcasted: true }),
    );
    expect(getByTestId('speedup-result')).toBeInTheDocument();
    expect(getByTestId('speedup-txid').textContent).toBe(TXID);
    expect(getByTestId('speedup-broadcasted').textContent).toBe('Broadcast');
    expect(getByTestId('speedup-broadcast-note').textContent).toContain('was broadcast');
  });

  it('shows a pending status while the approval-gated call is in flight', async () => {
    let resolveCall: (value: VaultReplaceTransactionResponse) => void = () => {};
    mocks.replaceMock.mockReturnValue(
      new Promise<VaultReplaceTransactionResponse>((resolve) => {
        resolveCall = resolve;
      }),
    );
    const { getByTestId, getByLabelText } = render(SpeedUpPanel, { props: { context: CONTEXT } });
    await fireEvent.input(getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();

    const submit = getByTestId('speedup-submit') as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    expect(submit.textContent).toBe('Replacing…');
    expect(getByTestId('speedup-pending').textContent).toBe(RBF_PENDING_TEXT);
    expect(getByTestId('speedup-pending').textContent).toContain('Waiting for approval…');

    resolveCall({
      replacement_tx_hex: REPLACEMENT_HEX,
      broadcasted: true,
      txid: TXID,
      network: 'bitcoin-testnet',
    });
    await flush();
    expect(submit.disabled).toBe(false);
    expect(submit.textContent).toBe('Speed up transaction');
    expect(getByTestId('speedup-result')).toBeInTheDocument();
  });

  it('preserves the timeout copy when approval expires', async () => {
    mocks.replaceMock.mockRejectedValue(new Error('Approval request timed out'));
    const { getByTestId, getByLabelText, queryByTestId } = render(SpeedUpPanel, {
      props: { context: CONTEXT },
    });
    await fireEvent.input(getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.click(getByTestId('speedup-submit'));
    await flush();

    const error = getByTestId('speedup-error').textContent ?? '';
    expect(error).toBe(RBF_TIMEOUT_COPY);
    expect(error).toContain('approval expired after 120 seconds');
    expect(error).toContain('original transaction is unchanged');
    expect(queryByTestId('speedup-result')).not.toBeInTheDocument();
  });

  it('preserves denial and generic error copy', async () => {
    mocks.replaceMock.mockRejectedValueOnce(new Error('User denied: not now'));
    const first = render(SpeedUpPanel, { props: { context: CONTEXT } });
    await fireEvent.input(first.getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.click(first.getByTestId('speedup-submit'));
    await flush();
    const denied = first.getByTestId('speedup-error').textContent ?? '';
    expect(denied).toContain('Fee bump not approved');
    expect(denied).toContain('User denied: not now');
    expect(denied).toContain('original transaction is unchanged');
    cleanup();

    mocks.replaceMock.mockRejectedValueOnce(new Error('Broadcast failed: rejected by peer'));
    const second = render(SpeedUpPanel, { props: { context: CONTEXT } });
    await fireEvent.input(second.getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.click(second.getByTestId('speedup-submit'));
    await flush();
    expect(second.getByTestId('speedup-error').textContent).toBe(
      'Broadcast failed: rejected by peer',
    );
  });

  it('disables submission for non-RBF networks in contextual mode', () => {
    const { getByTestId } = render(SpeedUpPanel, {
      props: { context: { ...CONTEXT, network: 'ethereum' } },
    });
    expect(getByTestId('speedup-network-error').textContent).toContain(
      'Only Bitcoin and Litecoin transactions can be bumped with RBF.',
    );
    expect((getByTestId('speedup-submit') as HTMLButtonElement).disabled).toBe(true);
  });
});
