import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

const WATCH_ADDRESS = '0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B';
const TO_ADDRESS = '0x9858EfFD232B4033E47d90003D41EC34EcaEda94';

const mocks = vi.hoisted(() => ({
  mockVault: {
    connected: true,
    initialized: true,
    networks: [
      {
        id: 'sepolia',
        name: 'Sepolia',
        symbol: 'ETH',
        unit: 'ETH',
        decimals: 18,
        active: true,
        is_testnet: true,
      },
    ],
    accounts: [
      {
        id: 'watch-only:sepolia:0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B',
        network: 'sepolia',
        address: '0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B',
        index: 0,
        balance: { confirmed: '1.0', unconfirmed: '0' },
        watch_only: true,
      },
    ],
  },
  validateAddressMock: vi.fn(),
  estimateFeeMock: vi.fn(),
  sendTransactionMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  validateAddress: (...args: unknown[]) => mocks.validateAddressMock(...args),
  estimateFee: (...args: unknown[]) => mocks.estimateFeeMock(...args),
  sendTransaction: (...args: unknown[]) => mocks.sendTransactionMock(...args),
  addressBookList: async () => [],
  addressBookAdd: async () => {
    throw new Error('not available in this test');
  },
  getTransactionHistory: async () => [],
}));

import SendFlow from './SendFlow.svelte';
import { WATCH_ONLY_SEND_TEXT } from './sendModel';

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  mocks.validateAddressMock.mockReset().mockResolvedValue(true);
  mocks.estimateFeeMock.mockReset().mockResolvedValue([
    { level: 'slow', fee: '0.0001', estimatedTime: '~1 hour' },
    { level: 'medium', fee: '0.0002', estimatedTime: '~30 min' },
    { level: 'fast', fee: '0.0005', estimatedTime: '~10 min' },
  ]);
  mocks.sendTransactionMock.mockReset();
});

afterEach(cleanup);

describe('SendFlow — watch-only source account', () => {
  it('disables Review & Sign and explains why when the source account is watch-only', async () => {
    const { getByTestId, queryByTestId, getByRole } = render(SendFlow, {
      initialChain: 'evm',
      initialTo: TO_ADDRESS,
      initialAmount: '0.001',
    });

    await flush();

    // The watch-only banner is visible as soon as the flow resolves the source.
    expect(getByTestId('watch-only-send-block').textContent).toBe(WATCH_ONLY_SEND_TEXT);

    // Move from fee → review.
    const continueButton = getByTestId('fee-continue');
    await fireEvent.click(continueButton);
    await flush();

    expect(getByTestId('step-review')).toBeInTheDocument();
    const sign = getByTestId('review-sign') as HTMLButtonElement;
    expect(sign.disabled).toBe(true);

    // Clicking the disabled control must not start a send.
    await fireEvent.click(sign);
    await flush();
    expect(mocks.sendTransactionMock).not.toHaveBeenCalled();
    expect(getByRole('button', { name: /review & sign/i })).toBeDisabled();
    expect(queryByTestId('confirm-window')).toBeNull();
  });
});
