import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';

import { mockVault, resetMockVault } from '../../test/mockVault.svelte.ts';
import { inspector } from '$lib/shell/inspector.svelte';
import { viewport } from '$lib/shell/viewport.svelte';
import { approvalBridge } from '$lib/send/approvalBridge.svelte';
import {
  DUST_TEXT,
  EXPIRED_TEXT,
  INSUFFICIENT_TEXT,
  INVALID_ADDRESS_TEXT,
  OFFLINE_BLOCK_TEXT,
  REJECTED_TEXT,
  SAMPLE_DEMO_DIGEST,
  MISMATCH_TEXT,
  digestShort,
  type ApprovalRequest,
} from '$lib/send/sendModel';
import type { ChainId } from '$lib/wallet/walletModel';

const { invokeMock, sendTransactionMock, estimateFeeMock, validateAddressMock, getBetaGateMock, setBetaGateMock, connectMock, addressBookListMock, addressBookAddMock, getTransactionHistoryMock } = vi.hoisted(() => ({
  invokeMock: vi.fn(),
  sendTransactionMock: vi.fn(),
  estimateFeeMock: vi.fn(),
  validateAddressMock: vi.fn(),
  getBetaGateMock: vi.fn(),
  setBetaGateMock: vi.fn(),
  connectMock: vi.fn(),
  addressBookListMock: vi.fn(),
  addressBookAddMock: vi.fn(),
  getTransactionHistoryMock: vi.fn(),
}));

vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));
vi.mock('$lib/vault.svelte', () => ({
  vault: mockVault,
  sendTransaction: sendTransactionMock,
  estimateFee: estimateFeeMock,
  validateAddress: validateAddressMock,
  getBetaGate: getBetaGateMock,
  setBetaGate: setBetaGateMock,
  connect: connectMock,
  addressBookList: addressBookListMock,
  addressBookAdd: addressBookAddMock,
  getTransactionHistory: getTransactionHistoryMock,
}));

const { default: SendPage } = await import('./+page.svelte');

const LONG_TO = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
const TXID = 'a'.repeat(64);

const ADDRESSES: Record<ChainId, string> = {
  btc: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
  evm: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
  ltc: 'ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p',
  xmr: '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A',
};

const FEE_ESTIMATES = [
  { level: 'slow' as const, fee: '0.000005', estimatedTime: '~60 min' },
  { level: 'medium' as const, fee: '0.00001', estimatedTime: '~30 min' },
  { level: 'fast' as const, fee: '0.00002', estimatedTime: '~10 min' },
];

function seedAccounts(btcBalance = '0.345'): void {
  mockVault.connected = true;
  mockVault.initialized = true;
  mockVault.networks = [
    { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true },
    { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true },
    { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', unit: 'LTC', decimals: 8, active: true },
    { id: 'monero', name: 'Monero', symbol: 'XMR', unit: 'XMR', decimals: 12, active: true },
  ];
  mockVault.accounts = [
    { id: 'btc-0', network: 'bitcoin', address: ADDRESSES.btc, index: 0, balance: { confirmed: btcBalance } },
    { id: 'evm-0', network: 'ethereum', address: ADDRESSES.evm, index: 0, balance: { confirmed: '12.452' } },
    { id: 'ltc-0', network: 'litecoin', address: ADDRESSES.ltc, index: 0, balance: { confirmed: '42.1' } },
    { id: 'xmr-0', network: 'monero', address: ADDRESSES.xmr, index: 0, balance: { confirmed: '8.52' } },
  ];
}

function pendingRequest(
  to: string,
  amount = '100000',
  overrides: Partial<ApprovalRequest> = {},
): ApprovalRequest {
  return {
    id: 'approval-1',
    origin: 'gullbur://desktop',
    method: 'vault.send_transaction',
    digest: SAMPLE_DEMO_DIGEST,
    description: 'Approve sending funds',
    summary: {
      network: 'bitcoin',
      to,
      amount,
      method: 'vault.send_transaction',
    },
    created_at: Math.floor(Date.now() / 1000),
    ...overrides,
  };
}

function useApprovalQueue(request: ApprovalRequest) {
  let responded = false;
  invokeMock.mockImplementation(async (command: string) => {
    if (command === 'approval_list') return responded ? [] : [request];
    if (command === 'approval_respond') {
      responded = true;
      return true;
    }
    return true;
  });
}

let writeText: ReturnType<typeof vi.fn>;
let originalClipboard: PropertyDescriptor | undefined;

beforeEach(() => {
  resetMockVault();
  seedAccounts();
  approvalBridge.reset();
  inspector.open = false;
  inspector.fact = null;
  viewport.width = 1440;
  window.history.replaceState({}, '', '/send');
  (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

  vi.clearAllMocks();
  sendTransactionMock.mockReset();
  sendTransactionMock.mockReturnValue(new Promise(() => {}));
  estimateFeeMock.mockReset();
  estimateFeeMock.mockResolvedValue(FEE_ESTIMATES);
  validateAddressMock.mockReset();
  validateAddressMock.mockResolvedValue(true);
  getBetaGateMock.mockReset();
  getBetaGateMock.mockResolvedValue({ mainnet_acknowledged: true, notice: 'beta notice' });
  setBetaGateMock.mockReset();
  setBetaGateMock.mockResolvedValue({ mainnet_acknowledged: true, notice: 'beta notice' });
  connectMock.mockReset();
  connectMock.mockResolvedValue(undefined);
  invokeMock.mockReset();
  invokeMock.mockImplementation(async (command: string) =>
    command === 'approval_list' ? [] : true,
  );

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
  approvalBridge.reset();
  delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  window.history.replaceState({}, '', '/');
  viewport.width = 1440;
  inspector.open = false;
  inspector.fact = null;
  if (originalClipboard) {
    Object.defineProperty(window.navigator, 'clipboard', originalClipboard);
  } else {
    Reflect.deleteProperty(window.navigator, 'clipboard');
  }
});

async function settled(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 16; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

function confirmSign(utils: Awaited<ReturnType<typeof renderAt>>): HTMLElement {
  return within(utils.getByTestId('confirm-window')).getByRole('button', { name: /Sign/ });
}

async function holdSign(utils: Awaited<ReturnType<typeof renderAt>>): Promise<void> {
  const sign = confirmSign(utils);
  vi.useFakeTimers();
  await fireEvent.pointerDown(sign);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1000);
  });
  await fireEvent.pointerUp(sign);
  vi.useRealTimers();
}

async function renderAt(search: string) {
  window.history.replaceState({}, '', search);
  const utils = render(SendPage);
  await settled();
  return utils;
}

async function fillRecipient(
  utils: Awaited<ReturnType<typeof renderAt>>,
  address: string,
): Promise<void> {
  const input = utils.getByLabelText('Recipient address') as HTMLInputElement;
  await fireEvent.input(input, { target: { value: address } });
  await tick();
  await fireEvent.click(utils.getByTestId('recipient-continue'));
  await settled();
}

async function enterAmount(
  utils: Awaited<ReturnType<typeof renderAt>>,
  amount: string,
): Promise<void> {
  const input = utils.getByLabelText('Amount') as HTMLInputElement;
  await fireEvent.input(input, { target: { value: amount } });
  await settled();
}

async function reachReview() {
  const utils = await renderAt('/send?chain=btc');
  await fillRecipient(utils, LONG_TO);
  await enterAmount(utils, '0.001');
  await fireEvent.click(utils.getByTestId('amount-continue'));
  await settled();
  await fireEvent.click(utils.getByTestId('fee-continue'));
  await settled();
  return utils;
}

describe('Send route — Review → Confirm gate', () => {
  it('GATE 1: confirm repeats the exact recipient and amount text Review showed, from the frozen intent', async () => {
    let resolveSend: ((value: unknown) => void) | undefined;
    sendTransactionMock.mockReturnValue(
      new Promise((resolve) => {
        resolveSend = resolve;
      }),
    );
    const utils = await reachReview();

    const reviewTo = utils.getByTestId('review-to').textContent;
    const reviewAmount = utils.getByTestId('review-amount').textContent;
    expect(reviewTo).toBe(LONG_TO);
    expect(reviewAmount).toBe('0.001');

    useApprovalQueue(pendingRequest(LONG_TO, '100000'));
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    await settled();

    expect(sendTransactionMock).toHaveBeenCalledTimes(1);
    const call = sendTransactionMock.mock.calls[0][0];
    expect(call).toMatchObject({
      from: ADDRESSES.btc,
      to: LONG_TO,
      amount: '100000',
      network: 'bitcoin',
      feeLevel: 'medium',
      accountIndex: 0,
    });

    expect(utils.getByTestId('confirm-window')).toBeInTheDocument();
    expect(utils.getByTestId('confirm-recipient').textContent).toBe(reviewTo);
    expect(utils.getByTestId('confirm-amount').textContent).toBe(reviewAmount);
    expect(utils.getByTestId('confirm-amount').textContent).toBe('0.001');
    expect(utils.getByTestId('confirm-digest').textContent).toBe(digestShort(SAMPLE_DEMO_DIGEST));

    // The live vault store mutates after the intent was frozen. Confirm must not follow it.
    mockVault.accounts = mockVault.accounts.map((account: { network: string }) =>
      account.network === 'bitcoin'
        ? { ...account, address: 'bc1qmutatedafterfreeze', balance: { confirmed: '999' } }
        : account,
    );
    await tick();
    expect(utils.getByTestId('confirm-recipient').textContent).toBe(reviewTo);
    expect(utils.getByTestId('confirm-amount').textContent).toBe(reviewAmount);
    expect(resolveSend).toBeTypeOf('function');
  });

  it('GATE 2: send is disabled while the engine approval prompt is unanswered; responding handles the flow', async () => {
    let resolveSend: ((value: unknown) => void) | undefined;
    sendTransactionMock.mockReturnValue(
      new Promise((resolve) => {
        resolveSend = resolve;
      }),
    );
    const utils = await reachReview();
    useApprovalQueue(pendingRequest(LONG_TO));

    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    await settled();
    expect(utils.getByTestId('confirm-window')).toBeInTheDocument();

    // The flow behind the unanswered prompt is locked: no new send can start.
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-locked', 'true');
    const flowSend = utils.getByTestId('review-sign');
    expect(flowSend).toBeDisabled();
    await fireEvent.click(flowSend);
    expect(sendTransactionMock).toHaveBeenCalledTimes(1);
    // Nothing responds to the engine queue until the user holds Sign.
    expect(invokeMock.mock.calls.some((call) => call[0] === 'approval_respond')).toBe(false);

    // Confirm's Sign is the prompt answer and is available while the request is pending.
    expect(confirmSign(utils)).not.toBeDisabled();
    await holdSign(utils);
    await settled();

    expect(invokeMock).toHaveBeenCalledWith('approval_respond', {
      id: 'approval-1',
      approved: true,
      expected_digest: SAMPLE_DEMO_DIGEST,
    });
    expect(utils.queryByTestId('confirm-window')).toBeNull();
    expect(utils.getByTestId('broadcasting').textContent).toContain('Broadcasting…');

    resolveSend?.({ txid: TXID, raw_tx_hex: '00', network: 'bitcoin' });
    await settled();
    expect(utils.getByTestId('send-success')).toBeInTheDocument();
    expect(utils.getByTestId('send-txid').textContent).toBe(TXID);
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-locked', 'true');
  });

  it('refuses to sign when the pending request summary does not match the reviewed intent', async () => {
    const utils = await reachReview();
    useApprovalQueue(pendingRequest('bc1qattackeraddress', '100000'));
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    await settled();

    expect(utils.getByTestId('confirm-window')).toBeInTheDocument();
    expect(utils.getByTestId('confirm-mismatch').textContent).toBe(MISMATCH_TEXT);
    expect(confirmSign(utils)).toBeDisabled();
    await holdSign(utils);
    await settled();
    expect(
      invokeMock.mock.calls.some((call) => call[0] === 'approval_respond'),
    ).toBe(false);
  });

  it('never approves a pending approval payload without a digest', async () => {
    const utils = await reachReview();
    useApprovalQueue({ ...pendingRequest(LONG_TO), digest: undefined as unknown as string });
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    await settled();

    expect(utils.queryByTestId('confirm-window')).toBeNull();
    expect(utils.getByTestId('confirm-waiting')).toBeInTheDocument();
    expect(
      invokeMock.mock.calls.some((call) => call[0] === 'approval_respond'),
    ).toBe(false);
  });

  it('Reject answers the engine request with approved=false and never approves', async () => {
    const utils = await reachReview();
    useApprovalQueue(pendingRequest(LONG_TO));
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    await settled();

    await fireEvent.click(utils.getByTestId('confirm-reject'));
    await settled();

    expect(invokeMock).toHaveBeenCalledWith('approval_respond', {
      id: 'approval-1',
      approved: false,
      expected_digest: SAMPLE_DEMO_DIGEST,
    });
    expect(
      invokeMock.mock.calls.some(
        (call) => call[0] === 'approval_respond' && call[1]?.approved === true,
      ),
    ).toBe(false);
    expect(utils.queryByTestId('confirm-window')).toBeNull();
    expect(utils.getByTestId('send-error-text').textContent).toBe(REJECTED_TEXT);
  });
});

describe('Send route — validation and amount states', () => {
  it('shows an inline error for an invalid recipient and advances once it validates', async () => {
    validateAddressMock.mockResolvedValueOnce(false);
    const utils = await renderAt('/send?chain=btc');
    const input = utils.getByLabelText('Recipient address') as HTMLInputElement;
    await fireEvent.input(input, { target: { value: 'not-an-address' } });
    await fireEvent.click(utils.getByTestId('recipient-continue'));
    await settled();

    expect(utils.getByText(INVALID_ADDRESS_TEXT)).toBeInTheDocument();
    expect(utils.getByLabelText('Recipient address')).toHaveAttribute('aria-invalid', 'true');
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'recipient');
    expect(validateAddressMock).toHaveBeenCalledWith('not-an-address', 'bitcoin');

    validateAddressMock.mockResolvedValueOnce(true);
    await fireEvent.input(input, { target: { value: LONG_TO } });
    await fireEvent.click(utils.getByTestId('recipient-continue'));
    await settled();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'amount');
  });

  it('blocks an insufficient amount with inline copy and disables Continue', async () => {
    mockVault.accounts = mockVault.accounts.map((account: { network: string }) =>
      account.network === 'bitcoin'
        ? { ...account, balance: { confirmed: '0.0005' } }
        : account,
    );
    const utils = await renderAt('/send?chain=btc');
    await fillRecipient(utils, LONG_TO);
    await enterAmount(utils, '0.001');

    expect(utils.getByText(INSUFFICIENT_TEXT)).toBeInTheDocument();
    expect(utils.getByTestId('amount-continue')).toBeDisabled();
  });

  it('blocks a below-dust amount with inline copy and disables Continue', async () => {
    const utils = await renderAt('/send?chain=btc');
    await fillRecipient(utils, LONG_TO);
    await enterAmount(utils, '0.000001');

    expect(utils.getByText(DUST_TEXT)).toBeInTheDocument();
    expect(utils.getByTestId('amount-continue')).toBeDisabled();
  });

  it('Max sets amount to balance − fee', async () => {
    const utils = await renderAt('/send?chain=btc');
    await fillRecipient(utils, LONG_TO);

    const amountInput = utils.getByLabelText('Amount') as HTMLInputElement;
    expect(amountInput.value).toBe('');
    await fireEvent.click(utils.getByTestId('amount-max'));
    await settled();

    expect(amountInput.value).toBe('0.34499');
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'amount');
  });

  it('shows the fee estimates and carries the selected fee into Review', async () => {
    const utils = await reachReview();
    expect(utils.getByTestId('review-fee').textContent).toContain('0.00001');
    expect(utils.getByTestId('review-total').textContent).toContain('0.00101');

    await fireEvent.click(utils.getByTestId('review-back'));
    await tick();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'fee');
    expect(utils.getByTestId('fee-slow').textContent).toContain('0.000005');
    expect(utils.getByTestId('fee-fast').textContent).toContain('0.00002');

    await fireEvent.click(utils.getByTestId('fee-slow'));
    await tick();
    expect(utils.getByTestId('fee-slow')).toHaveAttribute('aria-checked', 'true');
    await fireEvent.click(utils.getByTestId('fee-continue'));
    await settled();
    expect(utils.getByTestId('review-fee').textContent).toContain('0.000005');
    expect(utils.getByTestId('review-total').textContent).toContain('0.001005');
  });

  it('offline blocks Review with the exact copy and disables the send action', async () => {
    mockVault.connected = false;
    const utils = await reachReview();
    expect(utils.getByTestId('offline-block').textContent).toBe(OFFLINE_BLOCK_TEXT);
    expect(utils.getByTestId('review-sign')).toBeDisabled();
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    expect(sendTransactionMock).not.toHaveBeenCalled();
  });
});

describe('Send route — broadcasting, failure and expiry', () => {
  it('shows Broadcasting… {n}s ticking while the engine broadcasts, then success txid', async () => {
    let resolveSend: ((value: unknown) => void) | undefined;
    sendTransactionMock.mockReturnValue(
      new Promise((resolve) => {
        resolveSend = resolve;
      }),
    );
    const utils = await reachReview();
    useApprovalQueue(pendingRequest(LONG_TO));
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    await settled();

    vi.useFakeTimers();
    const sign = confirmSign(utils);
    await fireEvent.pointerDown(sign);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    await fireEvent.pointerUp(sign);
    await settled();
    expect(utils.getByTestId('broadcasting').textContent).toBe('Broadcasting… 0s');
    await act(async () => {
      vi.advanceTimersByTime(1000);
      await Promise.resolve();
    });
    await tick();
    expect(utils.getByTestId('broadcasting').textContent).toBe('Broadcasting… 1s');
    await act(async () => {
      vi.advanceTimersByTime(1000);
      await Promise.resolve();
    });
    await tick();
    expect(utils.getByTestId('broadcasting').textContent).toBe('Broadcasting… 2s');

    resolveSend?.({ txid: TXID, raw_tx_hex: '00', network: 'bitcoin' });
    await settled();
    expect(utils.getByTestId('send-txid').textContent).toBe(TXID);
  });

  it('shows a failure with Copy details and writes the details to the clipboard', async () => {
    let rejectSend: ((reason: unknown) => void) | undefined;
    sendTransactionMock.mockReturnValue(
      new Promise((_resolve, reject) => {
        rejectSend = reject;
      }),
    );
    const utils = await reachReview();
    useApprovalQueue(pendingRequest(LONG_TO));
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    await settled();
    await holdSign(utils);
    await settled();
    rejectSend?.(new Error('broadcast failed: rejected by peer'));
    await settled();
    await settled();

    expect(utils.getByTestId('send-error-text').textContent).toBe(
      'broadcast failed: rejected by peer',
    );
    await fireEvent.click(utils.getByTestId('copy-details'));
    await settled();
    expect(writeText).toHaveBeenCalledTimes(1);
    const copied = writeText.mock.calls[0][0] as string;
    expect(copied).toContain('broadcast failed: rejected by peer');
    expect(copied).toContain(LONG_TO);
    expect(copied).toContain('0.001 BTC');
  });

  it('maps an engine -32003 approval_timeout rejection to the exact expired copy', async () => {
    const timeout = Object.assign(new Error('Approval request timed out'), {
      code: -32003,
      data: { type: 'approval_timeout', reason: 'timeout' },
    });
    sendTransactionMock.mockRejectedValue(timeout);
    const utils = await reachReview();
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    await settled();

    expect(utils.getByTestId('send-expired').textContent).toContain(EXPIRED_TEXT);
    expect(utils.queryByTestId('confirm-window')).toBeNull();
    expect(utils.queryByTestId('send-success')).toBeNull();
  });
});

describe('Send route — asset step and keyboard', () => {
  it('enables Monero with its verified chip and lets every chain be selected', async () => {
    const utils = await renderAt('/send?demo=1&step=asset');
    expect(utils.getByTestId('asset-btc')).not.toBeDisabled();
    expect(utils.getByTestId('asset-evm')).not.toBeDisabled();
    expect(utils.getByTestId('asset-ltc')).not.toBeDisabled();
    expect(utils.getByTestId('asset-xmr')).not.toBeDisabled();
    expect(utils.getByTestId('asset-row-xmr').textContent).not.toContain('Receive only');

    await fireEvent.click(utils.getByLabelText('XMR send: Verified, show evidence'));
    expect(inspector.open).toBe(true);
    expect(inspector.fact?.id).toBe('xmr:broadcast');
    expect(inspector.fact?.state).toBe('verified');

    await fireEvent.click(utils.getByTestId('asset-xmr'));
    await tick();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'recipient');
  });

  it('lets the other chains be selected', async () => {
    const utils = await renderAt('/send?demo=1&step=asset');
    await fireEvent.click(utils.getByTestId('asset-btc'));
    await tick();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'recipient');
  });

  it('Enter advances and Esc goes back a step', async () => {
    const utils = await renderAt('/send?chain=btc');
    const input = utils.getByLabelText('Recipient address') as HTMLInputElement;
    await fireEvent.input(input, { target: { value: LONG_TO } });
    await tick();

    await fireEvent.keyDown(window, { key: 'Enter' });
    await settled();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'amount');

    await fireEvent.keyDown(window, { key: 'Escape' });
    await tick();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'recipient');
  });
});

describe('Send route — query params and screenshot helper', () => {
  it('accepts chain, to and amount query params and lands on Review', async () => {
    const utils = await renderAt(
      `/send?chain=btc&to=${encodeURIComponent(LONG_TO)}&amount=0.001`,
    );
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'fee');
    await fireEvent.click(utils.getByTestId('fee-continue'));
    await settled();
    expect(utils.getByTestId('review-to').textContent).toBe(LONG_TO);
    expect(utils.getByTestId('review-amount').textContent).toBe('0.001');
  });

  it('renders the demo Review and Confirm steps with sample data and a fake pending request', async () => {
    const review = await renderAt(
      `/send?demo=1&step=review&chain=btc&to=${encodeURIComponent(LONG_TO)}&amount=0.001`,
    );
    expect(review.getByTestId('send-flow')).toHaveAttribute('data-step', 'review');
    expect(review.getByTestId('review-to').textContent).toBe(LONG_TO);
    expect(review.getByTestId('review-amount').textContent).toBe('0.001');
    expect(review.getByTestId('review-total').textContent).toContain('0.00101');
    cleanup();

    const confirm = await renderAt(
      `/send?demo=1&step=confirm&chain=btc&to=${encodeURIComponent(LONG_TO)}&amount=0.001`,
    );
    expect(confirm.getByTestId('send-flow')).toHaveAttribute('data-step', 'confirm');
    expect(confirm.getByTestId('confirm-window')).toBeInTheDocument();
    expect(confirm.getByTestId('confirm-recipient').textContent).toBe(LONG_TO);
    expect(confirm.getByTestId('confirm-amount').textContent).toBe('0.001');
    expect(confirm.getByTestId('confirm-digest').textContent).toBe(
      digestShort(SAMPLE_DEMO_DIGEST),
    );
    expect(confirm.getByTestId('confirm-countdown').textContent).toMatch(
      /^Expires in 1(19|20|18)s$/,
    );
  });
});
