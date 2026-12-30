import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';

import { mockVault, resetMockVault } from '../../test/mockVault.svelte.ts';
import { approvalBridge } from '$lib/send/approvalBridge.svelte';
import { resetBetaGateState } from '$lib/beta/betaGate.svelte';
import { addToken, resetTokenStore } from '$lib/tokens/tokenStore.svelte';
import type { FeeEstimate } from '$lib/types';
import {
  EMPTY_ADDRESS_TEXT,
  HARDWARE_SEND_TEXT,
  INSUFFICIENT_TEXT,
  INVALID_AMOUNT_TEXT,
  REJECTED_TEXT,
  SAMPLE_DEMO_DIGEST,
  TESTNET_ONLY_BLOCK_TEXT,
  type ApprovalRequest,
} from '$lib/send/sendModel';
import type { ChainId } from '$lib/wallet/walletModel';

const mocks = vi.hoisted(() => ({
  invokeMock: vi.fn(),
  sendTransactionMock: vi.fn(),
  sendTokenMock: vi.fn(),
  estimateFeeMock: vi.fn(),
  validateAddressMock: vi.fn(),
  tokenMetadataMock: vi.fn(),
  tokenBalanceMock: vi.fn(),
  getBetaGateMock: vi.fn(),
  setBetaGateMock: vi.fn(),
  connectMock: vi.fn(),
  addressBookListMock: vi.fn(),
  addressBookAddMock: vi.fn(),
  getTransactionHistoryMock: vi.fn(),
}));

vi.mock('@tauri-apps/api/core', () => ({ invoke: mocks.invokeMock }));
vi.mock('$lib/vault.svelte', () => ({
  vault: mockVault,
  sendTransaction: mocks.sendTransactionMock,
  sendToken: mocks.sendTokenMock,
  estimateFee: mocks.estimateFeeMock,
  validateAddress: mocks.validateAddressMock,
  tokenMetadata: mocks.tokenMetadataMock,
  tokenBalance: mocks.tokenBalanceMock,
  getBetaGate: mocks.getBetaGateMock,
  setBetaGate: mocks.setBetaGateMock,
  connect: mocks.connectMock,
  addressBookList: mocks.addressBookListMock,
  addressBookAdd: mocks.addressBookAddMock,
  getTransactionHistory: mocks.getTransactionHistoryMock,
}));

const { default: SendPage } = await import('./+page.svelte');

const LONG_TO = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
const EVM_TO = '0x9858EfFD232B4033E47d90003D41EC34EcaEda94';
const TOKEN = '0xA0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const TOKEN_META = { name: 'USD Coin', symbol: 'USDC', decimals: 6, address: TOKEN };
const TXID = 'b'.repeat(64);

const ADDRESSES: Record<ChainId, string> = {
  btc: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
  evm: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
  ltc: 'ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p',
  xmr: '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A',
};

const FEE_ESTIMATES: FeeEstimate[] = [
  { level: 'slow', fee: '0.000005', estimatedTime: '~60 min' },
  { level: 'medium', fee: '0.00001', estimatedTime: '~30 min' },
  { level: 'fast', fee: '0.00002', estimatedTime: '~10 min' },
];

function seedAccounts(): void {
  mockVault.connected = true;
  mockVault.initialized = true;
  mockVault.testnetOnly = false;
  mockVault.networks = [
    { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true, is_testnet: false },
    { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: false },
    { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', unit: 'LTC', decimals: 8, active: true, is_testnet: false },
    { id: 'monero', name: 'Monero', symbol: 'XMR', unit: 'XMR', decimals: 12, active: true, is_testnet: false },
  ];
  mockVault.accounts = [
    { id: 'btc-0', network: 'bitcoin', address: ADDRESSES.btc, index: 0, balance: { confirmed: '0.345' } },
    { id: 'evm-0', network: 'ethereum', address: ADDRESSES.evm, index: 0, balance: { confirmed: '12.452' } },
    { id: 'ltc-0', network: 'litecoin', address: ADDRESSES.ltc, index: 0, balance: { confirmed: '42.1' } },
    { id: 'xmr-0', network: 'monero', address: ADDRESSES.xmr, index: 0, balance: { confirmed: '8.52' } },
  ];
}

function pendingRequest(to: string, amount: string, overrides: Partial<ApprovalRequest> = {}): ApprovalRequest {
  return {
    id: 'approval-1',
    origin: 'gullbur://desktop',
    method: 'vault.send_transaction',
    digest: SAMPLE_DEMO_DIGEST,
    description: 'Approve sending funds',
    summary: { network: 'bitcoin', to, amount, method: 'vault.send_transaction' },
    created_at: Math.floor(Date.now() / 1000),
    ...overrides,
  };
}

function pendingTokenRequest(to: string, amount: string): ApprovalRequest {
  return {
    id: 'approval-token-1',
    origin: 'gullbur://desktop',
    method: 'vault.send_token',
    digest: SAMPLE_DEMO_DIGEST,
    description: 'Approve sending tokens',
    summary: {
      network: 'ethereum',
      token: TOKEN,
      from: ADDRESSES.evm,
      to,
      amount,
      method: 'vault.send_token',
    },
    created_at: Math.floor(Date.now() / 1000),
  };
}

function useApprovalQueue(request: ApprovalRequest): void {
  let responded = false;
  mocks.invokeMock.mockImplementation(async (command: string) => {
    if (command === 'approval_list') return responded ? [] : [request];
    if (command === 'approval_respond') {
      responded = true;
      return true;
    }
    return true;
  });
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

let writeText: ReturnType<typeof vi.fn>;
let readText: ReturnType<typeof vi.fn>;
let originalClipboard: PropertyDescriptor | undefined;

beforeEach(() => {
  resetMockVault();
  seedAccounts();
  resetTokenStore();
  resetBetaGateState();
  approvalBridge.reset();
  window.history.replaceState({}, '', '/send');
  (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

  vi.clearAllMocks();
  mocks.sendTransactionMock.mockReset();
  mocks.sendTransactionMock.mockReturnValue(new Promise(() => {}));
  mocks.sendTokenMock.mockReset();
  mocks.sendTokenMock.mockReturnValue(new Promise(() => {}));
  mocks.estimateFeeMock.mockReset();
  mocks.estimateFeeMock.mockResolvedValue(FEE_ESTIMATES);
  mocks.validateAddressMock.mockReset();
  mocks.validateAddressMock.mockResolvedValue(true);
  mocks.tokenMetadataMock.mockReset();
  mocks.tokenMetadataMock.mockResolvedValue(TOKEN_META);
  mocks.tokenBalanceMock.mockReset();
  mocks.tokenBalanceMock.mockResolvedValue('2500000');
  mocks.getBetaGateMock.mockReset();
  mocks.getBetaGateMock.mockResolvedValue({ mainnet_acknowledged: true, notice: 'beta notice' });
  mocks.setBetaGateMock.mockReset();
  mocks.setBetaGateMock.mockResolvedValue({ mainnet_acknowledged: true, notice: 'beta notice' });
  mocks.connectMock.mockReset();
  mocks.connectMock.mockResolvedValue(undefined);
  mocks.invokeMock.mockReset();
  mocks.invokeMock.mockImplementation(async (command: string) =>
    command === 'approval_list' ? [] : true,
  );

  writeText = vi.fn().mockResolvedValue(undefined);
  readText = vi.fn().mockResolvedValue('');
  originalClipboard = Object.getOwnPropertyDescriptor(window.navigator, 'clipboard');
  Object.defineProperty(window.navigator, 'clipboard', {
    value: { writeText, readText },
    configurable: true,
  });
});

function viewportReset(): void {
  // placeholder removed
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  approvalBridge.reset();
  resetBetaGateState();
  resetTokenStore();
  delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  window.history.replaceState({}, '', '/');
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

async function renderAt(search: string) {
  window.history.replaceState({}, '', search);
  const utils = render(SendPage);
  await settled();
  return utils;
}

async function holdSign(utils: Awaited<ReturnType<typeof renderAt>>): Promise<void> {
  const sign = within(utils.getByTestId('confirm-window')).getByRole('button', { name: /Sign/ });
  vi.useFakeTimers();
  await fireEvent.pointerDown(sign);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1000);
  });
  await fireEvent.pointerUp(sign);
  vi.useRealTimers();
}

async function fillRecipient(utils: Awaited<ReturnType<typeof renderAt>>, address: string): Promise<void> {
  const input = utils.getByLabelText('Recipient address') as HTMLInputElement;
  await fireEvent.input(input, { target: { value: address } });
  await tick();
  await fireEvent.click(utils.getByTestId('recipient-continue'));
  await settled();
}

describe('Send flow — ERC-20 deep link and sendToken', () => {
  it('loads token metadata and balance for ?token= and lands on Fee with token asset info', async () => {
    const utils = await renderAt(`/send?chain=evm&token=${TOKEN}&to=${EVM_TO}&amount=1.5`);

    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'fee');
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-asset', 'erc20');
    expect(mocks.tokenMetadataMock).toHaveBeenCalledWith('ethereum', TOKEN);
    expect(mocks.tokenBalanceMock).toHaveBeenCalledWith('ethereum', TOKEN, ADDRESSES.evm);

    await fireEvent.click(utils.getByTestId('fee-continue'));
    await settled();

    expect(utils.getByTestId('review-asset').textContent).toContain('USDC');
    expect(utils.getByTestId('review-asset').textContent).toContain(TOKEN);
    expect(utils.getByTestId('review-amount').textContent).toBe('1.5');
    expect(utils.getByTestId('review-fee').textContent).toContain('ETH');
    expect(utils.getByTestId('review-fee').textContent).toContain('0.00001');
    expect(utils.getByTestId('review-network').textContent).toBe('ethereum');
  });

  it('sends ERC-20 via vault.sendToken with raw token units and token-bound approval', async () => {
    const pending = deferred<{ txid: string; raw_tx_hex: string; network: string }>();
    mocks.sendTokenMock.mockReturnValue(pending.promise);

    const utils = await renderAt(`/send?chain=evm&token=${TOKEN}&to=${EVM_TO}&amount=1.5`);
    await fireEvent.click(utils.getByTestId('fee-continue'));
    await settled();

    useApprovalQueue(pendingTokenRequest(EVM_TO, '1500000'));
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    await settled();

    expect(mocks.sendTokenMock).toHaveBeenCalledTimes(1);
    expect(mocks.sendTransactionMock).not.toHaveBeenCalled();
    expect(mocks.sendTokenMock.mock.calls[0][0]).toMatchObject({
      network: 'ethereum',
      token: TOKEN,
      from: ADDRESSES.evm,
      to: EVM_TO,
      amount: '1500000',
      accountIndex: 0,
    });
    expect(utils.getByTestId('confirm-window')).toBeInTheDocument();
    expect(utils.getByTestId('confirm-token').textContent).toBe(TOKEN);
    expect(utils.getByTestId('confirm-amount').textContent).toBe('1.5');
    expect(utils.getByTestId('confirm-fee').textContent).toContain('ETH');

    await holdSign(utils);
    await settled();
    expect(mocks.invokeMock).toHaveBeenCalledWith('approval_respond', {
      id: 'approval-token-1',
      approved: true,
      expected_digest: SAMPLE_DEMO_DIGEST,
    });
    expect(utils.queryByTestId('confirm-window')).toBeNull();

    pending.resolve({ txid: TXID, raw_tx_hex: '00', network: 'ethereum' });
    await settled();
    await settled();
    expect(utils.getByTestId('send-success')).toBeInTheDocument();
    expect(utils.getByTestId('send-txid').textContent).toBe(TXID);
  });

  it('rejects an ERC-20 amount with more decimals than the token supports', async () => {
    const utils = await renderAt(`/send?chain=evm&token=${TOKEN}&to=${EVM_TO}`);
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'amount');

    const input = utils.getByLabelText('Amount') as HTMLInputElement;
    await fireEvent.input(input, { target: { value: '1.1234567' } });
    await settled();

    expect(utils.getByText(INVALID_AMOUNT_TEXT)).toBeInTheDocument();
    expect(utils.getByTestId('amount-continue')).toBeDisabled();
  });

  it('blocks an ERC-20 amount above the token balance', async () => {
    const utils = await renderAt(`/send?chain=evm&token=${TOKEN}&to=${EVM_TO}`);
    const input = utils.getByLabelText('Amount') as HTMLInputElement;
    await fireEvent.input(input, { target: { value: '3' } });
    await settled();

    expect(utils.getByText(INSUFFICIENT_TEXT)).toBeInTheDocument();
    expect(utils.getByTestId('amount-continue')).toBeDisabled();
  });

  it('MAX on an ERC-20 uses the full token balance without a fee deduction', async () => {
    const utils = await renderAt(`/send?chain=evm&token=${TOKEN}&to=${EVM_TO}`);
    const input = utils.getByLabelText('Amount') as HTMLInputElement;
    await fireEvent.click(utils.getByTestId('amount-max'));
    await settled();
    expect(input.value).toBe('2.5');
  });

  it('shows an error and blocks Continue when token metadata cannot be loaded', async () => {
    mocks.tokenMetadataMock.mockRejectedValue(new Error('contract not found'));
    const utils = await renderAt(`/send?chain=evm&token=${TOKEN}&to=${EVM_TO}`);

    expect(utils.getByTestId('token-error').textContent).toContain('contract not found');
    const input = utils.getByLabelText('Amount') as HTMLInputElement;
    await fireEvent.input(input, { target: { value: '1' } });
    await settled();
    expect(utils.getByTestId('amount-continue')).toBeDisabled();
  });

  it('selects a watched ERC-20 token from the asset step and loads its balance', async () => {
    addToken('ethereum', TOKEN_META);
    const utils = await renderAt('/send');
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'asset');

    const button = utils.getByTestId(`token-asset-${TOKEN.toLowerCase()}`);
    expect(button.textContent).toContain('USDC');
    await fireEvent.click(button);
    await settled();

    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'recipient');
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-asset', 'erc20');
    expect(mocks.tokenBalanceMock).toHaveBeenCalledWith('ethereum', TOKEN, ADDRESSES.evm);
  });

  it('routes a scanned EIP-681 ERC-20 transfer QR to the token flow, not native ETH to the contract', async () => {
    readText.mockResolvedValue(
      `ethereum:${TOKEN}@1/transfer?address=${EVM_TO}&uint256=1500000`,
    );
    const utils = await renderAt('/send?chain=evm');
    await fireEvent.click(utils.getByTestId('paste-recipient'));
    await settled();

    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-asset', 'erc20');
    expect(mocks.tokenMetadataMock).toHaveBeenCalledWith('ethereum', TOKEN);
    const input = utils.getByLabelText('Recipient address') as HTMLInputElement;
    expect(input.value).toBe(EVM_TO);
    expect(input.value.toLowerCase()).not.toBe(TOKEN.toLowerCase());

    await fireEvent.click(utils.getByTestId('recipient-continue'));
    await settled();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'amount');
    expect((utils.getByLabelText('Amount') as HTMLInputElement).value).toBe('1.5');
  });

  it('shows an explicit unsupported hint for non-transfer EIP-681 contract calls', async () => {
    readText.mockResolvedValue(
      `ethereum:${TOKEN}@1/approve?spender=${EVM_TO}&uint256=1`,
    );
    const utils = await renderAt('/send?chain=evm');
    await fireEvent.click(utils.getByTestId('paste-recipient'));
    await settled();

    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'recipient');
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-asset', 'native');
    expect(utils.getByText(/unsupported contract call/i)).toBeInTheDocument();
    expect(mocks.tokenMetadataMock).not.toHaveBeenCalled();
    const input = utils.getByLabelText('Recipient address') as HTMLInputElement;
    expect(input.value.toLowerCase()).not.toBe(TOKEN.toLowerCase());
  });

  it('validates insufficient balance for tokens with more than 18 decimals', async () => {
    mocks.tokenMetadataMock.mockResolvedValue({ ...TOKEN_META, decimals: 24 });
    mocks.tokenBalanceMock.mockResolvedValue('1000000000000000000000000'); // 1 token at 24 decimals
    const utils = await renderAt(`/send?chain=evm&token=${TOKEN}&to=${EVM_TO}`);
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'amount');

    const input = utils.getByLabelText('Amount') as HTMLInputElement;
    await fireEvent.input(input, { target: { value: '1.0000000000000000000001' } });
    await settled();

    expect(utils.getByText(INSUFFICIENT_TEXT)).toBeInTheDocument();
    expect(utils.getByTestId('amount-continue')).toBeDisabled();
  });
});

describe('Send flow — mainnet gate pre-checks', () => {
  it('blocks a token selection on mainnet behind the beta warning dialog when unacknowledged', async () => {
    mocks.getBetaGateMock.mockResolvedValue({ mainnet_acknowledged: false, notice: 'beta notice' });
    resetBetaGateState();
    addToken('ethereum', TOKEN_META);
    const utils = await renderAt('/send');

    await fireEvent.click(utils.getByTestId(`token-asset-${TOKEN.toLowerCase()}`));
    await settled();
    await settled();

    expect(utils.getByTestId('beta-warning-dialog')).toBeInTheDocument();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'asset');

    await fireEvent.click(utils.getByRole('button', { name: 'Cancel' }));
    await settled();
    expect(utils.queryByTestId('beta-warning-dialog')).toBeNull();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'asset');
  });

  it('shows a clear testnet-only message for a mainnet native selection and does not proceed', async () => {
    mockVault.testnetOnly = true;
    mocks.getBetaGateMock.mockResolvedValue({ mainnet_acknowledged: false, notice: 'beta notice' });
    resetBetaGateState();
    const utils = await renderAt('/send');

    await fireEvent.click(utils.getByTestId('asset-btc'));
    await settled();

    expect(utils.getByTestId('testnet-only-block').textContent).toContain(TESTNET_ONLY_BLOCK_TEXT);
    expect(utils.queryByTestId('beta-warning-dialog')).toBeNull();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'asset');
  });

  it('shows the testnet-only message for a mainnet token selection', async () => {
    mockVault.testnetOnly = true;
    addToken('ethereum', TOKEN_META);
    const utils = await renderAt('/send');

    await fireEvent.click(utils.getByTestId(`token-asset-${TOKEN.toLowerCase()}`));
    await settled();

    expect(utils.getByTestId('testnet-only-block').textContent).toContain(TESTNET_ONLY_BLOCK_TEXT);
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'asset');
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-asset', 'native');
  });

  it('pre-checks testnet-only on a deep-linked mainnet send and disables Review & Sign', async () => {
    mockVault.testnetOnly = true;
    const utils = await renderAt(`/send?chain=btc&to=${LONG_TO}&amount=0.001`);

    expect(utils.getByTestId('testnet-only-block').textContent).toContain(TESTNET_ONLY_BLOCK_TEXT);
    await fireEvent.click(utils.getByTestId('fee-continue'));
    await settled();
    expect(utils.getByTestId('review-sign')).toBeDisabled();
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    expect(mocks.sendTransactionMock).not.toHaveBeenCalled();
  });

  it('blocks a hardware-backed source account with the read-only L2 message', async () => {
    mockVault.accounts = mockVault.accounts.map((account: { network: string }) =>
      account.network === 'ethereum'
        ? {
            ...account,
            hardware: { kind: 'ledger', path: "m/44'/60'/0'/0/0", pubkey: '02abcd' },
          }
        : account,
    );
    const utils = await renderAt(`/send?chain=evm&to=${EVM_TO}`);

    expect(utils.getByTestId('hardware-send-block').textContent).toBe(HARDWARE_SEND_TEXT);
    const input = utils.getByLabelText('Amount') as HTMLInputElement;
    await fireEvent.input(input, { target: { value: '0.001' } });
    await settled();
    await fireEvent.click(utils.getByTestId('amount-continue'));
    await settled();
    await fireEvent.click(utils.getByTestId('fee-continue'));
    await settled();
    expect(utils.getByTestId('review-sign')).toBeDisabled();
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    expect(mocks.sendTransactionMock).not.toHaveBeenCalled();
  });
});

describe('Send flow — recipient step helpers', () => {
  it('Paste fills the recipient field from the clipboard', async () => {
    readText.mockResolvedValue(`  ${LONG_TO}  `);
    const utils = await renderAt('/send?chain=btc');
    await fireEvent.click(utils.getByTestId('paste-recipient'));
    await settled();

    const input = utils.getByLabelText('Recipient address') as HTMLInputElement;
    expect(input.value).toBe(LONG_TO);
  });

  it('shows an inline error when continuing with an empty recipient', async () => {
    const utils = await renderAt('/send?chain=btc');
    await fireEvent.click(utils.getByTestId('recipient-continue'));
    await settled();

    expect(utils.getByText(EMPTY_ADDRESS_TEXT)).toBeInTheDocument();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'recipient');
  });

  it('opens the QR scanner dialog and accepts a pasted address', async () => {
    const utils = await renderAt('/send?chain=btc');
    await fireEvent.click(utils.getByTestId('scan-qr'));
    await settled();
    expect(utils.getByTestId('qr-scanner-dialog')).toBeInTheDocument();

    const paste = new Event('paste', { bubbles: true }) as ClipboardEvent;
    Object.defineProperty(paste, 'clipboardData', {
      value: { files: [], items: [], getData: () => LONG_TO },
    });
    await act(async () => {
      window.dispatchEvent(paste);
      await tick();
    });
    await settled();

    expect(utils.queryByTestId('qr-scanner-dialog')).toBeNull();
    expect((utils.getByLabelText('Recipient address') as HTMLInputElement).value).toBe(LONG_TO);
  });

  it('scans a BIP-21 payment URI and prefills address and amount', async () => {
    const utils = await renderAt('/send?chain=btc');
    await fireEvent.click(utils.getByTestId('scan-qr'));
    await settled();

    const paste = new Event('paste', { bubbles: true }) as ClipboardEvent;
    Object.defineProperty(paste, 'clipboardData', {
      value: { files: [], items: [], getData: () => `bitcoin:${LONG_TO}?amount=0.002` },
    });
    await act(async () => {
      window.dispatchEvent(paste);
      await tick();
    });
    await settled();

    expect((utils.getByLabelText('Recipient address') as HTMLInputElement).value).toBe(LONG_TO);
    await fireEvent.click(utils.getByTestId('recipient-continue'));
    await settled();
    expect((utils.getByLabelText('Amount') as HTMLInputElement).value).toBe('0.002');
  });
});

describe('Send flow — fee step', () => {
  it('shows a skeleton while estimate_fee is loading, then the fee cards', async () => {
    const pending = deferred<FeeEstimate[]>();
    mocks.estimateFeeMock.mockReturnValue(pending.promise);
    const utils = await renderAt(`/send?chain=btc&to=${LONG_TO}&amount=0.001`);

    expect(utils.getByTestId('fee-skeleton')).toBeInTheDocument();
    expect(utils.queryByTestId('fee-slow')).toBeNull();

    await act(async () => {
      pending.resolve(FEE_ESTIMATES);
      await Promise.resolve();
      await tick();
    });
    await settled();

    expect(utils.queryByTestId('fee-skeleton')).toBeNull();
    expect(utils.getByTestId('fee-slow')).toBeInTheDocument();
    expect(utils.getByTestId('fee-medium')).toHaveAttribute('aria-checked', 'true');
  });

  it('implements a roving-tabindex radiogroup with arrow/Home/End keys', async () => {
    const utils = await renderAt(`/send?chain=btc&to=${LONG_TO}&amount=0.001`);
    const medium = utils.getByTestId('fee-medium');
    expect(medium).toHaveAttribute('tabindex', '0');
    expect(utils.getByTestId('fee-slow')).toHaveAttribute('tabindex', '-1');
    expect(utils.getByTestId('fee-fast')).toHaveAttribute('tabindex', '-1');

    medium.focus();
    await fireEvent.keyDown(medium, { key: 'ArrowDown' });
    await tick();
    const fast = utils.getByTestId('fee-fast');
    expect(fast).toHaveAttribute('aria-checked', 'true');
    expect(fast).toHaveAttribute('tabindex', '0');
    expect(document.activeElement).toBe(fast);

    await fireEvent.keyDown(fast, { key: 'ArrowDown' });
    await tick();
    const slow = utils.getByTestId('fee-slow');
    expect(slow).toHaveAttribute('aria-checked', 'true');
    expect(document.activeElement).toBe(slow);

    await fireEvent.keyDown(slow, { key: 'End' });
    await tick();
    expect(utils.getByTestId('fee-fast')).toHaveAttribute('aria-checked', 'true');

    await fireEvent.keyDown(utils.getByTestId('fee-fast'), { key: 'Home' });
    await tick();
    expect(utils.getByTestId('fee-slow')).toHaveAttribute('aria-checked', 'true');
  });

  it('carries a keyboard-selected fee tier into Review', async () => {
    const utils = await renderAt(`/send?chain=btc&to=${LONG_TO}&amount=0.001`);
    const medium = utils.getByTestId('fee-medium');
    medium.focus();
    await fireEvent.keyDown(medium, { key: 'ArrowDown' });
    await tick();
    await fireEvent.click(utils.getByTestId('fee-continue'));
    await settled();

    expect(utils.getByTestId('review-fee').textContent).toContain('0.00002');
    expect(utils.getByTestId('review-total').textContent).toContain('0.00102');
  });

  it('shows estimate errors with a Retry button that refetches', async () => {
    mocks.estimateFeeMock.mockReset();
    mocks.estimateFeeMock.mockRejectedValueOnce(new Error('fee rpc failed'));
    mocks.estimateFeeMock.mockResolvedValue(FEE_ESTIMATES);
    const utils = await renderAt(`/send?chain=btc&to=${LONG_TO}&amount=0.001`);

    expect(utils.getByTestId('fee-error').textContent).toContain('fee rpc failed');
    await fireEvent.click(utils.getByTestId('fee-retry'));
    await settled();

    expect(utils.queryByTestId('fee-error')).toBeNull();
    expect(utils.getByTestId('fee-slow')).toBeInTheDocument();
  });
});

describe('Send flow — result step', () => {
  it('renders the success check, copies the txid, links activity, and resets', async () => {
    const pending = deferred<{ txid: string; raw_tx_hex: string; network: string }>();
    mocks.sendTransactionMock.mockReturnValue(pending.promise);
    const utils = await renderAt(`/send?chain=btc&to=${LONG_TO}&amount=0.001`);
    await fireEvent.click(utils.getByTestId('fee-continue'));
    useApprovalQueue(pendingRequest(LONG_TO, '100000'));
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    await settled();
    await holdSign(utils);
    await settled();

    pending.resolve({ txid: TXID, raw_tx_hex: '00', network: 'bitcoin' });
    await settled();
    await settled();

    expect(utils.getByTestId('send-success')).toBeInTheDocument();
    expect(utils.getByTestId('send-txid').textContent).toBe(TXID);
    expect(utils.getByTestId('result-check')).toBeInTheDocument();
    expect(utils.getByTestId('result-check').querySelector('.check-path')).toBeInTheDocument();
    expect(utils.getByTestId('view-activity')).toHaveAttribute('href', '/activity');

    await fireEvent.click(utils.getByRole('button', { name: 'Copy TXID' }));
    await settled();
    expect(writeText).toHaveBeenCalledWith(TXID);

    await fireEvent.click(utils.getByTestId('send-another'));
    await tick();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'asset');
    expect(utils.queryByTestId('send-success')).toBeNull();
  });

  it('lets an error result go back to Review', async () => {
    const utils = await renderAt(`/send?chain=btc&to=${LONG_TO}&amount=0.001`);
    await fireEvent.click(utils.getByTestId('fee-continue'));
    useApprovalQueue(pendingRequest(LONG_TO, '100000'));
    await fireEvent.click(utils.getByTestId('review-sign'));
    await settled();
    await settled();
    await fireEvent.click(utils.getByTestId('confirm-reject'));
    await settled();

    expect(utils.getByTestId('send-error-text').textContent).toBe(REJECTED_TEXT);
    await fireEvent.click(utils.getByTestId('error-back'));
    await settled();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'review');
    expect(utils.getByTestId('review-sign')).not.toBeDisabled();
  });
});

describe('Send flow — opt-in fiat per-network guard', () => {
  const PRICES = {
    enabled: true,
    currency: 'usd',
    fetched_at: Math.floor(Date.now() / 1000) - 60,
    source: 'CoinGecko',
    stale: false,
    prices: { btc_usd: 65000, ltc_usd: 80, eth_usd: 3200, xmr_usd: 160 },
  };

  it('prices native Ethereum and hides testnet / L2 amounts', async () => {
    mockVault.fiatEnabled = true;
    mockVault.fiatPrices = PRICES;
    mockVault.networks = [
      ...mockVault.networks,
      { id: 'polygon', name: 'Polygon', symbol: 'POL', unit: 'POL', decimals: 18, active: true, is_testnet: false },
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: true },
    ];

    const eth = await renderAt(`/send?chain=ethereum&to=${EVM_TO}`);
    const ethInput = eth.getByLabelText('Amount') as HTMLInputElement;
    await fireEvent.input(ethInput, { target: { value: '1' } });
    await settled();
    expect(eth.getByTestId('amount-fiat').textContent).toContain('≈ $3,200.00');
    cleanup();

    const sepolia = await renderAt(`/send?chain=sepolia&to=${EVM_TO}`);
    const sepoliaInput = sepolia.getByLabelText('Amount') as HTMLInputElement;
    await fireEvent.input(sepoliaInput, { target: { value: '1' } });
    await settled();
    expect(sepolia.queryByTestId('amount-fiat')).toBeNull();
    cleanup();

    const polygon = await renderAt(`/send?chain=polygon&to=${EVM_TO}`);
    const polygonInput = polygon.getByLabelText('Amount') as HTMLInputElement;
    await fireEvent.input(polygonInput, { target: { value: '100' } });
    await settled();
    expect(polygon.queryByTestId('amount-fiat')).toBeNull();
  });
});
