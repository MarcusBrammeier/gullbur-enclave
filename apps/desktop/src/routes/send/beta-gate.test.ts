import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';

import { mockVault, resetMockVault } from '../../test/mockVault.svelte.ts';
import { BETA_NOTICE, DO_NOT_WARN_LABEL, resetBetaGateState } from '$lib/beta/betaGate.svelte';

const mocks = vi.hoisted(() => ({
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

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn(async (command: string) => (command === 'approval_list' ? [] : true)) }));
vi.mock('$lib/vault.svelte', () => ({
  vault: mockVault,
  sendTransaction: mocks.sendTransactionMock,
  estimateFee: mocks.estimateFeeMock,
  validateAddress: mocks.validateAddressMock,
  getBetaGate: mocks.getBetaGateMock,
  setBetaGate: mocks.setBetaGateMock,
  connect: mocks.connectMock,
  addressBookList: mocks.addressBookListMock,
  addressBookAdd: mocks.addressBookAddMock,
  getTransactionHistory: mocks.getTransactionHistoryMock,
}));

const { default: SendPage } = await import('./+page.svelte');

const BTC_ADDR = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
const BTC_TO = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
const EVM_ADDR = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const LTC_ADDR = 'ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p';
const XMR_ADDR =
  '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A';

const FEE_ESTIMATES = [
  { level: 'slow' as const, fee: '0.000005', estimatedTime: '~60 min' },
  { level: 'medium' as const, fee: '0.00001', estimatedTime: '~30 min' },
  { level: 'fast' as const, fee: '0.00002', estimatedTime: '~10 min' },
];

const gotoMock = vi.mocked(goto);

function seedNetworks(mainnetFirst = true): void {
  mockVault.connected = true;
  mockVault.initialized = true;
  const btc = mainnetFirst
    ? { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true, is_testnet: false }
    : { id: 'bitcoin-testnet', name: 'Bitcoin Testnet', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true, is_testnet: true };
  mockVault.networks = [
    btc,
    { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: false },
    { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', unit: 'LTC', decimals: 8, active: true, is_testnet: false },
    { id: 'monero', name: 'Monero', symbol: 'XMR', unit: 'XMR', decimals: 12, active: true, is_testnet: false },
  ];
  mockVault.accounts = [
    { id: 'btc-0', network: btc.id, address: BTC_ADDR, index: 0, balance: { confirmed: '0.345' } },
    { id: 'evm-0', network: 'ethereum', address: EVM_ADDR, index: 0, balance: { confirmed: '12.452' } },
    { id: 'ltc-0', network: 'litecoin', address: LTC_ADDR, index: 0, balance: { confirmed: '42.1' } },
    { id: 'xmr-0', network: 'monero', address: XMR_ADDR, index: 0, balance: { confirmed: '8.52' } },
  ];
}

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 16; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  resetMockVault();
  resetBetaGateState();
  seedNetworks();
  gotoMock.mockClear();

  mocks.sendTransactionMock.mockReset();
  mocks.sendTransactionMock.mockReturnValue(new Promise(() => {}));
  mocks.estimateFeeMock.mockReset();
  mocks.estimateFeeMock.mockResolvedValue(FEE_ESTIMATES);
  mocks.validateAddressMock.mockReset();
  mocks.validateAddressMock.mockResolvedValue(true);
  mocks.getBetaGateMock.mockReset();
  mocks.getBetaGateMock.mockResolvedValue({ mainnet_acknowledged: false, notice: BETA_NOTICE });
  mocks.setBetaGateMock.mockReset();
  mocks.connectMock.mockReset();
  mocks.connectMock.mockResolvedValue(undefined);
  window.history.replaceState({}, '', '/send');
});

afterEach(() => {
  cleanup();
  resetBetaGateState();
  window.history.replaceState({}, '', '/');
});

describe('Send flow — mainnet beta warning dialog', () => {
  it('blocks a mainnet asset selection behind the warning dialog and proceeds once without persistence', async () => {
    const { getByTestId, queryByTestId, getByRole } = render(SendPage);
    await flush();

    await fireEvent.click(getByTestId('asset-btc'));
    await flush();

    expect(getByTestId('beta-warning-dialog')).toBeInTheDocument();
    expect(getByTestId('beta-warning-notice').textContent).toBe(BETA_NOTICE);
    expect(getByTestId('beta-warning-network').textContent).toContain('bitcoin');
    expect(getByRole('checkbox', { name: DO_NOT_WARN_LABEL })).toBeInTheDocument();
    expect(getByTestId('send-flow').getAttribute('data-step')).toBe('asset');

    await fireEvent.click(getByRole('button', { name: 'Continue' }));
    await flush();

    expect(queryByTestId('beta-warning-dialog')).toBeNull();
    expect(mocks.setBetaGateMock).not.toHaveBeenCalled();
    expect(gotoMock).not.toHaveBeenCalled();
    expect(getByTestId('send-flow').getAttribute('data-step')).toBe('recipient');
  });

  it('ticking "Do not warn me again" routes to the separate confirmation page instead of proceeding', async () => {
    const { getByTestId, queryByTestId, getByRole } = render(SendPage);
    await flush();

    await fireEvent.click(getByTestId('asset-btc'));
    await flush();

    await fireEvent.click(getByRole('checkbox', { name: DO_NOT_WARN_LABEL }));
    await fireEvent.click(getByRole('button', { name: 'Continue' }));
    await flush();

    expect(gotoMock).toHaveBeenCalledWith('/beta-gate');
    expect(mocks.setBetaGateMock).not.toHaveBeenCalled();
    expect(queryByTestId('beta-warning-dialog')).toBeNull();
    expect(getByTestId('send-flow').getAttribute('data-step')).toBe('asset');
  });

  it('does not warn when the beta gate is already acknowledged', async () => {
    mocks.getBetaGateMock.mockResolvedValue({ mainnet_acknowledged: true, notice: BETA_NOTICE });
    const { getByTestId, queryByTestId } = render(SendPage);
    await flush();

    await fireEvent.click(getByTestId('asset-btc'));
    await flush();

    expect(queryByTestId('beta-warning-dialog')).toBeNull();
    expect(getByTestId('send-flow').getAttribute('data-step')).toBe('recipient');
  });

  it('lets a testnet network through without the warning dialog', async () => {
    seedNetworks(false); // bitcoin-testnet is the btc family network
    const { getByTestId, queryByTestId } = render(SendPage);
    await flush();

    await fireEvent.click(getByTestId('asset-btc'));
    await flush();

    expect(queryByTestId('beta-warning-dialog')).toBeNull();
    expect(getByTestId('send-flow').getAttribute('data-step')).toBe('recipient');
  });

  it('guards the sign action on a deep-linked mainnet chain before starting the transaction', async () => {
    window.history.replaceState({}, '', `/send?chain=btc&to=${BTC_TO}&amount=0.001`);
    const { getByTestId, getByRole } = render(SendPage);
    await flush();

    // Deep link starts on the fee step; advance to review and press Review & Sign.
    await fireEvent.click(getByTestId('fee-continue'));
    await flush();
    await fireEvent.click(getByTestId('review-sign'));
    await flush();

    expect(getByTestId('beta-warning-dialog')).toBeInTheDocument();
    expect(mocks.sendTransactionMock).not.toHaveBeenCalled();

    await fireEvent.click(getByRole('button', { name: 'Continue' }));
    await flush();

    expect(mocks.sendTransactionMock).toHaveBeenCalledTimes(1);
    expect(mocks.sendTransactionMock.mock.calls[0][0].network).toBe('bitcoin');
  });
});
