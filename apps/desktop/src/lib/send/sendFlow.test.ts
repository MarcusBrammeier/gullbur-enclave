import { describe, it, expect, vi, beforeEach } from 'vitest';

const mocks = vi.hoisted(() => ({
  vault: {
    connected: true,
    testnetOnly: false,
    networks: [] as Array<Record<string, unknown>>,
    accounts: [] as Array<Record<string, unknown>>,
  },
  sendTransaction: vi.fn(),
  sendToken: vi.fn(),
  estimateFee: vi.fn(),
  validateAddress: vi.fn(),
  tokenMetadata: vi.fn(),
  tokenBalance: vi.fn(),
  addressBookList: vi.fn(),
  addressBookAdd: vi.fn(),
  getTransactionHistory: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.vault,
  sendTransaction: mocks.sendTransaction,
  sendToken: mocks.sendToken,
  estimateFee: mocks.estimateFee,
  validateAddress: mocks.validateAddress,
  tokenMetadata: mocks.tokenMetadata,
  tokenBalance: mocks.tokenBalance,
  addressBookList: mocks.addressBookList,
  addressBookAdd: mocks.addressBookAdd,
  getTransactionHistory: mocks.getTransactionHistory,
}));

vi.mock('$lib/beta/betaGate.svelte', () => ({
  guardMainnetAction: vi.fn().mockResolvedValue(true),
}));

import { createSendFlow } from './sendFlow.svelte';
import { TESTNET_ONLY_BLOCK_TEXT } from './sendModel';

const ETH_A = '0x1111111111111111111111111111111111111111';
const ETH_B = '0x2222222222222222222222222222222222222222';
const POLY_A = '0x3333333333333333333333333333333333333333';
const TOKEN = '0xA0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const EVM_TO = '0x9858EfFD232B4033E47d90003D41EC34EcaEda94';

beforeEach(() => {
  mocks.vault.connected = true;
  mocks.vault.testnetOnly = false;
  mocks.vault.networks = [
    { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: false },
    { id: 'polygon', name: 'Polygon', symbol: 'POL', unit: 'POL', decimals: 18, is_testnet: false },
  ];
  mocks.vault.accounts = [
    { id: 'eth-1', network: 'ethereum', address: ETH_A, index: 1, balance: { confirmed: '1' } },
    { id: 'eth-0', network: 'ethereum', address: ETH_B, index: 0, balance: { confirmed: '2' } },
    { id: 'poly-0', network: 'polygon', address: POLY_A, index: 0, balance: { confirmed: '3' } },
  ];
  mocks.addressBookList.mockResolvedValue([]);
  mocks.getTransactionHistory.mockResolvedValue([]);
  mocks.tokenMetadata.mockResolvedValue({ name: 'USD Coin', symbol: 'USDC', decimals: 6, address: TOKEN });
  mocks.tokenBalance.mockResolvedValue('0');
});

describe('SendFlow initialFrom hint', () => {
  it('matches an account only on the same network (never across chain family)', () => {
    const flow = createSendFlow({
      initialChain: 'evm',
      initialNetwork: 'ethereum',
      initialFrom: 'poly-0',
    });
    // poly-0 is on Polygon, not the selected Ethereum network.
    expect(flow.from).toBe(ETH_A);
  });

  it('uses the hint when it matches the exact network address or id', () => {
    const flow = createSendFlow({
      initialChain: 'evm',
      initialNetwork: 'ethereum',
      initialFrom: 'eth-0',
    });
    expect(flow.from).toBe(ETH_B);
  });

  it('clears the hint on asset switch and resetFlow', async () => {
    const flow = createSendFlow({
      initialChain: 'evm',
      initialNetwork: 'ethereum',
      initialFrom: 'eth-0',
    });
    expect(flow.from).toBe(ETH_B);
    await flow.selectAsset('evm');
    expect(flow.from).toBe(ETH_A);
    flow.resetFlow();
    expect(flow.from).toBe('');
  });
});

describe('SendFlow scanned token QR guard', () => {
  it('does not overwrite the recipient when token scan guards reject the network', () => {
    mocks.vault.testnetOnly = true;
    const flow = createSendFlow({ initialChain: 'evm', initialNetwork: 'ethereum' });
    flow.setTo(EVM_TO);

    flow.applyScannedCode(`ethereum:${TOKEN}@1/transfer?address=${EVM_TO}&uint256=1500000`);

    expect(flow.to).toBe(EVM_TO);
    expect(flow.tokenContract).toBe('');
    expect(flow.testnetBlockText).toContain(TESTNET_ONLY_BLOCK_TEXT);
  });
});
