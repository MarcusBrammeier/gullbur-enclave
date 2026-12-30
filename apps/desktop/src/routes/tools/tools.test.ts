import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

const mocks = vi.hoisted(() => ({
  x402PayMock: vi.fn(),
  ethCallMock: vi.fn(),
  replaceMock: vi.fn(),
  connectMock: vi.fn(async () => {}),
  getBetaGateMock: vi.fn(async () => ({ mainnet_acknowledged: false, notice: '' })),
  setBetaGateMock: vi.fn(async () => ({ mainnet_acknowledged: true, notice: '' })),
  mockVault: {
    connected: true,
    initialized: true,
    authStatus: 'password_unlocked',
    networks: [
      { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: false },
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: true },
      { id: 'base', name: 'Base', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: false },
      { id: 'base-sepolia', name: 'Base Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: true },
      { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true, is_testnet: false },
    ] as unknown[],
  },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  x402Pay: mocks.x402PayMock,
  ethCall: mocks.ethCallMock,
  replaceTransaction: mocks.replaceMock,
  connect: mocks.connectMock,
  getBetaGate: mocks.getBetaGateMock,
  setBetaGate: mocks.setBetaGateMock,
}));

import ToolsPage from './+page.svelte';
import BetaWarningDialog from '$lib/beta/BetaWarningDialog.svelte';
import { betaGate, resetBetaGateState } from '$lib/beta/betaGate.svelte';
import { toolTabFromHash } from './toolsModel';

const CONTRACT = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const SINGLE_WORD = `0x${'0'.repeat(63)}1`;
const WORD_ONE = `${'0'.repeat(63)}1`;
const WORD_TWO = `${'0'.repeat(62)}2a`;
const TWO_WORDS = `0x${WORD_ONE}${WORD_TWO}`;
const TX_HEX = '020000000001' + 'ab'.repeat(50);
const REPLACEMENT_HEX = '020000000001' + 'cd'.repeat(50);
const TXID = 'ef'.repeat(32);

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 14; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

function setUrl(url: string): void {
  window.history.replaceState({}, '', url);
}

beforeEach(() => {
  mocks.x402PayMock.mockReset();
  mocks.ethCallMock.mockReset();
  mocks.replaceMock.mockReset();
  resetBetaGateState();
  betaGate.loaded = true;
  betaGate.mainnet_acknowledged = true;
  setUrl('/tools');
});

afterEach(() => {
  cleanup();
  resetBetaGateState();
  setUrl('/');
});

describe('Tools route — tabs and hash routing', () => {
  it('renders the Tools header and defaults to the x402 Pay section', () => {
    const { getByTestId, getByRole, queryByTestId } = render(ToolsPage);
    expect(getByRole('heading', { level: 1, name: 'Tools' })).toBeInTheDocument();
    expect(getByTestId('page-header')).toBeInTheDocument();
    expect(getByTestId('tools-tab-x402')).toHaveAttribute('aria-selected', 'true');
    expect(getByTestId('tools-panel-x402')).toBeInTheDocument();
    expect(getByTestId('x402-card')).toBeInTheDocument();
    expect(getByRole('button', { name: 'Pay' })).toBeInTheDocument();
    expect(getByTestId('x402-approval-note')).toBeInTheDocument();
    expect(queryByTestId('contract-call-card')).toBeNull();
    expect(queryByTestId('speedup-card')).toBeNull();
  });

  it('switches to the Contract Call and Raw RBF sections on tab click and updates the hash', async () => {
    const { getByRole, getByTestId, queryByTestId } = render(ToolsPage);

    await fireEvent.click(getByRole('tab', { name: 'Contract Call' }));
    await flush();
    expect(window.location.hash).toBe('#contract');
    expect(getByTestId('tools-tab-contract')).toHaveAttribute('aria-selected', 'true');
    expect(getByTestId('contract-call-card')).toBeInTheDocument();
    expect(queryByTestId('x402-card')).toBeNull();

    await fireEvent.click(getByRole('tab', { name: 'Raw RBF / Broadcast' }));
    await flush();
    expect(window.location.hash).toBe('#rbf');
    expect(getByTestId('tools-tab-rbf')).toHaveAttribute('aria-selected', 'true');
    expect(getByTestId('speedup-card')).toBeInTheDocument();
    expect(getByTestId('speedup-submit')).toBeInTheDocument();
    expect(queryByTestId('contract-call-card')).toBeNull();
  });

  it('opens the tab named by the initial deep-link hash', () => {
    setUrl('/tools#contract');
    const contract = render(ToolsPage);
    expect(contract.getByTestId('tools-panel-contract')).toBeInTheDocument();
    expect(contract.queryByTestId('x402-card')).toBeNull();
    contract.unmount();

    setUrl('/tools#rbf');
    const rbf = render(ToolsPage);
    expect(rbf.getByTestId('tools-panel-rbf')).toBeInTheDocument();
    expect(rbf.getByTestId('speedup-card')).toBeInTheDocument();
    rbf.unmount();

    setUrl('/tools#speed-up');
    const legacy = render(ToolsPage);
    expect(legacy.getByTestId('tools-panel-rbf')).toBeInTheDocument();
  });

  it('falls back to x402 for an unknown hash', () => {
    setUrl('/tools#nope');
    const { getByTestId, queryByTestId } = render(ToolsPage);
    expect(getByTestId('tools-panel-x402')).toBeInTheDocument();
    expect(queryByTestId('tools-panel-contract')).toBeNull();
  });

  it('follows hashchange events after mount', async () => {
    const { getByTestId, queryByTestId } = render(ToolsPage);
    expect(getByTestId('tools-panel-x402')).toBeInTheDocument();

    setUrl('/tools#contract');
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flush();
    expect(getByTestId('tools-panel-contract')).toBeInTheDocument();
    expect(queryByTestId('x402-card')).toBeNull();
  });

  it('moves between tabs with arrow keys', async () => {
    const { getByTestId } = render(ToolsPage);
    const first = getByTestId('tools-tab-x402');
    first.focus();
    await fireEvent.keyDown(first, { key: 'ArrowRight' });
    await flush();
    expect(getByTestId('tools-tab-contract')).toHaveAttribute('aria-selected', 'true');
    expect(document.activeElement).toBe(getByTestId('tools-tab-contract'));
    await fireEvent.keyDown(getByTestId('tools-tab-contract'), { key: 'End' });
    await flush();
    expect(getByTestId('tools-tab-rbf')).toHaveAttribute('aria-selected', 'true');
  });

  it('normalises hash aliases to tool tab ids', () => {
    expect(toolTabFromHash('')).toBe('x402');
    expect(toolTabFromHash('#contract')).toBe('contract');
    expect(toolTabFromHash('#speed-up')).toBe('rbf');
    expect(toolTabFromHash('#contract-call')).toBe('contract');
    expect(toolTabFromHash('#unknown')).toBe('x402');
  });
});

describe('Tools route — x402 Pay section', () => {
  it('renders a paid x402 result with status, payment details and settlement header', async () => {
    mocks.x402PayMock.mockResolvedValue({
      status: 200,
      body: '{"ok":true}',
      paid: true,
      payment: {
        network: 'eip155:84532',
        asset: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
        amount: '10000',
        pay_to: '0x209693Bc6afc0C5328bA36FaF03C514EF312287C',
        valid_before: 1740000000,
      },
      settlement_header: 'eyJzdW...VlfQ==',
      url: 'https://example.com/paid',
    });
    const { getByLabelText, getByRole, getByTestId } = render(ToolsPage);

    await fireEvent.input(getByLabelText('URL'), { target: { value: 'https://example.com/paid' } });
    await fireEvent.click(getByRole('button', { name: 'Pay' }));
    await flush();

    expect(mocks.x402PayMock).toHaveBeenCalledWith({
      url: 'https://example.com/paid',
      method: 'GET',
      network: 'base-sepolia',
    });
    expect(getByTestId('x402-paid').textContent).toBe('Paid');
    expect(getByTestId('x402-status').textContent).toContain('200');
    expect(getByTestId('x402-settlement').textContent).toBe('eyJzdW...VlfQ==');
  });

  it('pre-guards Base mainnet selection with the beta warning before paying', async () => {
    betaGate.loaded = true;
    betaGate.mainnet_acknowledged = false;
    mocks.x402PayMock.mockResolvedValue({
      status: 200,
      body: '{"ok":true}',
      paid: true,
      payment: {
        network: 'eip155:8453',
        asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        amount: '2500',
        pay_to: '0x209693Bc6afc0C5328bA36FaF03C514EF312287C',
      },
      url: 'https://example.com/paid',
    });
    const page = render(ToolsPage);
    const dialog = render(BetaWarningDialog);

    await fireEvent.input(page.getByLabelText('URL'), { target: { value: 'https://example.com/paid' } });
    await fireEvent.change(page.getByLabelText('Network'), { target: { value: 'base' } });
    await flush();

    expect(dialog.getByTestId('beta-warning-dialog')).toBeInTheDocument();
    expect(dialog.getByTestId('beta-warning-network').textContent).toContain('base');
    expect(mocks.x402PayMock).not.toHaveBeenCalled();

    await fireEvent.click(dialog.getByRole('button', { name: 'Continue' }));
    await flush();
    await fireEvent.click(page.getByRole('button', { name: 'Pay' }));
    await flush();

    expect(mocks.x402PayMock).toHaveBeenCalledWith({
      url: 'https://example.com/paid',
      method: 'GET',
      network: 'base',
    });
    expect(dialog.queryByTestId('beta-warning-dialog')).toBeNull();
  });
});

describe('Tools route — Contract Call section', () => {
  it('chunks calldata input and return data into 32-byte words', async () => {
    mocks.ethCallMock.mockResolvedValue(TWO_WORDS);
    setUrl('/tools#contract');
    const { getByLabelText, getByRole, getByTestId, getAllByTestId } = render(ToolsPage);

    await fireEvent.input(getByLabelText('Contract address'), { target: { value: CONTRACT } });
    await fireEvent.input(getByLabelText('Call data (hex, optional)'), {
      target: { value: TWO_WORDS },
    });
    await tick();
    expect(getAllByTestId('contract-call-data-word')).toHaveLength(2);

    await fireEvent.click(getByRole('button', { name: 'Call contract' }));
    await flush();

    expect(mocks.ethCallMock).toHaveBeenCalledWith('ethereum', CONTRACT, TWO_WORDS);
    expect(getAllByTestId('contract-call-result-line')).toHaveLength(2);
    expect(getByTestId('contract-call-result-meta').textContent).toContain('2 word');
  });
});

describe('Tools route — Raw RBF / Broadcast section', () => {
  it('submits a replacement transaction with broadcast enabled by default', async () => {
    mocks.replaceMock.mockResolvedValue({
      replacement_tx_hex: REPLACEMENT_HEX,
      broadcasted: true,
      txid: TXID,
      network: 'bitcoin',
    });
    setUrl('/tools#rbf');
    const { getByLabelText, getByRole, getByTestId } = render(ToolsPage);

    await fireEvent.input(getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.click(getByRole('button', { name: 'Speed up transaction' }));
    await flush();

    expect(mocks.replaceMock).toHaveBeenCalledWith({
      network: 'bitcoin',
      tx_hex: TX_HEX,
      broadcast: true,
    });
    expect(getByTestId('speedup-result')).toBeInTheDocument();
    expect(getByTestId('speedup-broadcasted').textContent).toContain('Broadcast');
    expect(getByTestId('speedup-txid').textContent).toBe(TXID);
  });

  it('returns raw replacement hex without broadcasting when the checkbox is off', async () => {
    mocks.replaceMock.mockResolvedValue({
      replacement_tx_hex: REPLACEMENT_HEX,
      broadcasted: false,
      network: 'bitcoin',
    });
    setUrl('/tools#rbf');
    const { getByLabelText, getByRole, getByTestId } = render(ToolsPage);

    await fireEvent.input(getByLabelText('Transaction hex'), { target: { value: TX_HEX } });
    await fireEvent.click(getByTestId('speedup-broadcast'));
    await fireEvent.click(getByRole('button', { name: 'Speed up transaction' }));
    await flush();

    expect(mocks.replaceMock).toHaveBeenCalledWith({
      network: 'bitcoin',
      tx_hex: TX_HEX,
      broadcast: false,
    });
    expect(getByTestId('speedup-broadcasted').textContent).toContain('Not broadcast');
    expect(getByTestId('speedup-replacement-hex').textContent).toContain(REPLACEMENT_HEX);
  });
});
