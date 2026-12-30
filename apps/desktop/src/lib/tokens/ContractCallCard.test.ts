import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';

const mocks = vi.hoisted(() => ({
  ethCallMock: vi.fn(),
  connectMock: vi.fn(async () => {}),
  getBetaGateMock: vi.fn(async () => ({ mainnet_acknowledged: false, notice: '' })),
  setBetaGateMock: vi.fn(async () => ({ mainnet_acknowledged: true, notice: '' })),
  mockVault: {
    connected: true,
    networks: [
      { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: false },
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: true },
      { id: 'base', name: 'Base', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: false },
      { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true, is_testnet: false },
    ],
  },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  ethCall: mocks.ethCallMock,
  connect: mocks.connectMock,
  getBetaGate: mocks.getBetaGateMock,
  setBetaGate: mocks.setBetaGateMock,
}));

import ContractCallCard from './ContractCallCard.svelte';
import BetaWarningDialog from '$lib/beta/BetaWarningDialog.svelte';
import { betaGate, resetBetaGateState } from '$lib/beta/betaGate.svelte';

const CONTRACT = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const SINGLE_WORD = `0x${'0'.repeat(63)}1`;
const WORD_ONE = `${'0'.repeat(63)}1`;
const WORD_TWO = `${'0'.repeat(62)}2a`;
const FORTY_TWO = `0x${WORD_TWO}`;
const TWO_WORDS = `0x${WORD_ONE}${WORD_TWO}`;
const HELLO_HEX = '0x48656c6c6f';

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 12; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

function acknowledgeGate(): void {
  betaGate.loaded = true;
  betaGate.mainnet_acknowledged = true;
}

async function callContract(
  view: ReturnType<typeof render>,
  options: { contract?: string; data?: string; network?: string } = {},
): Promise<void> {
  if (options.network) {
    await fireEvent.change(view.getByLabelText('Network'), { target: { value: options.network } });
  }
  await fireEvent.input(view.getByLabelText('Contract address'), {
    target: { value: options.contract ?? CONTRACT },
  });
  if (options.data !== undefined) {
    await fireEvent.input(view.getByLabelText('Call data (hex, optional)'), {
      target: { value: options.data },
    });
  }
  await fireEvent.click(view.getByRole('button', { name: 'Call contract' }));
  await flush();
}

beforeEach(() => {
  mocks.ethCallMock.mockReset();
  resetBetaGateState();
  acknowledgeGate();
});

afterEach(() => {
  cleanup();
  resetBetaGateState();
});

describe('ContractCallCard — form and validation', () => {
  it('lists EVM networks only and defaults to the first one', () => {
    const { getByLabelText, getByRole, queryByRole } = render(ContractCallCard);
    const select = getByLabelText('Network') as HTMLSelectElement;
    expect(select.value).toBe('ethereum');
    expect(getByRole('option', { name: 'Sepolia' })).toBeInTheDocument();
    expect(getByRole('option', { name: 'Base' })).toBeInTheDocument();
    expect(queryByRole('option', { name: 'Bitcoin' })).not.toBeInTheDocument();
  });

  it('calls vault.eth_call with the contract and data and shows the chunked hex result', async () => {
    mocks.ethCallMock.mockResolvedValue(SINGLE_WORD);
    const view = render(ContractCallCard);

    await callContract(view, { data: '0x313ce567' });

    expect(mocks.ethCallMock).toHaveBeenCalledWith('ethereum', CONTRACT, '0x313ce567');
    expect(view.getByTestId('contract-call-result').textContent).toContain('0x0000000000000000');
    expect(view.getByTestId('contract-call-result-meta').textContent).toContain('32 bytes');
    expect(view.getByTestId('contract-call-result-meta').textContent).toContain('1 word');
  });

  it('omits optional data when the field is blank', async () => {
    mocks.ethCallMock.mockResolvedValue('0x');
    const view = render(ContractCallCard);
    await callContract(view);
    expect(mocks.ethCallMock).toHaveBeenCalledWith('ethereum', CONTRACT, '');
    expect(view.getByTestId('contract-call-result-empty').textContent).toContain('no data');
  });

  it('rejects an invalid contract address and non-hex data before calling', async () => {
    const view = render(ContractCallCard);
    await fireEvent.input(view.getByLabelText('Contract address'), { target: { value: '0x12' } });
    await fireEvent.click(view.getByRole('button', { name: 'Call contract' }));
    await flush();
    expect(view.getByTestId('contract-call-error').textContent).toContain('contract address');
    expect(mocks.ethCallMock).not.toHaveBeenCalled();

    await fireEvent.input(view.getByLabelText('Contract address'), { target: { value: CONTRACT } });
    await fireEvent.input(view.getByLabelText('Call data (hex, optional)'), { target: { value: 'zz' } });
    await flush();
    expect(view.getByTestId('contract-call-data-error').textContent).toContain('0x-prefixed hex');
    await fireEvent.click(view.getByRole('button', { name: 'Call contract' }));
    await flush();
    expect(view.getByTestId('contract-call-error').textContent).toContain('0x-prefixed hex');
    expect(mocks.ethCallMock).not.toHaveBeenCalled();
  });

  it('shows the error when the contract call fails', async () => {
    mocks.ethCallMock.mockRejectedValue(new Error('Contract call failed: execution reverted'));
    const view = render(ContractCallCard);
    await callContract(view);
    expect(view.getByTestId('contract-call-error').textContent).toContain('execution reverted');
  });
});

describe('ContractCallCard — word chunking and decoding', () => {
  it('renders one 0x-prefixed line per 32-byte word for multi-word return data', async () => {
    mocks.ethCallMock.mockResolvedValue(TWO_WORDS);
    const view = render(ContractCallCard);
    await callContract(view);

    const lines = view.getAllByTestId('contract-call-result-line');
    expect(lines).toHaveLength(2);
    expect(lines[0].textContent).toBe(`0x${WORD_ONE}`);
    expect(lines[1].textContent).toBe(`0x${WORD_TWO}`);
    expect(view.getByTestId('contract-call-result-meta').textContent).toContain('64 bytes');
    expect(view.getByTestId('contract-call-result-meta').textContent).toContain('2 word');
    expect(view.getByRole('button', { name: 'Copy return data' })).toBeInTheDocument();
  });

  it('previews the calldata input in word chunks while typing', async () => {
    const view = render(ContractCallCard);
    await fireEvent.input(view.getByLabelText('Call data (hex, optional)'), {
      target: { value: TWO_WORDS },
    });
    await tick();

    const preview = view.getByTestId('contract-call-data-preview');
    expect(preview.textContent).toContain('64 bytes');
    expect(preview.textContent).toContain('2 word');
    const words = within(preview).getAllByTestId('contract-call-data-word');
    expect(words).toHaveLength(2);
    expect(words[0].textContent).toBe(`0x${WORD_ONE}`);
    expect(words[1].textContent).toBe(`0x${WORD_TWO}`);
  });

  it('decodes the return data as uint256 when the mode is switched', async () => {
    mocks.ethCallMock.mockResolvedValue(FORTY_TWO);
    const view = render(ContractCallCard);
    await callContract(view);

    await fireEvent.click(view.getByRole('radio', { name: 'uint256' }));
    await flush();
    const lines = view.getAllByTestId('contract-call-result-line');
    expect(lines).toHaveLength(1);
    expect(lines[0].textContent).toBe('42');
  });

  it('decodes the return data as UTF-8 when the mode is switched', async () => {
    mocks.ethCallMock.mockResolvedValue(HELLO_HEX);
    const view = render(ContractCallCard);
    await callContract(view);

    await fireEvent.click(view.getByRole('radio', { name: 'UTF-8' }));
    await flush();
    expect(view.getByTestId('contract-call-result').textContent).toContain('Hello');

    await fireEvent.click(view.getByRole('radio', { name: 'Raw' }));
    await flush();
    expect(view.getByTestId('contract-call-result').textContent).toBe(HELLO_HEX);
  });
});

describe('ContractCallCard — mainnet beta gate', () => {
  it('opens the beta warning dialog before a mainnet eth_call and only calls after Continue', async () => {
    betaGate.loaded = true;
    betaGate.mainnet_acknowledged = false;
    mocks.ethCallMock.mockResolvedValue(SINGLE_WORD);
    const view = render(ContractCallCard);
    const dialog = render(BetaWarningDialog);

    await fireEvent.input(view.getByLabelText('Contract address'), { target: { value: CONTRACT } });
    await fireEvent.click(view.getByRole('button', { name: 'Call contract' }));
    await flush();

    expect(dialog.getByTestId('beta-warning-dialog')).toBeInTheDocument();
    expect(dialog.getByTestId('beta-warning-network').textContent).toContain('ethereum');
    expect(mocks.ethCallMock).not.toHaveBeenCalled();

    await fireEvent.click(dialog.getByRole('button', { name: 'Continue' }));
    await flush();

    expect(dialog.queryByTestId('beta-warning-dialog')).toBeNull();
    expect(mocks.ethCallMock).toHaveBeenCalledTimes(1);
    expect(mocks.setBetaGateMock).not.toHaveBeenCalled();
  });

  it('calls a testnet contract directly without the beta warning', async () => {
    betaGate.loaded = true;
    betaGate.mainnet_acknowledged = false;
    mocks.ethCallMock.mockResolvedValue(SINGLE_WORD);
    const view = render(ContractCallCard);
    const dialog = render(BetaWarningDialog);

    await callContract(view, { network: 'sepolia' });

    expect(dialog.queryByTestId('beta-warning-dialog')).toBeNull();
    expect(mocks.ethCallMock).toHaveBeenCalledWith('sepolia', CONTRACT, '');
  });
});
