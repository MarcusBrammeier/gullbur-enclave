import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
  x402PayMock: vi.fn(),
  connectMock: vi.fn(async () => {}),
  getBetaGateMock: vi.fn(async () => ({ mainnet_acknowledged: false, notice: '' })),
  setBetaGateMock: vi.fn(async () => ({ mainnet_acknowledged: true, notice: '' })),
  mockVault: {
    connected: true,
    networks: [
      { id: 'base', name: 'Base', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: false },
      { id: 'base-sepolia', name: 'Base Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: true },
    ] as unknown[],
  },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  x402Pay: mocks.x402PayMock,
  connect: mocks.connectMock,
  getBetaGate: mocks.getBetaGateMock,
  setBetaGate: mocks.setBetaGateMock,
}));

import X402PayCard from './X402PayCard.svelte';
import BetaWarningDialog from '$lib/beta/BetaWarningDialog.svelte';
import {
  BETA_NOTICE,
  DO_NOT_WARN_LABEL,
  betaGate,
  resetBetaGateState,
} from '$lib/beta/betaGate.svelte';

const PAID_RESPONSE = {
  status: 200,
  body: '{"ok":true,"resource":"https://example.com/paid"}',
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
};

const FREE_RESPONSE = {
  status: 200,
  body: '{"hello":"world"}',
  paid: false,
  url: 'https://example.com/free',
};

const gotoMock = vi.mocked(goto);

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 14; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

function acknowledgeGate(): void {
  betaGate.loaded = true;
  betaGate.mainnet_acknowledged = true;
}

beforeEach(() => {
  mocks.x402PayMock.mockReset();
  mocks.setBetaGateMock.mockReset();
  resetBetaGateState();
  acknowledgeGate();
  gotoMock.mockClear();
});

afterEach(() => {
  cleanup();
  resetBetaGateState();
});

describe('X402PayCard — form and approval note', () => {
  it('defaults to GET on base-sepolia, hides the body and notes the approval prompt', () => {
    const { getByLabelText, getByTestId, queryByLabelText, getByRole } = render(X402PayCard);

    expect(getByLabelText('URL')).toBeInTheDocument();
    expect(getByRole('radiogroup', { name: 'Method' })).toBeInTheDocument();
    expect(getByRole('radio', { name: 'GET' })).toHaveAttribute('aria-checked', 'true');
    const network = getByLabelText('Network') as HTMLSelectElement;
    expect(network.value).toBe('base-sepolia');
    expect(getByRole('option', { name: 'Base Sepolia' })).toBeInTheDocument();
    expect(getByRole('option', { name: 'Base' })).toBeInTheDocument();
    expect(queryByLabelText('Request body')).not.toBeInTheDocument();
    expect(getByTestId('x402-approval-note').textContent).toContain(
      'You will be asked to approve the payment in the approval prompt',
    );
    expect(getByTestId('x402-response-placeholder')).toBeInTheDocument();
  });

  it('shows the body textarea for POST and sends the trimmed body', async () => {
    mocks.x402PayMock.mockResolvedValue(PAID_RESPONSE);
    const { getByLabelText, getByRole } = render(X402PayCard);

    await fireEvent.input(getByLabelText('URL'), { target: { value: ' https://example.com/paid ' } });
    await fireEvent.click(getByRole('radio', { name: 'POST' }));
    await tick();
    expect(getByLabelText('Request body')).toBeInTheDocument();
    await fireEvent.input(getByLabelText('Request body'), { target: { value: ' {"prompt":"hello"} ' } });
    await fireEvent.change(getByLabelText('Network'), { target: { value: 'base' } });
    await flush();
    await fireEvent.click(getByRole('button', { name: 'Pay' }));
    await flush();

    expect(mocks.x402PayMock).toHaveBeenCalledWith({
      url: 'https://example.com/paid',
      method: 'POST',
      body: '{"prompt":"hello"}',
      network: 'base',
    });
  });

  it('omits the body when POST is blank and GET never sends one', async () => {
    mocks.x402PayMock.mockResolvedValue(PAID_RESPONSE);
    const { getByLabelText, getByRole } = render(X402PayCard);

    await fireEvent.input(getByLabelText('URL'), { target: { value: 'https://example.com/paid' } });
    await fireEvent.click(getByRole('radio', { name: 'POST' }));
    await tick();
    await fireEvent.click(getByRole('button', { name: 'Pay' }));
    await flush();

    expect(mocks.x402PayMock).toHaveBeenCalledWith({
      url: 'https://example.com/paid',
      method: 'POST',
      network: 'base-sepolia',
    });
    expect(mocks.x402PayMock.mock.calls[0][0]).not.toHaveProperty('body');

    mocks.x402PayMock.mockClear();
    await fireEvent.click(getByRole('radio', { name: 'GET' }));
    await tick();
    await fireEvent.input(getByLabelText('URL'), { target: { value: 'https://example.com/paid' } });
    await fireEvent.click(getByRole('button', { name: 'Pay' }));
    await flush();

    expect(mocks.x402PayMock).toHaveBeenCalledWith({
      url: 'https://example.com/paid',
      method: 'GET',
      network: 'base-sepolia',
    });
  });

  it('rejects an invalid URL before calling the vault', async () => {
    const { getByLabelText, getByTestId, getByRole } = render(X402PayCard);
    await fireEvent.input(getByLabelText('URL'), { target: { value: 'ftp://example.com/x' } });
    await fireEvent.click(getByRole('button', { name: 'Pay' }));
    await flush();

    expect(getByTestId('x402-error').textContent).toContain('http(s) URL');
    expect(mocks.x402PayMock).not.toHaveBeenCalled();
  });

  it('sends optional request headers from the key-value editor', async () => {
    mocks.x402PayMock.mockResolvedValue(PAID_RESPONSE);
    const { getByLabelText, getByRole, getByTestId } = render(X402PayCard);

    await fireEvent.input(getByLabelText('URL'), { target: { value: 'https://example.com/paid' } });
    await fireEvent.click(getByRole('button', { name: 'Add header' }));
    await tick();
    expect(getByTestId('x402-header-row')).toBeInTheDocument();
    await fireEvent.input(getByLabelText('Header name'), { target: { value: 'Authorization' } });
    await fireEvent.input(getByLabelText('Header value'), { target: { value: 'Bearer abc' } });
    await fireEvent.click(getByRole('button', { name: 'Pay' }));
    await flush();

    expect(mocks.x402PayMock).toHaveBeenCalledWith({
      url: 'https://example.com/paid',
      method: 'GET',
      headers: { Authorization: 'Bearer abc' },
      network: 'base-sepolia',
    });
  });

  it('surfaces a header validation error and does not pay', async () => {
    const { getByLabelText, getByRole, getByTestId } = render(X402PayCard);
    await fireEvent.input(getByLabelText('URL'), { target: { value: 'https://example.com/paid' } });
    await fireEvent.click(getByRole('button', { name: 'Add header' }));
    await tick();
    await fireEvent.input(getByLabelText('Header name'), { target: { value: 'Bad Header' } });
    await fireEvent.input(getByLabelText('Header value'), { target: { value: 'x' } });
    await fireEvent.click(getByRole('button', { name: 'Pay' }));
    await flush();

    expect(getByTestId('x402-error').textContent).toContain('Invalid header name');
    expect(mocks.x402PayMock).not.toHaveBeenCalled();
  });
});

describe('X402PayCard — result states', () => {
  it('shows payment details, status, body preview and settlement header when paid', async () => {
    mocks.x402PayMock.mockResolvedValue(PAID_RESPONSE);
    const { getByLabelText, getByTestId, getByRole } = render(X402PayCard);

    await fireEvent.input(getByLabelText('URL'), { target: { value: 'https://example.com/paid' } });
    await fireEvent.click(getByRole('button', { name: 'Pay' }));
    await flush();

    expect(getByTestId('x402-result')).toBeInTheDocument();
    expect(getByTestId('x402-status').textContent).toContain('200');
    expect(getByTestId('x402-paid').textContent).toBe('Paid');
    expect(getByTestId('x402-amount').textContent).toBe('10000');
    expect(getByTestId('x402-asset').textContent).toBe('0x036CbD53842c5426634e7929541eC2318f3dCF7e');
    expect(getByTestId('x402-payment-network').textContent).toContain('Base Sepolia');
    expect(getByTestId('x402-pay-to').textContent).toBe('0x209693Bc6afc0C5328bA36FaF03C514EF312287C');
    expect(getByTestId('x402-valid-before').textContent).toBe('1740000000');
    expect(getByTestId('x402-settlement').textContent).toBe('eyJzdW...VlfQ==');
    expect(getByTestId('x402-body-preview').textContent).toContain('"ok":true');
    expect(getByRole('button', { name: 'Copy settlement header' })).toBeInTheDocument();
  });

  it('shows status and body preview without payment details when paid is false', async () => {
    mocks.x402PayMock.mockResolvedValue(FREE_RESPONSE);
    const { getByLabelText, getByTestId, getByRole, queryByTestId } = render(X402PayCard);

    await fireEvent.input(getByLabelText('URL'), { target: { value: 'https://example.com/free' } });
    await fireEvent.click(getByRole('button', { name: 'Pay' }));
    await flush();

    expect(getByTestId('x402-status').textContent).toContain('200');
    expect(getByTestId('x402-paid').textContent).toBe('Not paid');
    expect(getByTestId('x402-no-payment').textContent).toContain('No payment was required');
    expect(getByTestId('x402-body-preview').textContent).toContain('"hello":"world"');
    expect(queryByTestId('x402-payment-details')).not.toBeInTheDocument();
    expect(queryByTestId('x402-settlement')).not.toBeInTheDocument();
  });

  it('surfaces a denied approval (-32001) and shows no result', async () => {
    mocks.x402PayMock.mockRejectedValue(new Error('User denied: Looks like a scam'));
    const { getByLabelText, getByTestId, getByRole, queryByTestId } = render(X402PayCard);

    await fireEvent.input(getByLabelText('URL'), { target: { value: 'https://example.com/paid' } });
    await fireEvent.click(getByRole('button', { name: 'Pay' }));
    await flush();

    const error = getByTestId('x402-error').textContent ?? '';
    expect(error).toContain('Payment denied');
    expect(error).toContain('User denied: Looks like a scam');
    expect(error).toContain('Nothing was paid');
    expect(queryByTestId('x402-result')).not.toBeInTheDocument();
  });

  it('keeps the Pay button pending while the approval prompt is open', async () => {
    let resolvePay!: (value: unknown) => void;
    mocks.x402PayMock.mockImplementation(
      () =>
        new Promise((resolve) => {
          resolvePay = resolve;
        }),
    );
    const { getByLabelText, getByTestId, getByRole } = render(X402PayCard);

    await fireEvent.input(getByLabelText('URL'), { target: { value: 'https://example.com/paid' } });
    await fireEvent.click(getByRole('button', { name: 'Pay' }));
    await flush();

    const button = getByRole('button', { name: /Waiting for approval/ }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    expect(getByTestId('x402-pending').textContent).toContain('Waiting for approval');
    expect(mocks.x402PayMock).toHaveBeenCalledTimes(1);

    resolvePay(PAID_RESPONSE);
    await flush();
    const idle = getByRole('button', { name: 'Pay' }) as HTMLButtonElement;
    expect(idle.disabled).toBe(false);
    expect(getByTestId('x402-result')).toBeInTheDocument();
  });
});

describe('X402PayCard — Base mainnet beta pre-guard', () => {
  it('opens the beta warning dialog on selecting Base mainnet and pays once after Continue', async () => {
    betaGate.loaded = true;
    betaGate.mainnet_acknowledged = false;
    mocks.x402PayMock.mockResolvedValue(PAID_RESPONSE);
    const card = render(X402PayCard);
    const dialog = render(BetaWarningDialog);

    await fireEvent.input(card.getByLabelText('URL'), { target: { value: 'https://example.com/paid' } });
    await fireEvent.change(card.getByLabelText('Network'), { target: { value: 'base' } });
    await flush();

    expect(dialog.getByTestId('beta-warning-dialog')).toBeInTheDocument();
    expect(dialog.getByTestId('beta-warning-notice').textContent).toBe(BETA_NOTICE);
    expect(dialog.getByTestId('beta-warning-network').textContent).toContain('base');
    expect(mocks.x402PayMock).not.toHaveBeenCalled();

    await fireEvent.click(dialog.getByRole('button', { name: 'Continue' }));
    await flush();

    expect(dialog.queryByTestId('beta-warning-dialog')).toBeNull();
    expect(mocks.setBetaGateMock).not.toHaveBeenCalled();
    expect(mocks.x402PayMock).not.toHaveBeenCalled();
    expect((card.getByLabelText('Network') as HTMLSelectElement).value).toBe('base');

    await fireEvent.click(card.getByRole('button', { name: 'Pay' }));
    await flush();

    expect(mocks.x402PayMock).toHaveBeenCalledWith({
      url: 'https://example.com/paid',
      method: 'GET',
      network: 'base',
    });
    expect(dialog.queryByTestId('beta-warning-dialog')).toBeNull();
  });

  it('reverts to Base Sepolia when the beta warning is cancelled', async () => {
    betaGate.loaded = true;
    betaGate.mainnet_acknowledged = false;
    const card = render(X402PayCard);
    const dialog = render(BetaWarningDialog);

    await fireEvent.change(card.getByLabelText('Network'), { target: { value: 'base' } });
    await flush();
    expect(dialog.getByTestId('beta-warning-dialog')).toBeInTheDocument();

    await fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
    await flush();

    expect(dialog.queryByTestId('beta-warning-dialog')).toBeNull();
    expect((card.getByLabelText('Network') as HTMLSelectElement).value).toBe('base-sepolia');
    expect(mocks.x402PayMock).not.toHaveBeenCalled();
  });

  it('routes to /beta-gate without paying when "Do not warn me again" is ticked', async () => {
    betaGate.loaded = true;
    betaGate.mainnet_acknowledged = false;
    const card = render(X402PayCard);
    const dialog = render(BetaWarningDialog);

    await fireEvent.change(card.getByLabelText('Network'), { target: { value: 'base' } });
    await flush();
    await fireEvent.click(dialog.getByRole('checkbox', { name: DO_NOT_WARN_LABEL }));
    await fireEvent.click(dialog.getByRole('button', { name: 'Continue' }));
    await flush();

    expect(gotoMock).toHaveBeenCalledWith('/beta-gate');
    expect(mocks.setBetaGateMock).not.toHaveBeenCalled();
    expect(mocks.x402PayMock).not.toHaveBeenCalled();
    expect((card.getByLabelText('Network') as HTMLSelectElement).value).toBe('base-sepolia');
  });

  it('pays Base Sepolia directly while the mainnet gate is locked', async () => {
    betaGate.loaded = true;
    betaGate.mainnet_acknowledged = false;
    mocks.x402PayMock.mockResolvedValue(PAID_RESPONSE);
    const card = render(X402PayCard);
    const dialog = render(BetaWarningDialog);

    await fireEvent.input(card.getByLabelText('URL'), { target: { value: 'https://example.com/paid' } });
    await fireEvent.click(card.getByRole('button', { name: 'Pay' }));
    await flush();

    expect(dialog.queryByTestId('beta-warning-dialog')).toBeNull();
    expect(mocks.x402PayMock).toHaveBeenCalledWith({
      url: 'https://example.com/paid',
      method: 'GET',
      network: 'base-sepolia',
    });
  });

  it('still warns for Base mainnet when the network directory does not list base', async () => {
    betaGate.loaded = true;
    betaGate.mainnet_acknowledged = false;
    const originalNetworks = mocks.mockVault.networks;
    mocks.mockVault.networks = [];
    try {
      const card = render(X402PayCard);
      const dialog = render(BetaWarningDialog);
      await fireEvent.change(card.getByLabelText('Network'), { target: { value: 'base' } });
      await flush();

      expect(dialog.getByTestId('beta-warning-dialog')).toBeInTheDocument();
      expect(dialog.getByTestId('beta-warning-network').textContent).toContain('base');
      expect((card.getByLabelText('Network') as HTMLSelectElement).value).toBe('base');
    } finally {
      mocks.mockVault.networks = originalNetworks;
    }
  });
});
