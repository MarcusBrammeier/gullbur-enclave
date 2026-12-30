import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
  getBetaGateMock: vi.fn(),
  setBetaGateMock: vi.fn(),
  connectMock: vi.fn(),
  mockVault: { connected: true, networks: [] as { id: string; is_testnet?: boolean }[] },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  getBetaGate: mocks.getBetaGateMock,
  setBetaGate: mocks.setBetaGateMock,
  connect: mocks.connectMock,
}));

import BetaGateCard from './BetaGateCard.svelte';
import {
  BETA_NOTICE,
  ENABLE_MAINNET_LABEL,
  REENABLE_WARNINGS_LABEL,
  resetBetaGateState,
} from './betaGate.svelte';

const gotoMock = vi.mocked(goto);

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  resetBetaGateState();
  gotoMock.mockClear();
  mocks.getBetaGateMock.mockReset();
  mocks.setBetaGateMock.mockReset();
  mocks.connectMock.mockReset();
  mocks.connectMock.mockResolvedValue(undefined);
  mocks.mockVault.connected = true;
});

afterEach(() => {
  cleanup();
  resetBetaGateState();
});

describe('BetaGateCard — status, notice and toggle', () => {
  it('shows the locked status and notice, and routes to the confirmation page without persisting', async () => {
    mocks.getBetaGateMock.mockResolvedValue({
      mainnet_acknowledged: false,
      notice: BETA_NOTICE,
    });
    const { getByTestId, getByRole } = render(BetaGateCard);
    await flush();

    expect(getByTestId('beta-gate-card')).toBeInTheDocument();
    expect(getByTestId('beta-gate-status').textContent).toContain('Mainnet is behind the beta warning');
    expect(getByTestId('beta-gate-notice').textContent).toBe(BETA_NOTICE);

    const enable = getByRole('button', { name: ENABLE_MAINNET_LABEL });
    expect(enable).toBeInTheDocument();
    await fireEvent.click(enable);
    await flush();

    expect(gotoMock).toHaveBeenCalledWith('/beta-gate');
    expect(mocks.setBetaGateMock).not.toHaveBeenCalled();
  });

  it('shows the acknowledged status and re-enables warnings via vault.set_beta_gate(false)', async () => {
    mocks.getBetaGateMock.mockResolvedValue({
      mainnet_acknowledged: true,
      notice: BETA_NOTICE,
    });
    mocks.setBetaGateMock.mockResolvedValue({
      mainnet_acknowledged: false,
      notice: BETA_NOTICE,
    });
    const { getByTestId, getByRole } = render(BetaGateCard);
    await flush();

    expect(getByTestId('beta-gate-status').textContent).toContain('Mainnet is enabled');
    const reenable = getByRole('button', { name: REENABLE_WARNINGS_LABEL });
    await fireEvent.click(reenable);
    await flush();

    expect(mocks.setBetaGateMock).toHaveBeenCalledTimes(1);
    expect(mocks.setBetaGateMock).toHaveBeenCalledWith(false);
    expect(getByTestId('beta-gate-status').textContent).toContain('Mainnet is behind the beta warning');
    expect(getByRole('button', { name: ENABLE_MAINNET_LABEL })).toBeInTheDocument();
  });

  it('surfaces a persistence error instead of pretending the toggle worked', async () => {
    mocks.getBetaGateMock.mockResolvedValue({
      mainnet_acknowledged: true,
      notice: BETA_NOTICE,
    });
    mocks.setBetaGateMock.mockRejectedValue(new Error('vault locked'));
    const { getByTestId, getByRole } = render(BetaGateCard);
    await flush();

    await fireEvent.click(getByRole('button', { name: REENABLE_WARNINGS_LABEL }));
    await flush();

    expect(getByTestId('beta-gate-error').textContent).toContain('vault locked');
    expect(getByTestId('beta-gate-status').textContent).toContain('Mainnet is enabled');
  });
});
