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

import BetaGateConfirmPage from './+page.svelte';
import { BETA_NOTICE, resetBetaGateState } from '$lib/beta/betaGate.svelte';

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
  mocks.getBetaGateMock.mockResolvedValue({
    mainnet_acknowledged: false,
    notice: BETA_NOTICE,
  });
  mocks.setBetaGateMock.mockResolvedValue({
    mainnet_acknowledged: true,
    notice: BETA_NOTICE,
  });
});

afterEach(() => {
  cleanup();
  resetBetaGateState();
});

describe('Beta gate confirmation page', () => {
  it('shows the full warning and persists only when Confirm is clicked', async () => {
    const { getByTestId, getByRole } = render(BetaGateConfirmPage);
    await flush();

    expect(getByTestId('beta-gate-confirm-notice').textContent).toBe(BETA_NOTICE);
    expect(mocks.setBetaGateMock).not.toHaveBeenCalled();

    await fireEvent.click(getByRole('button', { name: 'Confirm' }));
    await flush();

    expect(mocks.setBetaGateMock).toHaveBeenCalledTimes(1);
    expect(mocks.setBetaGateMock).toHaveBeenCalledWith(true);
    expect(getByTestId('beta-gate-confirmed').textContent).toContain('Mainnet is enabled');
  });

  it('cancelling returns to Capabilities without persisting the acknowledgement', async () => {
    const { getByRole } = render(BetaGateConfirmPage);
    await flush();

    await fireEvent.click(getByRole('button', { name: 'Cancel' }));
    await flush();

    expect(mocks.setBetaGateMock).not.toHaveBeenCalled();
    expect(gotoMock).toHaveBeenCalledWith('/capabilities');
  });

  it('shows a busy label and disables Confirm while the acknowledgement persists', async () => {
    let resolveSet: (value: unknown) => void = () => {};
    mocks.setBetaGateMock.mockReturnValueOnce(
      new Promise((resolve) => {
        resolveSet = resolve;
      }),
    );
    const { getByRole, getByTestId, queryByTestId } = render(BetaGateConfirmPage);
    await flush();

    await fireEvent.click(getByRole('button', { name: 'Confirm' }));
    await flush();

    const busyButton = getByRole('button', { name: /Confirming/ });
    expect(busyButton).toBeDisabled();
    expect(busyButton).toHaveAttribute('aria-busy', 'true');
    expect(getByTestId('beta-gate-status-icon')).toHaveAttribute('data-state', 'warning');
    expect(queryByTestId('beta-gate-confirmed')).toBeNull();

    await act(async () => {
      resolveSet({ mainnet_acknowledged: true, notice: BETA_NOTICE });
      await flush();
    });

    expect(getByTestId('beta-gate-confirmed')).toBeInTheDocument();
    expect(getByTestId('beta-gate-status-icon')).toHaveAttribute('data-state', 'confirmed');
    expect(getByTestId('beta-gate-confirmed').getAttribute('role')).toBe('status');
  });

  it('Escape returns to Capabilities without persisting', async () => {
    const { queryByTestId } = render(BetaGateConfirmPage);
    await flush();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await flush();

    expect(mocks.setBetaGateMock).not.toHaveBeenCalled();
    expect(gotoMock).toHaveBeenCalledWith('/capabilities');
    expect(queryByTestId('beta-gate-confirmed')).toBeNull();
  });

  it('moves focus to the heading on mount', async () => {
    const { getByRole } = render(BetaGateConfirmPage);
    await flush();

    const heading = getByRole('heading', { level: 1 });
    expect(heading).toHaveAttribute('tabindex', '-1');
    expect(document.activeElement).toBe(heading);
  });

  it('shows the mainnet risk copy and a warning icon before confirmation', async () => {
    const { getByTestId } = render(BetaGateConfirmPage);
    await flush();

    const risk = getByTestId('beta-gate-risk');
    expect(risk.textContent).toContain('Mainnet lets you move real funds');
    expect(risk.textContent).toContain('both gates must be open');
    expect(getByTestId('beta-gate-status-icon')).toHaveAttribute('data-state', 'warning');
    expect(getByTestId('beta-gate-lede').textContent).toContain('only place');
  });

  it('surfaces a persistence failure and re-enables Confirm', async () => {
    mocks.setBetaGateMock.mockRejectedValue(new Error('Vault is locked'));
    const { getByRole, getByTestId, queryByTestId } = render(BetaGateConfirmPage);
    await flush();

    await fireEvent.click(getByRole('button', { name: 'Confirm' }));
    await flush();

    expect(getByTestId('beta-gate-confirm-error').textContent).toContain('Vault is locked');
    expect(queryByTestId('beta-gate-confirmed')).toBeNull();
    expect(getByRole('button', { name: 'Confirm' })).not.toBeDisabled();
    expect(getByTestId('beta-gate-status-icon')).toHaveAttribute('data-state', 'warning');
  });
});
