import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
  mockVault: {
    connected: true,
    initialized: true,
    networks: [] as Array<Record<string, unknown>>,
    testnetOnly: true,
  },
  getBetaGateMock: vi.fn(),
  setBetaGateMock: vi.fn(),
  connectMock: vi.fn(),
  hasTauriMock: vi.fn<() => boolean>(() => true),
  setTestnetOnlyMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  getBetaGate: mocks.getBetaGateMock,
  setBetaGate: mocks.setBetaGateMock,
  connect: mocks.connectMock,
}));

vi.mock('./settingsBackend', () => ({
  hasTauriRuntime: mocks.hasTauriMock,
  setTestnetOnly: mocks.setTestnetOnlyMock,
}));

import NetworksPanel from './NetworksPanel.svelte';
import { BETA_NOTICE, betaGate, resetBetaGateState } from '$lib/beta/betaGate.svelte';

const gotoMock = vi.mocked(goto);

const NETWORKS = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', decimals: 8, is_testnet: false },
  { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', decimals: 18, is_testnet: true },
  { id: 'base-sepolia', name: 'Base Sepolia', symbol: 'ETH', decimals: 18, is_testnet: true },
];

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
  betaGate.loaded = true;
  betaGate.notice = BETA_NOTICE;
  mocks.mockVault.networks = NETWORKS;
  mocks.mockVault.testnetOnly = true;
  mocks.mockVault.connected = true;
  mocks.hasTauriMock.mockReset();
  mocks.hasTauriMock.mockReturnValue(true);
  mocks.setTestnetOnlyMock.mockReset();
  mocks.setTestnetOnlyMock.mockImplementation(async (enabled: boolean) => enabled);
  mocks.getBetaGateMock.mockReset();
  mocks.getBetaGateMock.mockResolvedValue({ mainnet_acknowledged: false, notice: BETA_NOTICE });
  mocks.setBetaGateMock.mockReset();
  mocks.setBetaGateMock.mockResolvedValue({ mainnet_acknowledged: false, notice: BETA_NOTICE });
  gotoMock.mockClear();
});

afterEach(() => {
  cleanup();
  resetBetaGateState();
});

describe('NetworksPanel — both mainnet gates', () => {
  it('shows testnet-only state and the beta gate as locked with a link to /beta-gate', async () => {
    const { getByRole, getByTestId } = render(NetworksPanel);
    await flush();

    const sw = getByRole('switch', { name: /Testnet-Only Mode/ });
    expect(sw).toHaveAttribute('aria-checked', 'true');
    expect(sw).not.toBeDisabled();
    expect(getByTestId('beta-gate-notice').textContent).toBe(BETA_NOTICE);
    expect(getByTestId('beta-gate-status').textContent).toContain('Locked');
    expect(getByTestId('beta-gate-status').textContent).not.toContain('Acknowledged');

    await fireEvent.click(getByRole('button', { name: 'Open beta warning' }));
    expect(gotoMock).toHaveBeenCalledWith('/beta-gate');
  });

  it('hides the honest desktop-only note when Tauri is available', async () => {
    const { queryByTestId } = render(NetworksPanel);
    await flush();
    expect(queryByTestId('testnet-desktop-only')).toBeNull();
  });

  it('toggles testnet-only through the real backend setter and updates the store', async () => {
    const { getByRole } = render(NetworksPanel);
    await flush();

    await fireEvent.click(getByRole('switch', { name: /Testnet-Only Mode/ }));
    await flush();

    expect(mocks.setTestnetOnlyMock).toHaveBeenCalledTimes(1);
    expect(mocks.setTestnetOnlyMock).toHaveBeenCalledWith(false);
    expect(mocks.mockVault.testnetOnly).toBe(false);
    expect(getByRole('switch', { name: /Testnet-Only Mode/ })).toHaveAttribute(
      'aria-checked',
      'false',
    );
  });

  it('surfaces a toggle failure and restores the previous testnet-only state', async () => {
    mocks.setTestnetOnlyMock.mockRejectedValue(new Error('Vault not available'));
    const { getByTestId, getByRole } = render(NetworksPanel);
    await flush();

    await fireEvent.click(getByRole('switch', { name: /Testnet-Only Mode/ }));
    await flush();

    expect(mocks.mockVault.testnetOnly).toBe(true);
    expect(getByTestId('testnet-error').textContent).toContain('Vault not available');
    expect(getByRole('switch', { name: /Testnet-Only Mode/ })).toHaveAttribute(
      'aria-checked',
      'true',
    );
  });

  it('shows read-only testnet state with an honest note when no Tauri runtime exists', async () => {
    mocks.hasTauriMock.mockReturnValue(false);
    const { getByRole, getByTestId } = render(NetworksPanel);
    await flush();

    expect(getByRole('switch', { name: /Testnet-Only Mode/ })).toBeDisabled();
    expect(getByTestId('testnet-desktop-only').textContent).toContain('desktop app');
  });

  it('shows acknowledged state and re-enables warnings through set_beta_gate(false)', async () => {
    betaGate.mainnet_acknowledged = true;
    const { getByRole, getByTestId } = render(NetworksPanel);
    await flush();

    expect(getByTestId('beta-gate-status').textContent).toContain('Acknowledged');
    await fireEvent.click(getByRole('button', { name: 'Warnings off — re-enable' }));
    await flush();

    expect(mocks.setBetaGateMock).toHaveBeenCalledWith(false);
    expect(betaGate.mainnet_acknowledged).toBe(false);
    expect(getByTestId('beta-gate-status').textContent).toContain('Locked');
  });

  it('surfaces a beta gate error from re-enable failure', async () => {
    betaGate.mainnet_acknowledged = true;
    mocks.setBetaGateMock.mockRejectedValue(new Error('Vault is locked'));
    const { getByRole, getByTestId } = render(NetworksPanel);
    await flush();

    await fireEvent.click(getByRole('button', { name: 'Warnings off — re-enable' }));
    await flush();

    expect(getByTestId('beta-gate-error').textContent).toContain('Vault is locked');
  });
});

describe('NetworksPanel — network directory', () => {
  it('summarises testnet/mainnet counts and lists every network with badges', async () => {
    const { getByTestId, getAllByTestId } = render(NetworksPanel);
    await flush();

    expect(getByTestId('networks-summary').textContent).toBe(
      '3 networks · 2 testnet · 1 mainnet',
    );
    const rows = getAllByTestId('network-row');
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveAttribute('data-network-id', 'bitcoin');
    expect(within(rows[0]).getByText('Mainnet')).toBeInTheDocument();
    expect(rows[0].textContent).toContain('BTC');
    expect(rows[0].textContent).toContain('8 decimals');
    expect(within(rows[1]).getByText('Testnet')).toBeInTheDocument();
    expect(rows[2]).toHaveAttribute('data-network-id', 'base-sepolia');
  });

  it('shows an honest empty state when the vault reports no networks', async () => {
    mocks.mockVault.networks = [];
    const { getByTestId } = render(NetworksPanel);
    await flush();
    expect(getByTestId('networks-empty').textContent).toContain('No networks yet');
    expect(getByTestId('networks-empty').textContent).toContain(
      'No networks reported by the vault yet.',
    );
  });
});
