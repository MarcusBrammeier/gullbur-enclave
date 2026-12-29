import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

const mocks = vi.hoisted(() => ({
  mockVault: {
    connected: true,
    initialized: true,
    vaultStatus: 'Connected',
    testnetOnly: true,
    torEnabled: false,
    networks: [
      { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, is_testnet: false },
      { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: false },
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: true },
    ],
    accounts: [
      {
        id: 'hw:ledger:0x3333333333333333333333333333333333333333',
        network: 'ethereum',
        address: '0x3333333333333333333333333333333333333333',
        index: 0,
        label: 'Ledger 1',
        balance: null,
        hardware: { kind: 'ledger', path: "m/44'/60'/0'/0/0", pubkey: '04' },
      },
    ],
  },
  betaGate: {
    mainnet_acknowledged: false,
    notice: 'Beta notice text',
    loaded: true,
    error: null as string | null,
  },
  loadBetaGateMock: vi.fn(),
  reenableBetaWarningsMock: vi.fn(),
  exportSeedMock: vi.fn(),
  ledgerStatusMock: vi.fn(),
  ledgerImportEvmAccountMock: vi.fn(),
  listPluginsMock: vi.fn(),
  setPluginEnabledMock: vi.fn(),
  connectMock: vi.fn(),
  hasTauriMock: vi.fn<() => boolean>(() => true),
  setTestnetOnlyMock: vi.fn(),
  generateDebugReportMock: vi.fn(),
  checkForUpdatesMock: vi.fn(),
  lockVaultMock: vi.fn(),
  pushInfoMock: vi.fn(),
  addressBookListMock: vi.fn(),
  addressBookAddMock: vi.fn(),
  addressBookRemoveMock: vi.fn(),
  refreshAddressBookMock: vi.fn(),
  getTorStatusMock: vi.fn(),
  setTorEnabledMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  exportSeed: mocks.exportSeedMock,
  ledgerStatus: mocks.ledgerStatusMock,
  ledgerImportEvmAccount: mocks.ledgerImportEvmAccountMock,
  listPlugins: mocks.listPluginsMock,
  setPluginEnabled: mocks.setPluginEnabledMock,
  connect: mocks.connectMock,
  addressBookList: mocks.addressBookListMock,
  addressBookAdd: mocks.addressBookAddMock,
  addressBookRemove: mocks.addressBookRemoveMock,
  refreshAddressBook: mocks.refreshAddressBookMock,
  getTorStatus: mocks.getTorStatusMock,
  setTorEnabled: mocks.setTorEnabledMock,
  getFiatSettings: async () => ({ enabled: false, currency: 'usd' }),
  setFiatEnabled: async (enabled: boolean) => ({ enabled, currency: 'usd' }),
  getFiatPrices: async () => ({
    enabled: false,
    currency: 'usd',
    fetched_at: 0,
    source: '',
    stale: true,
    prices: {},
  }),
}));

vi.mock('$lib/beta/betaGate.svelte', () => ({
  betaGate: mocks.betaGate,
  loadBetaGate: mocks.loadBetaGateMock,
  reenableBetaWarnings: mocks.reenableBetaWarningsMock,
}));

vi.mock('$lib/settings/settingsBackend', () => ({
  hasTauriRuntime: mocks.hasTauriMock,
  setTestnetOnly: mocks.setTestnetOnlyMock,
}));

vi.mock('$lib/platform', () => ({
  generateDebugReport: mocks.generateDebugReportMock,
  checkForUpdates: mocks.checkForUpdatesMock,
}));

vi.mock('$lib/shell/session', () => ({
  lockVault: mocks.lockVaultMock,
}));

vi.mock('$lib/toasts.svelte', () => ({
  pushInfo: mocks.pushInfoMock,
  pushError: vi.fn(),
}));

import SettingsPage from './+page.svelte';

const PLUGIN = {
  id: 'btc',
  name: 'Bitcoin',
  plugin_version: '1.0.0-beta.1',
  fpi_version: '1.0',
  external: false,
  signature: null,
  capabilities: ['balance'],
  builds_transactions: true,
  networks: ['bitcoin'],
};

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 12; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

async function renderSettings(url = '/settings') {
  window.history.replaceState({}, '', url);
  const utils = render(SettingsPage);
  await flush();
  return utils;
}
beforeEach(() => {
  mocks.mockVault.networks = [
    { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, is_testnet: false },
    { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: false },
    { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: true },
  ];
  mocks.mockVault.testnetOnly = true;
  mocks.mockVault.torEnabled = false;
  mocks.mockVault.connected = true;
  mocks.betaGate.mainnet_acknowledged = false;
  mocks.betaGate.notice = 'Beta notice text';
  mocks.betaGate.loaded = true;
  mocks.betaGate.error = null;
  mocks.hasTauriMock.mockReset();
  mocks.hasTauriMock.mockReturnValue(true);
  mocks.exportSeedMock.mockReset();
  mocks.exportSeedMock.mockResolvedValue({ mnemonic: 'abandon '.repeat(11) + 'about', seed_hex: 'ab'.repeat(64) });
  mocks.ledgerStatusMock.mockReset();
  mocks.ledgerStatusMock.mockResolvedValue({ available: false, kind: 'ledger' });
  mocks.ledgerImportEvmAccountMock.mockReset();
  mocks.listPluginsMock.mockReset();
  mocks.listPluginsMock.mockResolvedValue({ plugins: [PLUGIN], disabled_external: [] });
  mocks.setPluginEnabledMock.mockReset();
  mocks.setTestnetOnlyMock.mockReset();
  mocks.setTestnetOnlyMock.mockImplementation(async (enabled: boolean) => enabled);
  mocks.generateDebugReportMock.mockReset();
  mocks.checkForUpdatesMock.mockReset();
  mocks.lockVaultMock.mockReset();
  mocks.lockVaultMock.mockResolvedValue(undefined);
  mocks.pushInfoMock.mockReset();
  mocks.addressBookListMock.mockReset();
  mocks.addressBookListMock.mockResolvedValue([]);
  mocks.addressBookAddMock.mockReset();
  mocks.addressBookRemoveMock.mockReset();
  mocks.refreshAddressBookMock.mockReset();
  mocks.refreshAddressBookMock.mockResolvedValue([]);
  mocks.getTorStatusMock.mockReset();
  mocks.getTorStatusMock.mockResolvedValue({
    enabled: false,
    wired: true,
    proxy: null,
    daemon_running: false,
  });
  mocks.setTorEnabledMock.mockReset();
  mocks.setTorEnabledMock.mockResolvedValue({
    enabled: true,
    wired: true,
    proxy: 'socks5h://127.0.0.1:9050',
    daemon_running: false,
  });
});

afterEach(() => {
  cleanup();
  window.history.replaceState({}, '', '/');
});

describe('Settings route — hash routing and navigation', () => {
  it('renders the Settings header, eight nav items and defaults to #general', async () => {
    const { getByRole, getByTestId } = await renderSettings();

    expect(getByRole('heading', { level: 1, name: 'Settings' })).toBeInTheDocument();
    expect(getByTestId('settings-page')).toBeInTheDocument();
    expect(getByTestId('settings-nav').querySelectorAll('a')).toHaveLength(8);
    expect(getByTestId('settings-panel-general')).toBeInTheDocument();
    expect(getByTestId('general-panel')).toBeInTheDocument();
    expect(window.location.hash).toBe('#general');
    expect(getByTestId('settings-nav-general')).toHaveAttribute('aria-current', 'page');
  });

  it('switches every panel through the sub-nav and syncs the URL hash', async () => {
    const { getByTestId } = await renderSettings();

    const expected: Record<string, string> = {
      general: 'general-panel',
      networks: 'networks-panel',
      security: 'security-panel',
      hardware: 'hardware-panel',
      plugins: 'plugins-panel',
      agent: 'agent-panel',
      addressbook: 'addressbook-panel',
      diagnostics: 'diagnostics-panel',
    };

    for (const [id, childTestId] of Object.entries(expected)) {
      await fireEvent.click(getByTestId(`settings-nav-${id}`));
      await flush();
      expect(getByTestId(`settings-panel-${id}`)).toBeInTheDocument();
      expect(getByTestId(childTestId)).toBeInTheDocument();
      expect(window.location.hash).toBe(`#${id}`);
      expect(getByTestId(`settings-nav-${id}`)).toHaveAttribute('aria-current', 'page');
    }
  });

  it('deep-links to a panel from the URL hash', async () => {
    const { getByTestId } = await renderSettings('/settings#plugins');
    expect(getByTestId('settings-panel-plugins')).toBeInTheDocument();
    expect(getByTestId('plugin-row-btc')).toBeInTheDocument();
    expect(getByTestId('settings-nav-plugins')).toHaveAttribute('aria-current', 'page');
  });

  it('falls back to #general for an unknown hash and normalizes the URL', async () => {
    const { getByTestId } = await renderSettings('/settings#does-not-exist');
    expect(getByTestId('settings-panel-general')).toBeInTheDocument();
    expect(window.location.hash).toBe('#general');
  });

  it('reacts to browser hashchange events', async () => {
    const { getByTestId } = await renderSettings();
    window.history.replaceState({}, '', '/settings#networks');
    window.dispatchEvent(new Event('hashchange'));
    await flush();

    expect(getByTestId('settings-panel-networks')).toBeInTheDocument();
    expect(getByTestId('networks-panel')).toBeInTheDocument();
    expect(getByTestId('settings-nav-networks')).toHaveAttribute('aria-current', 'page');
  });
});

describe('Settings route — panel deep links', () => {
  it('deep-links to #security with BackupCard and Lock Vault Now', async () => {
    const { getByTestId, getByRole } = await renderSettings('/settings#security');
    expect(getByTestId('backup-card')).toBeInTheDocument();
    expect(getByTestId('security-autolock-note').textContent).toContain('30 second default');

    await fireEvent.click(getByRole('button', { name: 'Lock Vault Now' }));
    await flush();
    expect(mocks.lockVaultMock).toHaveBeenCalledTimes(1);
  });

  it('deep-links to #hardware with the Ledger L2 panel', async () => {
    const { getByTestId } = await renderSettings('/settings#hardware');
    expect(getByTestId('hardware-panel')).toBeInTheDocument();
    expect(getByTestId('ledger-unavailable')).toBeInTheDocument();
    expect(getByTestId('ledger-account-row').textContent).toContain('Ledger 1');
  });

  it('deep-links to #agent and mounts the reusable AgentAccess card', async () => {
    const { getByTestId } = await renderSettings('/settings#agent');
    expect(getByTestId('agent-panel')).toBeInTheDocument();
    expect(getByTestId('agent-access')).toBeInTheDocument();
    expect(getByTestId('agent-unavailable').textContent).toContain('Not available in this demo build.');
  });

  it('deep-links to #diagnostics with report, update, Tor and about sections', async () => {
    const { getByTestId, getByRole } = await renderSettings('/settings#diagnostics');
    expect(getByTestId('diagnostics-panel')).toBeInTheDocument();
    expect(getByTestId('tor-state').textContent).toContain('Tor preference off');
    expect(getByTestId('diagnostics-panel').textContent).not.toContain('Not wired yet');
    expect(getByTestId('about-version').textContent).toBe('1.0.0-beta.1');
    expect(getByRole('button', { name: 'Generate Debug Report' })).toBeInTheDocument();
    expect(getByRole('button', { name: 'Check for Updates' })).toBeInTheDocument();
  });

  it('deep-links to #networks showing both gates side by side', async () => {
    const { getByTestId } = await renderSettings('/settings#networks');
    expect(getByTestId('testnet-gate')).toBeInTheDocument();
    expect(getByTestId('beta-gate-status')).toBeInTheDocument();
    expect(getByTestId('networks-summary').textContent).toBe('3 networks · 1 testnet · 2 mainnet');
  });

  it('deep-links to #addressbook with the Address book panel', async () => {
    const { getByTestId } = await renderSettings('/settings#addressbook');
    expect(getByTestId('addressbook-panel')).toBeInTheDocument();
    expect(getByTestId('address-book-empty')).toBeInTheDocument();
    expect(getByTestId('address-book-add-form')).toBeInTheDocument();
    expect(getByTestId('settings-nav-addressbook')).toHaveAttribute('aria-current', 'page');
  });
});
