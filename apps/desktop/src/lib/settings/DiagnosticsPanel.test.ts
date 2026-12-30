import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

const mocks = vi.hoisted(() => ({
  mockVault: { connected: true, vaultStatus: 'Connected', torEnabled: false },
  connectMock: vi.fn(),
  getTorStatusMock: vi.fn(),
  setTorEnabledMock: vi.fn(),
  generateDebugReportMock: vi.fn(),
  checkForUpdatesMock: vi.fn(),
  hasTauriMock: vi.fn<() => boolean>(() => true),
}));

const notificationPlugin = vi.hoisted(() => ({
  isPermissionGranted: vi.fn<() => Promise<boolean>>(),
  requestPermission: vi.fn<() => Promise<NotificationPermission>>(),
  sendNotification: vi.fn(),
}));

vi.mock('@tauri-apps/plugin-notification', () => notificationPlugin);

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  connect: mocks.connectMock,
  getTorStatus: mocks.getTorStatusMock,
  setTorEnabled: mocks.setTorEnabledMock,
}));

vi.mock('$lib/platform', () => ({
  generateDebugReport: mocks.generateDebugReportMock,
  checkForUpdates: mocks.checkForUpdatesMock,
}));

vi.mock('./settingsBackend', () => ({
  hasTauriRuntime: mocks.hasTauriMock,
}));

import DiagnosticsPanel from './DiagnosticsPanel.svelte';
import {
  notifications,
  resetNotificationsState,
} from '$lib/notifications/notifications.svelte';
import { NOTIFY_TX_STORAGE_KEY, readNotifyEnabled } from '$lib/notifications/notificationsModel';
import {
  APP_LICENSE,
  APP_VERSION,
  TOR_DAEMON_MISSING_TEXT,
  TOR_DISABLED_COPY,
  TOR_ENABLED_COPY,
  TOR_UNWIRED_COPY,
} from './settingsModel';

const REPORT = {
  version: '1.0.0-beta.1',
  os: 'linux',
  arch: 'x86_64',
  build_date: '1735',
  plugins: [{ id: 'btc', name: 'Bitcoin', networks: ['bitcoin'], capabilities: ['balance'] }],
  accounts: [
    { network: 'bitcoin', address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', path: "m/84'/0'/0'/0/0" },
  ],
  env_config: { testnet_only: true, tor_enabled: false, auto_lock_seconds: 30 },
  recent_crashes: [],
};

const UP_TO_DATE = {
  local_version: '1.0.0-beta.1',
  latest_version: '1.0.0-beta.1',
  up_to_date: true,
  release_url: null,
  release_notes: null,
  prerelease: false,
  error: null,
};

const UPDATE_AVAILABLE = {
  local_version: '1.0.0-beta.1',
  latest_version: '1.0.0-beta.2',
  up_to_date: false,
  release_url: 'https://github.com/MarcusBrammeier/gullbur-enclave/releases/tag/v1.0.0-beta.2',
  release_notes: 'Fixes',
  prerelease: true,
  error: null,
};

const TOR_OFF = {
  enabled: false,
  wired: true,
  proxy: null,
  daemon_running: false,
};

const TOR_ON_RUNNING = {
  enabled: true,
  wired: true,
  proxy: 'socks5h://127.0.0.1:9050',
  daemon_running: true,
};

const TOR_ON_DAEMON_DOWN = {
  enabled: true,
  wired: true,
  proxy: 'socks5h://127.0.0.1:9050',
  daemon_running: false,
  last_error:
    'arti binary not found in PATH; SOCKS5 proxy configured but no Tor daemon is running',
};

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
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

let clipboardWrite: ReturnType<typeof vi.fn>;

beforeEach(() => {
  mocks.mockVault.connected = true;
  mocks.mockVault.vaultStatus = 'Connected';
  mocks.mockVault.torEnabled = false;
  mocks.hasTauriMock.mockReset();
  mocks.hasTauriMock.mockReturnValue(true);
  mocks.getTorStatusMock.mockReset();
  mocks.getTorStatusMock.mockResolvedValue(TOR_OFF);
  mocks.setTorEnabledMock.mockReset();
  mocks.setTorEnabledMock.mockResolvedValue(TOR_ON_RUNNING);
  mocks.generateDebugReportMock.mockReset();
  mocks.generateDebugReportMock.mockResolvedValue(REPORT);
  mocks.checkForUpdatesMock.mockReset();
  mocks.checkForUpdatesMock.mockResolvedValue(UP_TO_DATE);
  mocks.connectMock.mockReset();
  mocks.connectMock.mockResolvedValue(undefined);
  clipboardWrite = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, 'clipboard', {
    value: { writeText: clipboardWrite },
    configurable: true,
    writable: true,
  });
});

afterEach(() => {
  cleanup();
});

describe('DiagnosticsPanel — debug report', () => {
  it('generates a redacted JSON preview, shows copy and copies the report', async () => {
    const pending = deferred<typeof REPORT>();
    mocks.generateDebugReportMock.mockReturnValueOnce(pending.promise);
    const { getByRole, getByTestId, queryByTestId } = render(DiagnosticsPanel);

    const button = getByRole('button', { name: 'Generate Debug Report' });
    await fireEvent.click(button);
    await flush();
    expect(button).toBeDisabled();

    await act(async () => {
      pending.resolve(REPORT);
      await flush();
    });

    expect(getByTestId('debug-report-json').textContent).toContain('"version": "1.0.0-beta.1"');
    expect(getByTestId('debug-report-json').textContent).toContain('bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq');
    expect(queryByTestId('debug-report-json')?.textContent).not.toContain('seed');

    await fireEvent.click(getByRole('button', { name: 'Copy debug report' }));
    await flush();
    expect(clipboardWrite).toHaveBeenCalledTimes(1);
    expect(clipboardWrite.mock.calls[0][0]).toContain('"version": "1.0.0-beta.1"');
  });

  it('surfaces report-generation errors', async () => {
    mocks.generateDebugReportMock.mockRejectedValue(new Error('Vault not available'));
    const { getByRole, getByTestId, queryByTestId } = render(DiagnosticsPanel);

    await fireEvent.click(getByRole('button', { name: 'Generate Debug Report' }));
    await flush();

    expect(getByTestId('diagnostics-panel').textContent).toContain('Vault not available');
    expect(queryByTestId('debug-report')).toBeNull();
  });
});

describe('DiagnosticsPanel — update check', () => {
  it('reports up-to-date status after checking', async () => {
    const pending = deferred<typeof UP_TO_DATE>();
    mocks.checkForUpdatesMock.mockReturnValueOnce(pending.promise);
    const { getByRole, getByTestId } = render(DiagnosticsPanel);

    const button = getByRole('button', { name: 'Check for Updates' });
    await fireEvent.click(button);
    await flush();
    expect(button).toBeDisabled();

    await act(async () => {
      pending.resolve(UP_TO_DATE);
      await flush();
    });

    const status = getByTestId('update-status');
    expect(status.textContent).toContain('Up to date');
    expect(status.textContent).toContain('1.0.0-beta.1');
    expect(button).not.toBeDisabled();
  });

  it('shows the newer version and release link when an update exists', async () => {
    mocks.checkForUpdatesMock.mockResolvedValue(UPDATE_AVAILABLE);
    const { getByRole, getByTestId } = render(DiagnosticsPanel);

    await fireEvent.click(getByRole('button', { name: 'Check for Updates' }));
    await flush();

    const status = getByTestId('update-status');
    expect(status.textContent).toContain('Update available');
    expect(status.textContent).toContain('1.0.0-beta.2');
    const link = getByTestId('update-release-link');
    expect(link.getAttribute('href')).toBe(UPDATE_AVAILABLE.release_url);
  });

  it('displays the backend update error field as a warning', async () => {
    mocks.checkForUpdatesMock.mockResolvedValue({
      ...UP_TO_DATE,
      error: 'GitHub API rate limit exceeded',
      latest_version: 'unknown',
    });
    const { getByRole, getByTestId } = render(DiagnosticsPanel);

    await fireEvent.click(getByRole('button', { name: 'Check for Updates' }));
    await flush();

    const status = getByTestId('update-status');
    expect(status.textContent).toContain('Update check failed');
    expect(status.textContent).toContain('rate limit exceeded');
    expect(status.textContent).not.toContain('Up to date');
  });

  it.each([
    'javascript:alert(1)',
    'http://github.com/MarcusBrammeier/gullbur-enclave/releases/tag/v1',
    'https://evil.example/release',
    'https://github.com.evil.example/release',
    'https://user:pass@github.com/release',
    'https://github.com:8443/release',
  ])('sanitizes an unsafe release link (%s) to plain text', async (badUrl) => {
    mocks.checkForUpdatesMock.mockResolvedValue({
      ...UPDATE_AVAILABLE,
      release_url: badUrl,
    });
    const { getByRole, getByTestId, queryByTestId } = render(DiagnosticsPanel);

    await fireEvent.click(getByRole('button', { name: 'Check for Updates' }));
    await flush();

    expect(queryByTestId('update-release-link')).toBeNull();
    const plain = getByTestId('update-release-link-unsafe');
    expect(plain.tagName).toBe('SPAN');
    expect(plain.textContent).toContain('Release notes');
    expect(plain.getAttribute('href')).toBeNull();
    expect(getByTestId('update-status').innerHTML).not.toContain(badUrl);
  });
});

describe('DiagnosticsPanel — Tor proxy status', () => {
  it('loads real Tor status on mount and shows the honest disabled state', async () => {
    const { getByTestId, getByRole } = render(DiagnosticsPanel);
    await flush();

    expect(mocks.getTorStatusMock).toHaveBeenCalledTimes(1);
    expect(getByTestId('tor-enabled-value').textContent).toContain('Off');
    expect(getByTestId('tor-enabled-value').textContent).toContain('Tor preference off');
    expect(getByTestId('tor-wired').textContent).toContain('Yes');
    expect(getByTestId('tor-wired').textContent).toContain('compiled in');
    expect(getByTestId('tor-proxy').textContent).toContain('None (direct connection)');
    expect(getByTestId('tor-daemon').textContent).toContain('Not running');
    expect(getByTestId('tor-copy').textContent).toBe(TOR_DISABLED_COPY);
    expect(getByTestId('diagnostics-panel').textContent).not.toContain('Not wired yet');
    expect(getByRole('switch', { name: 'Enable Tor proxy' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
  });

  it('shows enabled status with the SOCKS5 proxy address and a running daemon', async () => {
    mocks.getTorStatusMock.mockResolvedValue(TOR_ON_RUNNING);
    const { getByTestId, getByRole, queryByTestId } = render(DiagnosticsPanel);
    await flush();

    expect(getByTestId('tor-enabled-value').textContent).toContain('On');
    expect(getByTestId('tor-proxy').textContent).toBe('socks5h://127.0.0.1:9050');
    expect(getByTestId('tor-daemon').textContent).toContain('Running');
    expect(getByTestId('tor-daemon').textContent).toContain('accepting connections');
    expect(getByTestId('tor-copy').textContent).toBe(TOR_ENABLED_COPY);
    expect(getByRole('switch', { name: 'Enable Tor proxy' })).toHaveAttribute(
      'aria-checked',
      'true',
    );
    expect(queryByTestId('tor-daemon-warning')).toBeNull();
  });

  it('reports daemon_running false with last_error and makes no protection claim', async () => {
    mocks.getTorStatusMock.mockResolvedValue(TOR_ON_DAEMON_DOWN);
    const { getByTestId } = render(DiagnosticsPanel);
    await flush();

    const daemon = getByTestId('tor-daemon');
    expect(daemon.textContent).toContain('Not running');
    expect(daemon.textContent).toContain('Tor daemon not available:');
    expect(daemon.textContent).toContain('arti binary not found in PATH');
    expect(getByTestId('tor-daemon-warning').textContent).toContain('will fail');
    expect(getByTestId('tor-proxy').textContent).toBe('socks5h://127.0.0.1:9050');
    const panel = getByTestId('diagnostics-panel').textContent.toLowerCase();
    expect(panel).not.toContain('protected');
    expect(panel).not.toContain('anonymous');
  });

  it('uses the missing-daemon wording when last_error is absent and honest unwired copy', async () => {
    mocks.getTorStatusMock.mockResolvedValue({
      enabled: true,
      wired: false,
      proxy: 'socks5h://127.0.0.1:9050',
      daemon_running: false,
    });
    const { getByTestId } = render(DiagnosticsPanel);
    await flush();

    expect(getByTestId('tor-wired').textContent).toContain('No');
    expect(getByTestId('tor-wired').textContent).toContain('not compiled');
    expect(getByTestId('tor-daemon').textContent).toContain(TOR_DAEMON_MISSING_TEXT);
    expect(getByTestId('tor-copy').textContent).toBe(TOR_UNWIRED_COPY);
  });

  it('toggles Tor through set_tor_enabled with a busy state and updates the status', async () => {
    const pending = deferred<typeof TOR_ON_RUNNING>();
    mocks.setTorEnabledMock.mockReturnValueOnce(pending.promise);
    const { getByTestId, getByRole } = render(DiagnosticsPanel);
    await flush();

    const sw = getByRole('switch', { name: 'Enable Tor proxy' });
    expect(sw).toHaveAttribute('aria-checked', 'false');
    await fireEvent.click(sw);
    await flush();

    expect(mocks.setTorEnabledMock).toHaveBeenCalledTimes(1);
    expect(mocks.setTorEnabledMock).toHaveBeenCalledWith(true);
    expect(getByRole('switch', { name: 'Enable Tor proxy' })).toBeDisabled();

    await act(async () => {
      pending.resolve(TOR_ON_RUNNING);
      await flush();
    });

    expect(getByTestId('tor-enabled-value').textContent).toContain('On');
    expect(getByTestId('tor-proxy').textContent).toBe('socks5h://127.0.0.1:9050');
    expect(getByRole('switch', { name: 'Enable Tor proxy' })).toHaveAttribute(
      'aria-checked',
      'true',
    );
    expect(getByRole('switch', { name: 'Enable Tor proxy' })).not.toBeDisabled();
  });

  it('maps a -32002 lock to the Unlock action from errors.ts', async () => {
    mocks.setTorEnabledMock.mockRejectedValue({
      code: -32002,
      message: 'Authentication required',
      data: { required_level: 'biometric_unlocked' },
    });
    const { getByTestId, getByRole } = render(DiagnosticsPanel);
    await flush();

    await fireEvent.click(getByRole('switch', { name: 'Enable Tor proxy' }));
    await flush();

    const error = getByTestId('tor-error');
    expect(error.textContent).toContain('Vault locked');
    expect(error.textContent).toContain('unlock to continue');
    const action = getByTestId('tor-error-action');
    expect(action.textContent).toBe('Unlock');
    expect(action.getAttribute('href')).toBe('/lock');
  });

  it('surfaces a toggle failure and restores the unchanged switch state', async () => {
    mocks.setTorEnabledMock.mockRejectedValue(
      new Error('Failed to apply Tor setting: disk full'),
    );
    const { getByRole, getByTestId } = render(DiagnosticsPanel);
    await flush();

    await fireEvent.click(getByRole('switch', { name: 'Enable Tor proxy' }));
    await flush();

    expect(getByTestId('tor-error').textContent).toContain(
      'Failed to apply Tor setting: disk full',
    );
    expect(getByRole('switch', { name: 'Enable Tor proxy' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
    expect(getByTestId('tor-enabled-value').textContent).toContain('Off');
  });

  it('refresh re-fetches Tor status and clears a previous load error', async () => {
    mocks.getTorStatusMock.mockRejectedValueOnce(new Error('Vault not available'));
    const { getByTestId, getByRole, queryByTestId } = render(DiagnosticsPanel);
    await flush();

    expect(getByTestId('tor-load-error').textContent).toContain('Vault not available');
    expect(queryByTestId('tor-status')).toBeNull();
    expect(getByRole('switch', { name: 'Enable Tor proxy' })).toBeDisabled();

    mocks.getTorStatusMock.mockResolvedValueOnce(TOR_ON_RUNNING);
    await fireEvent.click(getByRole('button', { name: 'Refresh Tor status' }));
    await flush();

    expect(mocks.getTorStatusMock).toHaveBeenCalledTimes(2);
    expect(queryByTestId('tor-load-error')).toBeNull();
    expect(getByTestId('tor-status').textContent).toContain('socks5h://127.0.0.1:9050');
  });

  it('refresh reloads the current backend status', async () => {
    const { getByRole, getByTestId } = render(DiagnosticsPanel);
    await flush();
    expect(getByTestId('tor-proxy').textContent).toContain('None (direct connection)');

    mocks.getTorStatusMock.mockResolvedValue(TOR_ON_DAEMON_DOWN);
    await fireEvent.click(getByRole('button', { name: 'Refresh Tor status' }));
    await flush();

    expect(mocks.getTorStatusMock).toHaveBeenCalledTimes(2);
    expect(getByTestId('tor-proxy').textContent).toBe('socks5h://127.0.0.1:9050');
    expect(getByTestId('tor-daemon').textContent).toContain('Tor daemon not available:');
  });
});

describe('DiagnosticsPanel — transaction notifications', () => {
  beforeEach(() => {
    localStorage.clear();
    resetNotificationsState();
    notificationPlugin.isPermissionGranted.mockReset();
    notificationPlugin.requestPermission.mockReset();
    notificationPlugin.sendNotification.mockReset();
    notificationPlugin.isPermissionGranted.mockResolvedValue(false);
    notificationPlugin.requestPermission.mockResolvedValue('granted');
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
  });

  afterEach(() => {
    resetNotificationsState();
    localStorage.clear();
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    delete (window as unknown as { __TAURI__?: unknown }).__TAURI__;
  });

  it('shows the toggle off by default and persists nothing until opted in', async () => {
    const { getByRole, getByTestId, queryByTestId } = render(DiagnosticsPanel);
    await flush();

    expect(getByTestId('notifications-toggle')).toBeInTheDocument();
    expect(getByRole('switch', { name: 'Notify when transactions confirm' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
    expect(localStorage.getItem(NOTIFY_TX_STORAGE_KEY)).toBeNull();
    expect(readNotifyEnabled()).toBe(false);
    expect(queryByTestId('notifications-denied')).toBeNull();
    expect(notificationPlugin.requestPermission).not.toHaveBeenCalled();
  });

  it('requests permission when switched on and persists the opt-in', async () => {
    const { getByRole } = render(DiagnosticsPanel);
    await flush();

    await fireEvent.click(getByRole('switch', { name: 'Notify when transactions confirm' }));
    await flush();

    expect(notificationPlugin.isPermissionGranted).toHaveBeenCalledTimes(1);
    expect(notificationPlugin.requestPermission).toHaveBeenCalledTimes(1);
    expect(getByRole('switch', { name: 'Notify when transactions confirm' })).toHaveAttribute(
      'aria-checked',
      'true',
    );
    expect(notifications.enabled).toBe(true);
    expect(notifications.permission).toBe('granted');
    expect(localStorage.getItem(NOTIFY_TX_STORAGE_KEY)).toBe('1');
    expect(readNotifyEnabled()).toBe(true);
  });

  it('shows the permission-denied state and leaves the toggle off when denied', async () => {
    notificationPlugin.requestPermission.mockResolvedValue('denied');
    const { getByRole, getByTestId, queryByTestId } = render(DiagnosticsPanel);
    await flush();

    await fireEvent.click(getByRole('switch', { name: 'Notify when transactions confirm' }));
    await flush();

    expect(notificationPlugin.requestPermission).toHaveBeenCalledTimes(1);
    expect(getByRole('switch', { name: 'Notify when transactions confirm' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
    expect(getByTestId('notifications-denied').textContent).toContain('Notification permission denied');
    expect(getByTestId('notifications-denied').textContent).toContain('system');
    expect(notifications.enabled).toBe(false);
    expect(readNotifyEnabled()).toBe(false);
    expect(queryByTestId('notifications-denied')).toBeInTheDocument();
  });

  it('turns off without re-requesting permission and clears the persisted opt-in', async () => {
    const { getByRole } = render(DiagnosticsPanel);
    await flush();

    await fireEvent.click(getByRole('switch', { name: 'Notify when transactions confirm' }));
    await flush();
    expect(notifications.enabled).toBe(true);
    expect(notificationPlugin.requestPermission).toHaveBeenCalledTimes(1);

    await fireEvent.click(getByRole('switch', { name: 'Notify when transactions confirm' }));
    await flush();

    expect(notificationPlugin.requestPermission).toHaveBeenCalledTimes(1);
    expect(getByRole('switch', { name: 'Notify when transactions confirm' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
    expect(notifications.enabled).toBe(false);
    expect(localStorage.getItem(NOTIFY_TX_STORAGE_KEY)).toBe('0');
    expect(readNotifyEnabled()).toBe(false);
  });

  it('disables the toggle with an honest note in browser builds', async () => {
    mocks.hasTauriMock.mockReturnValue(false);
    const { getByRole, getByTestId } = render(DiagnosticsPanel);
    await flush();

    expect(getByRole('switch', { name: 'Notify when transactions confirm' })).toBeDisabled();
    expect(getByTestId('notifications-unsupported').textContent).toContain('desktop app');
  });
});

describe('DiagnosticsPanel — about and connection', () => {
  it('shows app version and license, and reconnect invokes connect()', async () => {
    const { getByTestId, getByRole } = render(DiagnosticsPanel);
    expect(getByTestId('about-version').textContent).toBe(APP_VERSION);
    expect(getByTestId('about').textContent).toContain(APP_LICENSE);
    expect(getByTestId('ipc-status').textContent).toContain('Connected');

    await fireEvent.click(getByRole('button', { name: 'Reconnect' }));
    await flush();
    expect(mocks.connectMock).toHaveBeenCalledTimes(1);
  });

  it('disables Tauri-only diagnostics with an honest note in browser builds', async () => {
    mocks.hasTauriMock.mockReturnValue(false);
    const { getByTestId, getByRole } = render(DiagnosticsPanel);
    await flush();
    expect(getByTestId('diagnostics-tauri-note').textContent).toContain('desktop app');
    expect(getByRole('button', { name: 'Generate Debug Report' })).toBeDisabled();
    expect(getByRole('button', { name: 'Check for Updates' })).toBeDisabled();
  });
});
