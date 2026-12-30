import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { PendingTransactionEntry } from '../types';
import {
  NOTIFICATION_POLL_MS,
  NOTIFY_TX_STORAGE_KEY,
  readNotifyEnabled,
  writeNotifyEnabled,
} from './notificationsModel';

const plugin = vi.hoisted(() => ({
  isPermissionGranted: vi.fn<() => Promise<boolean>>(),
  requestPermission: vi.fn<() => Promise<NotificationPermission>>(),
  sendNotification: vi.fn(),
}));

vi.mock('@tauri-apps/plugin-notification', () => plugin);

import {
  createNotificationWatcher,
  isNotificationSupported,
  notifications,
  notifyConfirmed,
  refreshNotificationPermission,
  requestNotificationPermission,
  resetNotificationsState,
  setNotificationsEnabled,
  type NotificationPluginApi,
} from './notifications.svelte';

const TXID = '12345678' + 'a'.repeat(50) + 'bcdef0';
const SHORT = '12345678...bcdef0';

function entry(overrides: Partial<PendingTransactionEntry> = {}): PendingTransactionEntry {
  return {
    txid: TXID,
    network: 'monero-stagenet',
    address: '4' + 'A'.repeat(94),
    kind: 'native',
    amount: '1000000000',
    created_at: 1700000000,
    status: 'pending',
    last_checked: null,
    ...overrides,
  };
}

function fakeApi(overrides: Partial<NotificationPluginApi> = {}): NotificationPluginApi {
  return {
    isSupported: () => true,
    isPermissionGranted: async () => true,
    requestPermission: async () => 'granted',
    send: vi.fn(),
    ...overrides,
  };
}

async function flush(): Promise<void> {
  for (let i = 0; i < 8; i += 1) await Promise.resolve();
}

function setTauriRuntime(present = true): void {
  if (present) {
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
  } else {
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    delete (window as unknown as { __TAURI__?: unknown }).__TAURI__;
  }
}

beforeEach(() => {
  vi.useFakeTimers();
  localStorage.clear();
  plugin.isPermissionGranted.mockReset();
  plugin.requestPermission.mockReset();
  plugin.sendNotification.mockReset();
  plugin.isPermissionGranted.mockResolvedValue(false);
  plugin.requestPermission.mockResolvedValue('granted');
  setTauriRuntime(false);
  resetNotificationsState();
});

afterEach(() => {
  resetNotificationsState();
  vi.useRealTimers();
  setTauriRuntime(false);
  localStorage.clear();
});

describe('notification watcher — transitions', () => {
  it('seeds on first load without notifying and fires exactly once on pending → confirmed', async () => {
    const notify = vi.fn();
    let current = [
      entry({ status: 'pending' }),
      entry({ txid: 'already-confirmed', status: 'confirmed' }),
    ];
    const fetchEntries = vi.fn(async () => current);
    const watcher = createNotificationWatcher({
      pollMs: 100,
      fetchEntries,
      notify,
      isEnabled: () => true,
      isUnlocked: () => true,
    });

    watcher.start();
    await flush();
    expect(fetchEntries).toHaveBeenCalledTimes(1);
    expect(notify).not.toHaveBeenCalled();
    expect(watcher.statuses()).toEqual({
      [TXID]: 'pending',
      'already-confirmed': 'confirmed',
    });

    // Still pending → still silent.
    await vi.advanceTimersByTimeAsync(100);
    await flush();
    expect(notify).not.toHaveBeenCalled();

    // pending → confirmed fires once.
    current = [entry({ status: 'confirmed' }), entry({ txid: 'already-confirmed', status: 'confirmed' })];
    await vi.advanceTimersByTimeAsync(100);
    await flush();
    expect(notify).toHaveBeenCalledTimes(1);
    expect(notify).toHaveBeenCalledWith({
      title: 'Transaction confirmed',
      body: `0.001 XMR on monero-stagenet · tx ${SHORT}`,
    });
    expect(watcher.fired).toBe(1);

    // Subsequent polls see confirmed → confirmed and never repeat.
    await vi.advanceTimersByTimeAsync(300);
    await flush();
    expect(notify).toHaveBeenCalledTimes(1);
    expect(watcher.fired).toBe(1);
    watcher.stop();
  });

  it('fires a dropped notification for pending → dropped', async () => {
    const notify = vi.fn();
    let current = [entry({ status: 'pending' })];
    const watcher = createNotificationWatcher({
      pollMs: 100,
      fetchEntries: async () => current,
      notify,
      isEnabled: () => true,
      isUnlocked: () => true,
    });

    watcher.start();
    await flush();
    expect(notify).not.toHaveBeenCalled();

    current = [entry({ status: 'dropped' })];
    await vi.advanceTimersByTimeAsync(100);
    await flush();

    expect(notify).toHaveBeenCalledTimes(1);
    expect(notify).toHaveBeenCalledWith({
      title: 'Transaction dropped',
      body: `Dropped on monero-stagenet · tx ${SHORT}`,
    });
    watcher.stop();
  });

  it('never notifies for an entry that arrives already confirmed', async () => {
    const notify = vi.fn();
    let current: PendingTransactionEntry[] = [
      entry({ txid: 'first', status: 'pending' }),
    ];
    const watcher = createNotificationWatcher({
      pollMs: 100,
      fetchEntries: async () => current,
      notify,
      isEnabled: () => true,
      isUnlocked: () => true,
    });
    watcher.start();
    await flush();
    expect(notify).not.toHaveBeenCalled();

    current = [
      entry({ txid: 'first', status: 'pending' }),
      entry({ txid: 'new-and-confirmed', status: 'confirmed' }),
    ];
    await vi.advanceTimersByTimeAsync(100);
    await flush();
    expect(notify).not.toHaveBeenCalled();
    watcher.stop();
  });

  it('keeps a single interval across repeated start() calls and stops cleanly', async () => {
    const fetchEntries = vi.fn(async () => [] as PendingTransactionEntry[]);
    const watcher = createNotificationWatcher({
      pollMs: 100,
      fetchEntries,
      notify: vi.fn(),
      isEnabled: () => true,
      isUnlocked: () => true,
    });

    expect(NOTIFICATION_POLL_MS).toBe(20_000);
    watcher.start();
    watcher.start();
    watcher.start();
    await flush();
    expect(fetchEntries).toHaveBeenCalledTimes(1);
    expect(watcher.polling).toBe(true);

    await vi.advanceTimersByTimeAsync(100);
    await flush();
    expect(fetchEntries).toHaveBeenCalledTimes(2);

    watcher.stop();
    expect(watcher.polling).toBe(false);
    expect(watcher.started).toBe(false);
    await vi.advanceTimersByTimeAsync(500);
    await flush();
    expect(fetchEntries).toHaveBeenCalledTimes(2);
  });
});

describe('notification watcher — opt-in, lock pause and visibility', () => {
  it('is a no-op while the opt-in toggle is off', async () => {
    const fetchEntries = vi.fn(async () => [entry({ status: 'pending' })]);
    const notify = vi.fn();
    const watcher = createNotificationWatcher({
      pollMs: 100,
      fetchEntries,
      notify,
      isEnabled: () => notifications.enabled,
      isUnlocked: () => true,
    });

    expect(notifications.enabled).toBe(false);
    watcher.start();
    await flush();
    await watcher.pollOnce();
    expect(fetchEntries).not.toHaveBeenCalled();
    expect(notify).not.toHaveBeenCalled();
    expect(watcher.polling).toBe(false);

    notifications.enabled = true;
    watcher.start();
    await flush();
    expect(fetchEntries).toHaveBeenCalledTimes(1);
    watcher.stop();
  });

  it('pauses while locked, stops the interval, and retains the status map across unlock', async () => {
    let unlocked = true;
    let current = [entry({ status: 'pending' })];
    const fetchEntries = vi.fn(async () => current);
    const notify = vi.fn();
    const watcher = createNotificationWatcher({
      pollMs: 100,
      fetchEntries,
      notify,
      isEnabled: () => true,
      isUnlocked: () => unlocked,
    });

    watcher.start();
    await flush();
    expect(fetchEntries).toHaveBeenCalledTimes(1);
    expect(notify).not.toHaveBeenCalled();

    // Lock: the next tick pauses the interval without polling.
    unlocked = false;
    await vi.advanceTimersByTimeAsync(100);
    await flush();
    expect(fetchEntries).toHaveBeenCalledTimes(1);
    expect(watcher.polling).toBe(false);

    // While locked, start() refuses and manual polls are no-ops.
    watcher.start();
    await watcher.pollOnce();
    await flush();
    expect(watcher.polling).toBe(false);
    expect(fetchEntries).toHaveBeenCalledTimes(1);
    expect(notify).not.toHaveBeenCalled();

    // Unlock: the retained pending snapshot lets the confirmation fire once.
    unlocked = true;
    current = [entry({ status: 'confirmed' })];
    watcher.start();
    await flush();
    expect(fetchEntries).toHaveBeenCalledTimes(2);
    expect(notify).toHaveBeenCalledTimes(1);
    expect(notify.mock.calls[0][0].title).toBe('Transaction confirmed');
    watcher.stop();
  });

  it('polls immediately when the document becomes visible again', async () => {
    let visibility: DocumentVisibilityState = 'visible';
    const descriptor = Object.getOwnPropertyDescriptor(document, 'visibilityState');
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => visibility,
    });

    try {
      const fetchEntries = vi.fn(async () => [] as PendingTransactionEntry[]);
      const watcher = createNotificationWatcher({
        pollMs: 100,
        fetchEntries,
        notify: vi.fn(),
        isEnabled: () => true,
        isUnlocked: () => true,
      });

      watcher.start();
      await flush();
      expect(fetchEntries).toHaveBeenCalledTimes(1);

      visibility = 'hidden';
      document.dispatchEvent(new Event('visibilitychange'));
      await flush();
      expect(fetchEntries).toHaveBeenCalledTimes(1);

      visibility = 'visible';
      document.dispatchEvent(new Event('visibilitychange'));
      await flush();
      expect(fetchEntries).toHaveBeenCalledTimes(2);

      watcher.stop();
      document.dispatchEvent(new Event('visibilitychange'));
      await flush();
      expect(fetchEntries).toHaveBeenCalledTimes(2);
    } finally {
      if (descriptor) Object.defineProperty(document, 'visibilityState', descriptor);
      else delete (document as unknown as { visibilityState?: unknown }).visibilityState;
    }
  });

  it('forgets remembered statuses on reset so the next start is a clean first load', async () => {
    let current = [entry({ status: 'pending' })];
    const fetchEntries = vi.fn(async () => current);
    const notify = vi.fn();
    const watcher = createNotificationWatcher({
      pollMs: 100,
      fetchEntries,
      notify,
      isEnabled: () => true,
      isUnlocked: () => true,
    });

    watcher.start();
    await flush();
    watcher.stop();
    expect(watcher.statuses()).toEqual({ [TXID]: 'pending' });

    watcher.reset();
    expect(watcher.statuses()).toEqual({});
    expect(watcher.fired).toBe(0);

    current = [entry({ status: 'confirmed' })];
    watcher.start();
    await flush();
    expect(notify).not.toHaveBeenCalled();
    watcher.stop();
  });

  it('swallows fetch failures without throwing and retries on the next poll', async () => {
    const fetchEntries = vi
      .fn<() => Promise<PendingTransactionEntry[]>>()
      .mockRejectedValueOnce(new Error('ipc down'))
      .mockResolvedValue([entry({ status: 'pending' })]);
    const watcher = createNotificationWatcher({
      pollMs: 100,
      fetchEntries,
      notify: vi.fn(),
      isEnabled: () => true,
      isUnlocked: () => true,
    });

    watcher.start();
    await flush();
    expect(watcher.lastError).toBe('ipc down');

    await vi.advanceTimersByTimeAsync(100);
    await flush();
    expect(watcher.lastError).toBeNull();
    expect(watcher.statuses()).toEqual({ [TXID]: 'pending' });
    watcher.stop();
  });

  it('does not notify if the vault locks while a poll is in flight', async () => {
    let unlocked = true;
    let release!: (entries: PendingTransactionEntry[]) => void;
    const pending = new Promise<PendingTransactionEntry[]>((resolve) => {
      release = resolve;
    });
    const fetchEntries = vi
      .fn<() => Promise<PendingTransactionEntry[]>>()
      .mockResolvedValueOnce([entry({ status: 'pending' })])
      .mockReturnValueOnce(pending);
    const notify = vi.fn();
    const watcher = createNotificationWatcher({
      pollMs: 100,
      fetchEntries,
      notify,
      isEnabled: () => true,
      isUnlocked: () => unlocked,
    });

    watcher.start();
    await flush();
    await vi.advanceTimersByTimeAsync(100);
    unlocked = false;
    release([entry({ status: 'confirmed' })]);
    await flush();
    expect(notify).not.toHaveBeenCalled();
    expect(watcher.statuses()).toEqual({ [TXID]: 'pending' });
    watcher.stop();
  });
});

describe('notification permission + settings flow', () => {
  it('reports unsupported outside Tauri and never prompts', async () => {
    expect(isNotificationSupported()).toBe(false);
    expect(await setNotificationsEnabled(true)).toBe(false);
    expect(notifications.enabled).toBe(false);
    expect(notifications.permission).toBe('unsupported');
    expect(plugin.isPermissionGranted).not.toHaveBeenCalled();
    expect(plugin.requestPermission).not.toHaveBeenCalled();
    expect(readNotifyEnabled()).toBe(false);
  });

  it('is off by default and requests permission when turned on', async () => {
    setTauriRuntime(true);
    expect(isNotificationSupported()).toBe(true);
    expect(notifications.enabled).toBe(false);
    expect(localStorage.getItem(NOTIFY_TX_STORAGE_KEY)).toBeNull();

    plugin.isPermissionGranted.mockResolvedValue(false);
    plugin.requestPermission.mockResolvedValue('granted');

    expect(await setNotificationsEnabled(true)).toBe(true);
    expect(notifications.enabled).toBe(true);
    expect(notifications.permission).toBe('granted');
    expect(notifications.busy).toBe(false);
    expect(plugin.isPermissionGranted).toHaveBeenCalledTimes(1);
    expect(plugin.requestPermission).toHaveBeenCalledTimes(1);
    expect(localStorage.getItem(NOTIFY_TX_STORAGE_KEY)).toBe('1');
    expect(plugin.sendNotification).not.toHaveBeenCalled();
  });

  it('skips the prompt when permission is already granted', async () => {
    setTauriRuntime(true);
    plugin.isPermissionGranted.mockResolvedValue(true);

    expect(await setNotificationsEnabled(true)).toBe(true);
    expect(plugin.requestPermission).not.toHaveBeenCalled();
    expect(notifications.enabled).toBe(true);
    expect(notifications.permission).toBe('granted');
  });

  it('keeps the preference off and surfaces denial when permission is denied', async () => {
    setTauriRuntime(true);
    plugin.isPermissionGranted.mockResolvedValue(false);
    plugin.requestPermission.mockResolvedValue('denied');

    expect(await setNotificationsEnabled(true)).toBe(false);
    expect(notifications.enabled).toBe(false);
    expect(notifications.permission).toBe('denied');
    expect(readNotifyEnabled()).toBe(false);
    expect(localStorage.getItem(NOTIFY_TX_STORAGE_KEY)).toBe('0');
    expect(notifications.busy).toBe(false);
  });

  it('treats a throwing permission request as denied without throwing', async () => {
    setTauriRuntime(true);
    plugin.isPermissionGranted.mockRejectedValue(new Error('plugin missing'));
    expect(await requestNotificationPermission()).toBe('denied');
    expect(notifications.permission).toBe('denied');
    expect(await refreshNotificationPermission()).toBe('denied');
  });

  it('turns off without touching permission and persists the off state', async () => {
    setTauriRuntime(true);
    plugin.isPermissionGranted.mockResolvedValue(true);
    await setNotificationsEnabled(true);
    expect(localStorage.getItem(NOTIFY_TX_STORAGE_KEY)).toBe('1');

    expect(await setNotificationsEnabled(false)).toBe(false);
    expect(notifications.enabled).toBe(false);
    expect(readNotifyEnabled()).toBe(false);
    expect(localStorage.getItem(NOTIFY_TX_STORAGE_KEY)).toBe('0');
  });

  it('restores a persisted opt-in on reset and refreshes granted permission', async () => {
    setTauriRuntime(true);
    writeNotifyEnabled(true);
    resetNotificationsState();
    expect(notifications.enabled).toBe(true);

    plugin.isPermissionGranted.mockResolvedValue(true);
    expect(await refreshNotificationPermission()).toBe('granted');
    expect(notifications.permission).toBe('granted');

    plugin.isPermissionGranted.mockResolvedValue(false);
    notifications.permission = 'default';
    expect(await refreshNotificationPermission()).toBe('default');
  });
});

describe('notifyConfirmed — message sending', () => {
  it('sends one notification per confirmed/dropped entry and ignores pending ones', async () => {
    setTauriRuntime(true);
    plugin.isPermissionGranted.mockResolvedValue(true);
    await setNotificationsEnabled(true);
    plugin.sendNotification.mockClear();

    const sent = await notifyConfirmed([
      entry({ status: 'pending' }),
      entry({ txid: 'confirmed-1', status: 'confirmed', amount: '2000000000' }),
      entry({ txid: 'dropped-1', status: 'dropped' }),
    ]);

    expect(sent).toBe(2);
    expect(plugin.sendNotification).toHaveBeenCalledTimes(2);
    expect(plugin.sendNotification).toHaveBeenNthCalledWith(1, {
      title: 'Transaction confirmed',
      body: `0.002 XMR on monero-stagenet · tx confirmed-1`,
    });
    expect(plugin.sendNotification).toHaveBeenNthCalledWith(2, {
      title: 'Transaction dropped',
      body: `Dropped on monero-stagenet · tx dropped-1`,
    });
  });

  it('is a no-op when the opt-in toggle is off', async () => {
    setTauriRuntime(true);
    plugin.isPermissionGranted.mockResolvedValue(true);
    expect(notifications.enabled).toBe(false);

    const sent = await notifyConfirmed([entry({ status: 'confirmed' })]);
    expect(sent).toBe(0);
    expect(plugin.isPermissionGranted).not.toHaveBeenCalled();
    expect(plugin.sendNotification).not.toHaveBeenCalled();
  });

  it('gracefully returns 0 and marks denial when runtime permission is revoked', async () => {
    setTauriRuntime(true);
    plugin.isPermissionGranted.mockResolvedValue(true);
    await setNotificationsEnabled(true);
    plugin.sendNotification.mockClear();

    plugin.isPermissionGranted.mockResolvedValue(false);
    const sent = await notifyConfirmed([entry({ status: 'confirmed' })]);
    expect(sent).toBe(0);
    expect(plugin.sendNotification).not.toHaveBeenCalled();
    expect(notifications.permission).toBe('denied');
    expect(notifications.enabled).toBe(false);
    expect(readNotifyEnabled()).toBe(false);
  });

  it('gracefully handles sendNotification throwing', async () => {
    setTauriRuntime(true);
    plugin.isPermissionGranted.mockResolvedValue(true);
    await setNotificationsEnabled(true);
    plugin.sendNotification.mockImplementation(() => {
      throw new Error('dbus unavailable');
    });

    const sent = await notifyConfirmed([entry({ status: 'confirmed' })]);
    expect(sent).toBe(0);
    expect(notifications.permission).toBe('denied');
    expect(notifications.enabled).toBe(false);
  });

  it('supports an injected notification API and honors isSupported false', async () => {
    notifications.enabled = true;
    const api = fakeApi();
    expect(await notifyConfirmed([entry({ status: 'confirmed' })], api)).toBe(1);
    expect(api.send).toHaveBeenCalledTimes(1);

    const unsupported = fakeApi({ isSupported: () => false });
    expect(await notifyConfirmed([entry({ status: 'confirmed' })], unsupported)).toBe(0);
    expect(unsupported.send).not.toHaveBeenCalled();
    expect(notifications.permission).toBe('unsupported');
  });
});

describe('notification watcher — default plugin pipeline', () => {
  it('uses the mocked Tauri notification API end-to-end on a transition', async () => {
    setTauriRuntime(true);
    plugin.isPermissionGranted.mockResolvedValue(true);
    notifications.enabled = true;

    let current = [entry({ status: 'pending' })];
    const fetchEntries = vi.fn(async () => current);
    const watcher = createNotificationWatcher({
      pollMs: 100,
      fetchEntries,
      isEnabled: () => notifications.enabled,
      isUnlocked: () => true,
    });

    watcher.start();
    await flush();
    expect(plugin.sendNotification).not.toHaveBeenCalled();

    current = [entry({ status: 'confirmed' })];
    await vi.advanceTimersByTimeAsync(100);
    await flush();

    expect(plugin.isPermissionGranted).toHaveBeenCalled();
    expect(plugin.sendNotification).toHaveBeenCalledTimes(1);
    expect(plugin.sendNotification).toHaveBeenCalledWith({
      title: 'Transaction confirmed',
      body: `0.001 XMR on monero-stagenet · tx ${SHORT}`,
    });
    expect(watcher.fired).toBe(1);
    expect(notifications.permission).toBe('granted');
    watcher.stop();
  });

  it('does not throw and stops sending when the plugin reports permission denied', async () => {
    setTauriRuntime(true);
    plugin.isPermissionGranted.mockResolvedValue(false);
    notifications.enabled = true;

    let current = [entry({ status: 'pending' })];
    const watcher = createNotificationWatcher({
      pollMs: 100,
      fetchEntries: async () => current,
      isEnabled: () => notifications.enabled,
      isUnlocked: () => true,
    });

    watcher.start();
    await flush();
    current = [entry({ status: 'confirmed' })];
    await vi.advanceTimersByTimeAsync(100);
    await flush();

    expect(plugin.sendNotification).not.toHaveBeenCalled();
    expect(watcher.fired).toBe(0);
    expect(notifications.permission).toBe('denied');
    expect(notifications.enabled).toBe(false);
    watcher.stop();
  });
});
