/**
 * Transaction confirmation notifications — opt-in desktop toasts.
 *
 * Reactive state + Tauri notification plugin bridge + a single polling watcher.
 *
 * Behaviour:
 *   · Opt-in: `gullbur_notify_tx` localStorage key, default OFF.
 *   · Supported only inside the Tauri desktop runtime (never in browser/demo).
 *   · Turning the setting on requests OS permission via
 *     `isPermissionGranted` → `requestPermission`; denial is surfaced and the
 *     preference stays off. Nothing ever auto-requests permission later.
 *   · One watcher polls `vault.list_pending_transactions` every 20 s (plus on
 *     tab visibility regain) while the vault is unlocked and the opt-in is on.
 *     It remembers the previous status map and fires at most once per
 *     pending → confirmed/dropped transition. A first load only seeds the map,
 *     so already-confirmed entries never produce a notification.
 *   · Sending is best-effort: locked vaults, denied permissions, missing
 *     plugin modules and send failures are swallowed (never auto-retried, and
 *     never allowed to throw into the shell).
 */
import { IS_DEMO } from '../constants';
import type { PendingTransactionEntry, PendingTxStatus } from '../types';
import {
  NOTIFICATION_POLL_MS,
  buildNotificationMessage,
  detectTransitions,
  nextStatusMap,
  readNotifyEnabled,
  writeNotifyEnabled,
  type NotificationMessage,
  type NotificationPermissionState,
  type PendingTransition,
} from './notificationsModel';

export interface NotificationPluginApi {
  isSupported(): boolean;
  isPermissionGranted(): Promise<boolean>;
  requestPermission(): Promise<NotificationPermission>;
  send(title: string, body: string): void;
}

type InvokeModule = {
  isPermissionGranted?: () => Promise<boolean>;
  requestPermission?: () => Promise<NotificationPermission>;
  sendNotification?: (options: { title: string; body?: string }) => void;
};

// ── Reactive state ──────────────────────────────────────────────────────────

export const notifications = $state({
  /** Persisted opt-in preference (default off). */
  enabled: readNotifyEnabled(),
  /** OS permission state, updated by the request flow and send failures. */
  permission: 'default' as NotificationPermissionState,
  /** True while a permission request is in flight (settings toggle busy). */
  busy: false,
});

/** True only when the Tauri IPC runtime exists and this is not the demo mode. */
export function isNotificationSupported(): boolean {
  if (typeof window === 'undefined') return false;
  if (IS_DEMO) return false;
  const scope = window as unknown as { __TAURI_INTERNALS__?: unknown; __TAURI__?: unknown };
  return scope.__TAURI_INTERNALS__ !== undefined || scope.__TAURI__ !== undefined;
}

// ── Tauri notification plugin bridge ────────────────────────────────────────

/**
 * Load the notification plugin lazily so browser / demo builds (and environments
 * where the npm package is absent) never fail to build or boot. Returns null
 * when unsupported or the module cannot be loaded.
 */
async function loadPlugin(): Promise<NotificationPluginApi | null> {
  if (!isNotificationSupported()) return null;
  try {
    const mod = (await import('@tauri-apps/plugin-notification')) as InvokeModule;
    if (
      typeof mod.isPermissionGranted !== 'function' ||
      typeof mod.requestPermission !== 'function' ||
      typeof mod.sendNotification !== 'function'
    ) {
      return null;
    }
    const isPermissionGranted = mod.isPermissionGranted;
    const requestPermission = mod.requestPermission;
    const sendNotification = mod.sendNotification;
    return {
      isSupported: () => true,
      isPermissionGranted: () => isPermissionGranted(),
      requestPermission: () => requestPermission(),
      send: (title, body) => {
        sendNotification({ title, body });
      },
    };
  } catch {
    return null;
  }
}

/** Query the current OS permission without prompting the user. */
export async function refreshNotificationPermission(): Promise<NotificationPermissionState> {
  const plugin = await loadPlugin();
  if (!plugin) {
    if (isNotificationSupported()) notifications.permission = 'unsupported';
    return 'unsupported';
  }
  try {
    const granted = await plugin.isPermissionGranted();
    if (granted) {
      notifications.permission = 'granted';
      return 'granted';
    }
    // Not granted yet: keep an explicit denial sticky, otherwise "default".
    if (notifications.permission !== 'denied') notifications.permission = 'default';
    return notifications.permission;
  } catch {
    notifications.permission = 'denied';
    return 'denied';
  }
}

/**
 * Permission request flow for the settings toggle: check first, prompt only if
 * needed, map the result to a reactive permission state.
 */
export async function requestNotificationPermission(): Promise<NotificationPermissionState> {
  const plugin = await loadPlugin();
  if (!plugin) {
    notifications.permission = 'unsupported';
    return 'unsupported';
  }
  try {
    if (await plugin.isPermissionGranted()) {
      notifications.permission = 'granted';
      return 'granted';
    }
    const result = await plugin.requestPermission();
    notifications.permission = result === 'granted' ? 'granted' : 'denied';
    return notifications.permission;
  } catch {
    notifications.permission = 'denied';
    return 'denied';
  }
}

/**
 * Flip the opt-in preference. Turning on requests permission (user gesture);
 * only a granted permission persists `true`. Turning off never needs permission.
 */
export async function setNotificationsEnabled(next: boolean): Promise<boolean> {
  if (!next) {
    notifications.enabled = false;
    notifications.busy = false;
    writeNotifyEnabled(false);
    return false;
  }
  if (!isNotificationSupported()) {
    notifications.permission = 'unsupported';
    notifications.enabled = false;
    writeNotifyEnabled(false);
    return false;
  }
  if (notifications.busy) return notifications.enabled;
  notifications.busy = true;
  try {
    const permission = await requestNotificationPermission();
    const enabled = permission === 'granted';
    notifications.enabled = enabled;
    writeNotifyEnabled(enabled);
    return enabled;
  } finally {
    notifications.busy = false;
  }
}

function markRuntimeDenied(): void {
  notifications.permission = 'denied';
  notifications.enabled = false;
  writeNotifyEnabled(false);
}

async function sendWithApi(
  api: NotificationPluginApi,
  message: NotificationMessage,
): Promise<boolean> {
  if (!api.isSupported()) {
    notifications.permission = 'unsupported';
    return false;
  }
  try {
    if (!(await api.isPermissionGranted())) {
      markRuntimeDenied();
      return false;
    }
    api.send(message.title, message.body);
    notifications.permission = 'granted';
    return true;
  } catch {
    markRuntimeDenied();
    return false;
  }
}

async function defaultNotify(message: NotificationMessage): Promise<boolean> {
  const plugin = await loadPlugin();
  if (!plugin) {
    if (isNotificationSupported()) notifications.permission = 'unsupported';
    return false;
  }
  return sendWithApi(plugin, message);
}

/**
 * Build and send confirmation notifications for the given entries.
 *
 * Only `confirmed` / `dropped` entries produce a message (pending entries are
 * ignored). Sending is permission-gated and best-effort: a denied permission or
 * plugin failure returns 0 and never throws. An optional API override exists
 * for tests; the default uses the lazy Tauri plugin bridge.
 */
export async function notifyConfirmed(
  entries: readonly PendingTransactionEntry[],
  api?: NotificationPluginApi,
): Promise<number> {
  if (!notifications.enabled) return 0;
  let sent = 0;
  for (const entry of entries ?? []) {
    const message = buildNotificationMessage(entry);
    if (!message) continue;
    const ok = api ? await sendWithApi(api, message) : await defaultNotify(message);
    if (ok) sent += 1;
  }
  return sent;
}

// ── Polling watcher ─────────────────────────────────────────────────────────

export interface NotificationWatcherOptions {
  pollMs?: number;
  /** False while the vault is locked → polling pauses and nothing fires. */
  isUnlocked?: () => boolean;
  /** Opt-in toggle getter (defaults to the reactive `notifications.enabled`). */
  isEnabled?: () => boolean;
  /** Entry source (defaults to the vault store's `refreshPendingTransactions`). */
  fetchEntries?: () => Promise<PendingTransactionEntry[]>;
  /** Notification sender (defaults to the permission-gated plugin bridge). */
  notify?: (message: NotificationMessage) => Promise<boolean | void> | boolean | void;
  now?: () => number;
}

async function defaultFetchEntries(): Promise<PendingTransactionEntry[]> {
  try {
    // Dynamic import keeps this module importable when `$lib/vault.svelte` is
    // mocked in tests or aliased to the demo stub.
    const mod = (await import('$lib/vault.svelte')) as {
      refreshPendingTransactions?: () => Promise<PendingTransactionEntry[]>;
    };
    if (typeof mod.refreshPendingTransactions !== 'function') return [];
    return (await mod.refreshPendingTransactions()) ?? [];
  } catch {
    return [];
  }
}

export function createNotificationWatcher(options: NotificationWatcherOptions = {}) {
  const pollMs = options.pollMs ?? NOTIFICATION_POLL_MS;
  const isUnlocked = options.isUnlocked ?? (() => true);
  const isEnabled = options.isEnabled ?? (() => notifications.enabled);
  const fetchEntries = options.fetchEntries ?? defaultFetchEntries;
  const notify = options.notify ?? defaultNotify;
  const now = options.now ?? (() => Date.now());

  const state = $state({
    started: false,
    lastPoll: null as number | null,
    lastError: null as string | null,
    fired: 0,
  });

  let timer: ReturnType<typeof setInterval> | null = null;
  let previous: Record<string, PendingTxStatus> = {};
  let inFlight: Promise<void> | null = null;
  let visibilityBound = false;
  let generation = 0;

  function canRun(): boolean {
    try {
      return Boolean(isEnabled()) && Boolean(isUnlocked());
    } catch {
      return false;
    }
  }

  function onVisibilityChange(): void {
    if (typeof document === 'undefined') return;
    if (document.visibilityState !== 'visible') return;
    if (timer === null) return;
    void pollOnce();
  }

  function bindVisibility(): void {
    if (visibilityBound || typeof document === 'undefined') return;
    document.addEventListener('visibilitychange', onVisibilityChange);
    visibilityBound = true;
  }

  function unbindVisibility(): void {
    if (!visibilityBound || typeof document === 'undefined') return;
    document.removeEventListener('visibilitychange', onVisibilityChange);
    visibilityBound = false;
  }

  async function runPoll(): Promise<void> {
    if (!canRun()) return;
    const gen = generation;
    let entries: PendingTransactionEntry[];
    try {
      entries = (await fetchEntries()) ?? [];
    } catch (e) {
      if (gen === generation) {
        state.lastError = e instanceof Error ? e.message : String(e);
      }
      return;
    }
    // Locked / toggled off while the fetch was in flight: drop the result
    // without touching the remembered map or firing anything.
    if (gen !== generation || !canRun()) return;

    const transitions: PendingTransition[] = detectTransitions(previous, entries);
    // Update the snapshot BEFORE awaiting sends so a concurrent poll can never
    // report the same transition twice.
    previous = nextStatusMap(entries);
    state.lastPoll = now();
    state.lastError = null;

    for (const transition of transitions) {
      if (gen !== generation || !canRun()) break;
      const message = buildNotificationMessage(transition.entry);
      if (!message) continue;
      try {
        const result = await notify(message);
        if (result !== false) {
          state.fired += 1;
          state.lastPoll = now();
        }
      } catch (e) {
        if (gen === generation) {
          state.lastError = e instanceof Error ? e.message : String(e);
        }
      }
    }
  }

  /** Run one poll (no-op when locked or opt-in is off). Coalesces overlap. */
  function pollOnce(): Promise<void> {
    if (inFlight) return inFlight;
    let run!: Promise<void>;
    run = runPoll().finally(() => {
      if (inFlight === run) inFlight = null;
    });
    inFlight = run;
    return run;
  }

  /**
   * Start the single polling interval (idempotent — repeated calls never
   * create a second timer). Does nothing when locked or opted out.
   */
  function start(): void {
    if (typeof window === 'undefined') return;
    if (!canRun()) return;
    if (timer !== null) return;
    state.started = true;
    bindVisibility();
    void pollOnce();
    timer = setInterval(() => {
      if (!canRun()) {
        stop();
        return;
      }
      void pollOnce();
    }, pollMs);
  }

  /** Pause polling (lock / unmount / opt-out). Remembered statuses are kept. */
  function stop(): void {
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
    state.started = false;
    unbindVisibility();
  }

  /** Stop and forget everything (test helper / session teardown). */
  function reset(): void {
    stop();
    generation += 1;
    inFlight = null;
    previous = {};
    state.lastPoll = null;
    state.lastError = null;
    state.fired = 0;
  }

  return {
    get started(): boolean {
      return state.started;
    },
    /** True while the single interval is active. */
    get polling(): boolean {
      return timer !== null;
    },
    get lastPoll(): number | null {
      return state.lastPoll;
    },
    get lastError(): string | null {
      return state.lastError;
    },
    /** Number of notifications fired since creation/reset. */
    get fired(): number {
      return state.fired;
    },
    /** Snapshot of the remembered status map (tests / diagnostics). */
    statuses(): Record<string, PendingTxStatus> {
      return { ...previous };
    },
    pollOnce,
    start,
    stop,
    reset,
  };
}

export type NotificationWatcher = ReturnType<typeof createNotificationWatcher>;

/** Shell-wide watcher; `+layout.svelte` starts it while unlocked + opted in. */
export const notificationWatch = createNotificationWatcher();

/** Test helper: restore reactive state from storage and reset the watcher. */
export function resetNotificationsState(): void {
  notifications.enabled = readNotifyEnabled();
  notifications.permission = 'default';
  notifications.busy = false;
  notificationWatch.reset();
}
