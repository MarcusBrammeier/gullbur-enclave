/**
 * Vault session lifecycle: connect/disconnect, initialize/unlock post-steps,
 * theme preferences, and the native security-lock listener.
 *
 * Re-exported through `../vault.svelte.ts` so existing imports are unchanged.
 */
import type { IpcClient } from '../IpcClient';
import type { VaultStatusResponse, VaultInitializeResponse } from '../types';
import { IS_DEMO, VAULT_IPC_PORT } from '../constants';
import {
  authed,
  clearCapability,
  getClient,
  getClientState,
  setClientState,
  setVaultError,
  vault,
} from './state.svelte';
import { migrateLegacyLabels, refreshLabels } from './accounts.svelte';

// Guards against concurrent connect() calls so the auto-connect $effect and a
// manual "Connect to Vault" click can't each spawn their own probe/retry
// sockets at the same time (that stacking caused the "Insufficient resources"
// flood). A single in-flight connect is shared; subsequent callers await it.
let inFlightConnect: Promise<void> | null = null;

/**
 * Post-unlock refresh: reload the now-readable protected status/labels and
 * migrate any legacy localStorage labels into the encrypted store. Call this
 * only after a successful unlock has installed a capability token.
 */
export async function completeUnlock(): Promise<void> {
  if (!vault.capability || !vault.connected) return;
  try {
    await refreshStatus();
  } catch { /* non-fatal — keep current state */ }
  try {
    await migrateLegacyLabels();
  } catch { /* best effort — never block unlock on label migration */ }
}

async function refreshStatus(): Promise<void> {
  const c = getClientState();
  if (!c) return;

  const result = (await c.call('vault.status', authed({}))) as VaultStatusResponse;

  vault.initialized = result.initialized ?? false;
  vault.networks = result.networks ?? [];
  vault.accounts = result.accounts ?? [];
  if (typeof result.testnet_only === 'boolean') {
    vault.testnetOnly = result.testnet_only;
  }

  if (result.status) {
    vault.vaultStatus = result.status;
  } else if (result.initialized) {
    vault.vaultStatus = 'Initialized';
  } else {
    vault.vaultStatus = 'Connected';
  }

  if (!vault.selectedNetwork && vault.networks.length > 0) {
    vault.selectedNetwork = vault.networks[0].id;
  }

  // Encrypted labels live in vault-store; they are protected (require an
  // unlocked vault + capability token). Best-effort while locked.
  await refreshLabels();
}

// ── Actions ─────────────────────────────────────────────────────────────────

export async function connect(): Promise<void> {
  migrateLegacyUiKeys();
  if (getClientState() && vault.connected) {
    try { await refreshStatus(); } catch { disconnect(); }
    return;
  }

  // De-duplicate concurrent connects: if one is already in flight, await it
  // instead of starting a parallel probe/retry storm.
  if (inFlightConnect) {
    return inFlightConnect;
  }

  vault.error = null;
  vault.vaultStatus = 'Starting IPC server…';

  const run = (async () => {
    try {
    // The vault IPC server is auto-launched during app startup.
    // We just connect directly to the running server.
    let ipcPort = VAULT_IPC_PORT;
    // SECURITY (H2): the one-time IPC auth token, fetched from the Rust backend
    // (Tauri `get_ipc_auth_token`) and presented to the WebSocket server on
    // connect. The server refuses bare loopback "hello" without it.
    let ipcAuthToken = "";
    if (IS_DEMO) {
      // Demo mode uses mock — skip real IPC
    }

    // 1. Ensure the IPC server is actually listening by invoking the
    //    Tauri command. Returns the port or errors immediately.
    if (!IS_DEMO) {
          const { invoke } = await import('@tauri-apps/api/core');
          // Retry launch_ipc_server with exponential backoff. The command is
          // idempotent — if the server is already running it returns Ok(port)
          // immediately. This handles the case where a previous process crash
          // left the port in TIME_WAIT and the first bind attempt fails, giving
          // the kernel time to release it on retry.
          const MAX_LAUNCH_RETRIES = 3;
          let lastErr: unknown;
          for (let attempt = 0; attempt < MAX_LAUNCH_RETRIES; attempt++) {
            if (attempt > 0) {
              vault.vaultStatus = `Starting IPC server… (retry ${attempt + 1}/${MAX_LAUNCH_RETRIES})`;
              await new Promise(r => setTimeout(r, 500 * Math.pow(2, attempt)));
            }
            try {
              const port = await Promise.race([
                invoke<number>('launch_ipc_server'),
                new Promise<never>((_, reject) =>
                  setTimeout(() => reject(new Error('launch_ipc_server timed out after 10s')), 10_000)
                ),
              ]);
              ipcPort = port;
              lastErr = undefined;
              break;
            } catch (e) {
              lastErr = e;
            }
          }
          if (lastErr) {
            vault.vaultStatus = 'IPC server failed to start';
            setVaultError(lastErr);
            throw new Error(`IPC server launch failed: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`);
          }
          // Fetch the one-time IPC auth token so the WebSocket connect can
          // authenticate (server refuses bare loopback hello).
          try {
            ipcAuthToken = await invoke<string>('get_ipc_auth_token');
          } catch (e) {
            vault.vaultStatus = 'Could not read IPC auth token';
            throw new Error(`get_ipc_auth_token failed: ${e instanceof Error ? e.message : String(e)}`);
          }
        }

    // ── 1b. Wait for the IPC server to actually be listening ──────────
    // launch_ipc_server now waits for TcpListener::bind() to complete (v0.0.8
    // oneshot fix) before returning, so by the time we get here the socket is
    // almost always listening. Keep a bounded probe with exponential backoff
    // as a safety net for platform timing (Android), but NEVER blind-flood the
    // loop with one WebSocket per 200ms — that is what made WebKit throw
    // "Insufficient resources" when the server was momentarily not up.
    if (!IS_DEMO) {
      console.log('[vault] Waiting for IPC server to listen...');
      let portReady = false;
      const MAX_PROBE_ATTEMPTS = 6;
      for (let attempt = 0; attempt < MAX_PROBE_ATTEMPTS; attempt++) {
        try {
          const testSock = new WebSocket(`ws://127.0.0.1:${ipcPort}`);
          await new Promise<void>((resolve, reject) => {
            const t = setTimeout(() => { testSock.close(); reject(new Error('timeout')); }, 500);
            testSock.onopen = () => { clearTimeout(t); testSock.close(); resolve(); };
            testSock.onerror = () => { clearTimeout(t); testSock.close(); reject(new Error('error')); };
          });
          portReady = true;
          console.log(`[vault] IPC port ${ipcPort} is listening (attempt ${attempt + 1})`);
          break;
        } catch {
          // Exponential backoff: 200ms, 400ms, 800ms, 1.6s, 3.2s — never tighter.
          await new Promise(r => setTimeout(r, 200 * Math.pow(2, attempt)));
        }
      }
      if (!portReady) {
        throw new Error(`IPC server port ${ipcPort} never became available`);
      }
    }

    // 2. Connect the WebSocket client with retry
    let IpcClientClass: new () => IpcClient;

    // MockIpcClient is a dev/Vitest fixture only: IS_DEMO is gated on
    // import.meta.env.DEV, so production bundles contain no mock client path.
    if (import.meta.env.DEV && IS_DEMO) {
      const { MockIpcClient } = await import('../MockIpcClient');
      IpcClientClass = MockIpcClient as unknown as new () => IpcClient;
    } else {
      const { IpcClient: RealIpcClient } = await import('../IpcClient');
      IpcClientClass = RealIpcClient;
    }

    // Retry the WebSocket connection with exponential backoff — the IPC server
    // on Android may not be listening immediately after launch_ipc_server returns.
    let lastError: unknown;
    const maxAttempts = 5;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      if (attempt > 0) {
        vault.vaultStatus = `Connecting… (attempt ${attempt + 1}/${maxAttempts})`;
        await new Promise(r => setTimeout(r, 100 * Math.pow(2, attempt)));
      }
      try {
        const next = new IpcClientClass();
        setClientState(next);
        await next.connect(ipcPort, ipcAuthToken);
        lastError = undefined;
        break;
      } catch (e) {
        lastError = e;
        setClientState(null);
      }
    }

    if (lastError) throw lastError;

    vault.connected = true;
    vault.vaultStatus = 'Connected';
    await refreshStatus();
  } catch (e) {
    vault.connected = false;
    vault.vaultStatus = 'Disconnected';
    setVaultError(e);
    console.error('[vault] connect failed:', vault.error);
    throw e; // re-throw so callers like handleGenerate() know it failed
  } finally {
    inFlightConnect = null;
  }
  })();

  inFlightConnect = run;
  return run;
}

export async function initialize(seedPhrase: string, passphrase?: string): Promise<string | null> {
  const c = await getClient();
  vault.error = null;
  vault.vaultStatus = 'Initializing vault…';

  try {
    const result = (await c.call('vault.initialize', authed({ seed_phrase: seedPhrase, passphrase: passphrase ?? '' }))) as VaultInitializeResponse;
    if (!result.success) throw new Error('Vault initialization returned failure');
    vault.initialized = true;
    vault.vaultStatus = 'Initialized';
    await refreshStatus();
    return result.mnemonic ?? null;
  } catch (e) {
    vault.vaultStatus = 'Initialization failed';
    setVaultError(e);
    throw e;
  }
}

export async function generateMnemonic(): Promise<string> {
  const c = await getClient();
  vault.error = null;
  try {
    // Stage the fresh phrase in Rust so vault.initialize can consume it without
    // the UI re-sending the seed back over IPC.
    const result = (await c.call('vault.stage_mnemonic', authed({}))) as VaultGenerateMnemonicResponse;
    return result.mnemonic;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

/**
 * Clear any staged (Rust-held) mnemonic. Called when the user backs out of
 * the generate flow without initializing, so no seed lingers in Rust memory.
 */
export async function clearStagedMnemonic(): Promise<void> {
  const c = await getClient();
  try {
    await c.call('vault.clear_staged', authed({}));
  } catch { /* best-effort */ }
}

/**
 * Initialize the vault from the Rust-staged mnemonic (generated wallet flow).
 *
 * Sends an EMPTY seed_phrase — the backend consumes the phrase it already holds
 * from the prior `stage_mnemonic` call, so the generated seed is never
 * re-submitted from the UI over IPC.
 */
export async function initializeFromStaged(passphrase?: string): Promise<string | null> {
  const c = await getClient();
  vault.error = null;
  vault.vaultStatus = 'Initializing vault…';
  try {
    const result = (await c.call('vault.initialize', authed({
      seed_phrase: '',
      passphrase: passphrase ?? '',
    }))) as VaultInitializeResponse;
    if (!result.success) throw new Error('Vault initialization returned failure');
    vault.initialized = true;
    vault.vaultStatus = 'Initialized';
    await refreshStatus();
    return result.mnemonic ?? null;
  } catch (e) {
    vault.vaultStatus = 'Initialization failed';
    setVaultError(e);
    throw e;
  }
}

export function disconnect(): void {
  getClientState()?.disconnect();
  setClientState(null);
  vault.connected = false;
  // F8: a disconnected session holds no capability token.
  vault.capability = null;
  // Don't reset vault.initialized — that's a property of the vault engine,
  // not the WebSocket connection. Resetting it causes the UI to flash
  // between VaultInit and Dashboard on disconnect.
  vault.vaultStatus = 'Disconnected';
  vault.networks = [];
  vault.accounts = [];
  vault.selectedNetwork = '';
  vault.labels = {};
  vault.addressBook = [];
  vault.pendingTransactions = [];
  vault.fiatEnabled = false;
  vault.fiatPrices = null;
  vault.error = null;
}

export function setSelectedNetwork(value: string): void {
  vault.selectedNetwork = value;
}

/** New prefixed storage keys (legacy `foss_wallet_*` keys are migrated once). */
export const THEME_STORAGE_KEY = 'gullbur_theme';
export const ACCENT_STORAGE_KEY = 'gullbur_accent';
const LEGACY_THEME_KEY = 'foss_wallet_theme';
const LEGACY_ACCENT_KEY = 'foss_wallet_accent';

/** One-time migration of the retired `foss_wallet_*` theme/accent keys. */
export function migrateLegacyUiKeys(): void {
  if (typeof localStorage === 'undefined') return;
  try {
    const legacyTheme = localStorage.getItem(LEGACY_THEME_KEY);
    if (legacyTheme) {
      if (!localStorage.getItem(THEME_STORAGE_KEY)) {
        localStorage.setItem(THEME_STORAGE_KEY, legacyTheme);
      }
      localStorage.removeItem(LEGACY_THEME_KEY);
    }
    const legacyAccent = localStorage.getItem(LEGACY_ACCENT_KEY);
    if (legacyAccent) {
      if (!localStorage.getItem(ACCENT_STORAGE_KEY)) {
        localStorage.setItem(ACCENT_STORAGE_KEY, legacyAccent);
      }
      localStorage.removeItem(LEGACY_ACCENT_KEY);
    }
  } catch {
    /* storage unavailable */
  }
}

export function setTheme(theme: 'light' | 'dark' | 'system'): void {
  vault.theme = theme;
  // Apply immediately — don't rely solely on a layout $effect that may not
  // fire if the theme control mounts/unmounts conditionally.
  if (typeof document !== 'undefined') {
    let resolved: string;
    if (theme === 'system') {
      resolved = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    } else {
      resolved = theme;
    }
    document.documentElement.setAttribute('data-theme', resolved);
    localStorage.setItem(THEME_STORAGE_KEY, theme);
    try {
      localStorage.removeItem(LEGACY_THEME_KEY);
    } catch {
      /* best-effort legacy cleanup */
    }
  }
}

export type AccentTheme = 'emerald' | 'violet' | 'amber' | 'cyan' | 'rose';

export function getAccentTheme(): AccentTheme {
  if (typeof window === 'undefined') return 'emerald';
  const legacy = localStorage.getItem(LEGACY_ACCENT_KEY);
  const saved = localStorage.getItem(ACCENT_STORAGE_KEY) ?? legacy;
  if (saved === 'violet' || saved === 'amber' || saved === 'cyan' || saved === 'rose') {
    if (legacy && localStorage.getItem(ACCENT_STORAGE_KEY) === null) {
      try {
        localStorage.setItem(ACCENT_STORAGE_KEY, saved);
        localStorage.removeItem(LEGACY_ACCENT_KEY);
      } catch {
        /* best-effort migration */
      }
    }
    return saved;
  }
  return 'emerald';
}

export function setAccentTheme(accent: AccentTheme): void {
  if (typeof document === 'undefined') return;
  document.documentElement.setAttribute('data-accent', accent);
  localStorage.setItem(ACCENT_STORAGE_KEY, accent);
  try {
    localStorage.removeItem(LEGACY_ACCENT_KEY);
  } catch {
    /* best-effort legacy cleanup */
  }
  // Live-refresh in case the app is already running with a cached value.
  vault.accent = accent;
}

// ── Native security-lock event ─────────────────────────────────────────────

/** Apply a native `security-lock` event: drop capability + lock UI state. */
export function applySecurityLock(reason?: unknown): void {
  clearCapability();
  vault.authStatus = 'unauthenticated';
  if (typeof console !== 'undefined') {
    console.info(`[vault] security-lock received${reason ? ` (${String(reason)})` : ''}`);
  }
}

/**
 * Subscribe to the Tauri `security-lock` event (emitted by `lock_vault` and
 * the FIDO2 timeout path). Returns an unlisten function; best-effort no-op in
 * browser/demo builds.
 */
export async function installSecurityLockListener(): Promise<() => void> {
  if (typeof window === 'undefined') return () => {};
  try {
    const { listen } = await import('@tauri-apps/api/event');
    if (typeof listen !== 'function') return () => {};
    const unlisten = await listen('security-lock', (event: { payload?: unknown }) => {
      const payload = event?.payload;
      const reason =
        payload && typeof payload === 'object'
          ? (payload as { reason?: unknown }).reason
          : undefined;
      applySecurityLock(reason);
    });
    return typeof unlisten === 'function' ? unlisten : () => {};
  } catch {
    return () => {};
  }
}
