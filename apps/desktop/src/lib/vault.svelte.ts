/**
 * Vault state store — Svelte 5 runes module.
 *
 * Uses object form $state({...}) which is valid for module export in Svelte 5.
 * Components access via `vault.connected`, `vault.accounts`, etc.
 */
import type { IpcClient } from './IpcClient';
import type {
  Account,
  FeeEstimate,
  NetworkSpec,
  VaultStatusResponse,
  VaultInitializeResponse,
  VaultGetBalanceResponse,
  VaultGetTransactionHistoryResponse,
  VaultGenerateMnemonicResponse,
  VaultExportSeedResponse,
  VaultValidateAddressResponse,
  VaultEstimateFeeResponse,
  VaultSimulateTransferResponse,
  TxRecord,
  TokenMetadata,
  VaultTokenBalanceResponse,
  VaultEthCallResponse,
  VaultX402PayResponse,
  VaultReplaceTransactionResponse,
  VaultCreateMultisigResponse,
  VaultMultisigPsbtResponse,
  VaultMultisigFinalizeResponse,
  VaultBroadcastTransactionResponse,
  VaultSendTokenResponse,
  VaultLedgerStatusResponse,
  VaultListPluginsResponse,
  VaultSetPluginEnabledResponse,
  AddressBookEntry,
  VaultSetAccountLabelResponse,
  VaultListLabelsResponse,
  VaultAddressBookListResponse,
  VaultAddressBookRemoveResponse,
  PendingTransactionEntry,
  VaultListPendingTransactionsResponse,
  VaultRemovePendingTransactionResponse,
  TorStatusResponse,
  FiatSettingsResponse,
  FiatPricesResponse,
} from './types';
import { IS_DEMO, VAULT_IPC_PORT } from './constants';

// ── Reactive state (object form — valid for module export in Svelte 5) ─────

export const vault = $state({
  connected: false,
  initialized: false,
  isDemo: IS_DEMO,
  vaultStatus: 'Disconnected' as string,
  networks: [] as NetworkSpec[],
  accounts: [] as Account[],
  selectedNetwork: '' as string,
  error: null as string | null,
  torEnabled: false,
  /** Opt-in fiat price display preference (`vault.get_fiat_settings`). */
  fiatEnabled: false,
  /** Cached fiat price snapshot (`vault.get_fiat_prices`), null until loaded. */
  fiatPrices: null as FiatPricesResponse | null,
  testnetOnly: true,
  authStatus: 'unauthenticated' as 'unauthenticated' | 'biometric_unlocked' | 'password_unlocked' | 'hardware_required',
  /** Per-call capability token: minted by unlock, sent as params.__capability. */
  capability: null as string | null,
  authTimeout: 30,
  authStartedAt: 0,
  theme: 'dark' as 'light' | 'dark' | 'system',
  accent: 'emerald' as AccentTheme,
  showBetaWarning: false,
  /** Encrypted account labels: account id → label (`vault.list_labels`). */
  labels: {} as Record<string, string>,
  /** Encrypted address book entries (`vault.address_book_list`). */
  addressBook: [] as AddressBookEntry[],
  /** Tracked broadcast transactions (`vault.list_pending_transactions`). */
  pendingTransactions: [] as PendingTransactionEntry[],
});

let client: IpcClient | null = $state(null);

/**
 * Record the vault error message for the root layout's single toast surface.
 * Centralizes `vault.error = ...` so every catch site is surfaced exactly once
 * (the +layout error effect is the one place that calls pushError).
 */
export function setVaultError(msg: string | unknown): void {
  const text = msg instanceof Error ? msg.message : String(msg ?? '');
  vault.error = text;
}

// Guards against concurrent connect() calls so the auto-connect $effect and a
// manual "Connect to Vault" click can't each spawn their own probe/retry
// sockets at the same time (that stacking caused the "Insufficient resources"
// flood). A single in-flight connect is shared; subsequent callers await it.
let inFlightConnect: Promise<void> | null = null;

// ── Derived values ─────────────────────────────────────────────────────────

export const accountCount = () => vault.accounts.length;
export const networkCount = () => vault.networks.length;
export const isReady = () => vault.connected && vault.initialized;

/** Look up a network spec by its ID from the vault's network list */
export function getNetworkSpec(networkId: string): NetworkSpec | undefined {
  return vault.networks.find((n: NetworkSpec) => n.id === networkId);
}

/** Display unit for a network (e.g. BTC, ETH, XMR) falls back to ID uppercase */
export function getNetworkUnit(networkId: string): string {
  const net = getNetworkSpec(networkId);
  return net?.unit ?? net?.symbol ?? networkId.toUpperCase();
}

// ── Helpers ────────────────────────────────────────────────────────────────

async function getClient(): Promise<IpcClient> {
  if (!client || !vault.connected) {
    throw new Error('Not connected to vault');
  }
  return client;
}

/**
 * F8: merge the per-call capability token into an IPC params object.
 *
 * Protected methods (get_balance, create_account, sign/send/broadcast,
 * get_transaction_history…) require `params.__capability`; when no token is
 * held the params pass through unchanged so the server can answer with the
 * typed "capability missing" error.
 */
function authed(params: Record<string, unknown> = {}): Record<string, unknown> {
  return vault.capability ? { ...params, __capability: vault.capability } : params;
}

/** Install the capability token returned by a successful unlock. */
export function setCapability(token: string | null | undefined): void {
  vault.capability = token ?? null;
}

/** Drop the capability token (lock / disconnect / auth reset). */
export function clearCapability(): void {
  vault.capability = null;
}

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
  const c = client;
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
  if (client && vault.connected) {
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
      const { MockIpcClient } = await import('./MockIpcClient');
      IpcClientClass = MockIpcClient as unknown as new () => IpcClient;
    } else {
      const { IpcClient: RealIpcClient } = await import('./IpcClient');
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
        client = new IpcClientClass();
        await client.connect(ipcPort, ipcAuthToken);
        lastError = undefined;
        break;
      } catch (e) {
        lastError = e;
        client = null;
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

export async function createAccount(network: string, index: number): Promise<Account> {
  const c = await getClient();
  vault.error = null;
  try {
    const result = await c.call('vault.create_account', authed({ network, index })) as Account;
    vault.accounts = [...vault.accounts, result];
    return result;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

/**
 * Add an address-only (watch-only) account. Validated per network by the vault;
 * the account can show balances and history but can never send or sign.
 */
export async function addWatchOnlyAccount(params: {
  network: string;
  address: string;
  label?: string;
}): Promise<Account> {
  const c = await getClient();
  vault.error = null;
  try {
    const payload: Record<string, unknown> = {
      network: params.network,
      address: params.address,
    };
    if (params.label && params.label.trim()) payload.label = params.label.trim();
    const result = await c.call('vault.add_watch_only_account', authed(payload)) as Account;
    vault.accounts = [...vault.accounts, result];
    return result;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

// ── Ledger hardware (L2: presence probe + EVM address import) ──────────────

/** Probe for a connected Ledger device (Open; no unlock required). */
export async function ledgerStatus(): Promise<VaultLedgerStatusResponse> {
  const c = await getClient();
  return (await c.call('vault.ledger_status', {})) as VaultLedgerStatusResponse;
}

// ── Tor SOCKS5 proxy status ────────────────────────────────────────────────

/**
 * Read honest Tor proxy status (`vault.get_tor_status`, Open — works before
 * unlock). Reports the persisted preference, whether proxy routing is wired,
 * the active SOCKS5 URL and a probed `daemon_running` + optional `last_error`.
 */
export async function getTorStatus(): Promise<TorStatusResponse> {
  const c = await getClient();
  return (await c.call('vault.get_tor_status', {})) as TorStatusResponse;
}

/**
 * Enable or disable Tor SOCKS5 routing (`vault.set_tor_enabled`, protected —
 * requires an unlocked vault; the backend answers -32002 when locked).
 * Persists the preference, reconfigures plugin HTTP clients and returns the
 * honest status snapshot. `vault.error` is set on failure for global lock
 * handling and the error is rethrown for the caller to render via errors.ts.
 */
export async function setTorEnabled(enabled: boolean): Promise<TorStatusResponse> {
  const c = await getClient();
  vault.error = null;
  try {
    const result = (await c.call('vault.set_tor_enabled', authed({ enabled }))) as TorStatusResponse;
    vault.torEnabled = result?.enabled === true;
    return result;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

// ── Opt-in fiat price display ──────────────────────────────────────────────

/**
 * Read the persisted opt-in fiat-display preference
 * (`vault.get_fiat_settings`, Open — works before unlock).
 */
export async function getFiatSettings(): Promise<FiatSettingsResponse> {
  const c = await getClient();
  const result = (await c.call('vault.get_fiat_settings', {})) as FiatSettingsResponse;
  vault.fiatEnabled = result?.enabled === true;
  return result;
}

/**
 * Enable or disable fiat price display (`vault.set_fiat_enabled`, protected —
 * requires an unlocked vault; the backend answers -32002 when locked).
 */
export async function setFiatEnabled(enabled: boolean): Promise<FiatSettingsResponse> {
  const c = await getClient();
  vault.error = null;
  try {
    const result = (await c.call(
      'vault.set_fiat_enabled',
      authed({ enabled }),
    )) as FiatSettingsResponse;
    vault.fiatEnabled = result?.enabled === true;
    if (!vault.fiatEnabled) vault.fiatPrices = null;
    return result;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

/**
 * Read cached fiat prices (`vault.get_fiat_prices`, Open — no unlock needed).
 * The backend fetches on demand only when fiat display is enabled and the
 * 5-minute cache is stale (or `force` is true). Errors are non-fatal and
 * return the stale/empty snapshot; the result is mirrored on `vault.fiatPrices`.
 */
export async function getFiatPrices(force = false): Promise<FiatPricesResponse> {
  const c = await getClient();
  const result = (await c.call(
    'vault.get_fiat_prices',
    force ? { force: true } : {},
  )) as FiatPricesResponse;
  vault.fiatEnabled = result?.enabled === true;
  vault.fiatPrices = result ?? null;
  return result;
}

/** List loaded plugins and persisted external disable flags (Open). */
export async function listPlugins(): Promise<VaultListPluginsResponse> {
  const c = await getClient();
  return (await c.call('vault.list_plugins', {})) as VaultListPluginsResponse;
}

/**
 * Enable or disable an external plugin (`vault.set_plugin_enabled`,
 * protected — needs an unlocked vault). Persists to disabled.txt and returns
 * `effective: "next_start"`; loaded plugins stay registered until restart.
 */
export async function setPluginEnabled(
  id: string,
  enabled: boolean,
): Promise<VaultSetPluginEnabledResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.set_plugin_enabled', authed({ id, enabled }))) as VaultSetPluginEnabledResponse;
}

/**
 * Import a Ledger EVM address as a read-only (L2) account. No key material is
 * stored: balances and history work, signing is rejected by the backend.
 */
export async function ledgerImportEvmAccount(params: {
  path?: string;
  display?: boolean;
  label?: string;
  network?: string;
}): Promise<Account> {
  const c = await getClient();
  vault.error = null;
  try {
    const payload: Record<string, unknown> = {};
    if (params.network && params.network.trim()) payload.network = params.network.trim();
    if (params.path && params.path.trim()) payload.path = params.path.trim();
    if (typeof params.display === 'boolean') payload.display = params.display;
    if (params.label && params.label.trim()) payload.label = params.label.trim();
    const result = (await c.call('vault.ledger_import_evm_account', authed(payload))) as Account;
    vault.accounts = [...vault.accounts, result];
    return result;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

/**
 * Export the recovery phrase and 64-byte seed hex. Requires an unlocked vault —
 * the backend answers -32002 when locked. Never cache the result.
 */
export async function exportSeed(): Promise<VaultExportSeedResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.export_seed', authed({}))) as VaultExportSeedResponse;
}

/** Single-flight guard: coalesces concurrent refreshBalances calls so rapid
 *  triggers (e.g. create-account then refresh) don't fire parallel RPC storms. */
let refreshInFlight: Promise<void> | null = null;

/** Stable merge key for an account across concurrent list mutations. */
function accountRefreshKey(account: Pick<Account, 'id' | 'network' | 'address'>): string {
  const id = typeof account.id === 'string' && account.id ? account.id : '';
  return id || `${account.network}:${account.address}`;
}

type RefreshOutcome =
  | { ok: true; balance: Account['balance'] }
  | { ok: false; error: string };

/**
 * Apply refresh outcomes onto the CURRENT account list without replacing it:
 * order and active-sender identity stay stable, and any account added while
 * the RPCs were in flight is preserved. Accounts removed meanwhile stay gone.
 */
function mergeRefreshOutcomes(
  current: Account[],
  outcomes: Map<string, RefreshOutcome>,
): Account[] {
  return current.map((account) => {
    const outcome = outcomes.get(accountRefreshKey(account));
    if (!outcome) return account;
    if (outcome.ok) {
      return { ...account, balance: outcome.balance, balanceError: undefined };
    }
    // Preserve the existing balance but surface the read error.
    return { ...account, balanceError: outcome.error };
  });
}

export async function refreshBalances(): Promise<void> {
  // Coalesce: if a refresh is already running, await it instead of duplicating.
  if (refreshInFlight) return refreshInFlight;

  const run = (async () => {
    const c = await getClient();
    vault.error = null;
    try {
      const snapshot = vault.accounts.map((acct: Account) => ({
        id: acct.id,
        network: acct.network,
        address: acct.address,
      }));
      const results = await Promise.allSettled(
        snapshot.map(async (acct) => {
          const key = accountRefreshKey(acct);
          try {
            const result = (await c.call('vault.get_balance', authed({
              network: acct.network,
              address: acct.address,
            }))) as VaultGetBalanceResponse;
            // Backend returns the Balance object directly ({confirmed, unconfirmed, unit}).
            return { key, outcome: { ok: true, balance: result } as RefreshOutcome };
          } catch (err) {
            // Preserve existing balance but mark the error
            return {
              key,
              outcome: {
                ok: false,
                error: err instanceof Error ? err.message : String(err),
              } as RefreshOutcome,
            };
          }
        }),
      );
      const outcomes = new Map<string, RefreshOutcome>();
      const errors: string[] = [];
      for (const result of results) {
        if (result.status === 'fulfilled') {
          outcomes.set(result.value.key, result.value.outcome);
          if (!result.value.outcome.ok) errors.push(result.value.outcome.error);
        } else {
          errors.push(result.reason?.message ?? String(result.reason));
        }
      }
      vault.accounts = mergeRefreshOutcomes(vault.accounts, outcomes);
      if (errors.length > 0) {
        console.warn('[refreshBalances] Some networks failed:', errors.join('; '));
      }
    } catch (e) {
      setVaultError(e);
    }
  })();

  refreshInFlight = run;
  try {
    await run;
  } finally {
    refreshInFlight = null;
  }
}

/// Refresh balances for a single network only.
/// Used by the "Refresh" button when a specific network is selected.
export async function refreshNetworkBalance(network: string): Promise<void> {
  const c = await getClient();
  vault.error = null;
  try {
    const snapshot = vault.accounts
      .filter((a: Account) => a.network === network)
      .map((acct: Account) => ({ id: acct.id, network: acct.network, address: acct.address }));
    const results = await Promise.allSettled(
      snapshot.map(async (acct) => {
        const key = accountRefreshKey(acct);
        try {
          const result = (await c.call('vault.get_balance', authed({
            network: acct.network,
            address: acct.address,
          }))) as VaultGetBalanceResponse;
          return { key, outcome: { ok: true, balance: result } as RefreshOutcome };
        } catch (err) {
          return {
            key,
            outcome: {
              ok: false,
              error: err instanceof Error ? err.message : String(err),
            } as RefreshOutcome,
          };
        }
      }),
    );
    const outcomes = new Map<string, RefreshOutcome>();
    for (const result of results) {
      if (result.status === 'fulfilled') outcomes.set(result.value.key, result.value.outcome);
    }
    vault.accounts = mergeRefreshOutcomes(vault.accounts, outcomes);
  } catch (e) {
    setVaultError(e);
  }
}

/** Fetch transaction history for a specific account. */
export async function getTransactionHistory(
  address: string,
  network: string,
  limit: number = 50,
): Promise<TxRecord[]> {
  const c = await getClient();
  try {
    const result = (await c.call('vault.get_transaction_history', authed({
      address,
      network,
      limit,
    }))) as VaultGetTransactionHistoryResponse;
    const raw = result.transactions ?? [];
    const unit = getNetworkUnit(network);
    return raw.map((tx) => ({
      ...tx,
      direction: (tx.from?.toLowerCase() === address.toLowerCase()
        ? 'sent'
        : 'received') as 'sent' | 'received',
      unit: tx.unit ?? unit,
    }));
  } catch (e) {
    setVaultError(e);
    return [];
  }
}

/// Clear all accounts for a given network and re-fetch fresh.
/// Used after creating a new account to ensure it shows up immediately.
export async function refreshAccounts(network?: string): Promise<void> {
  const c = await getClient();
  try {
    const result = (await c.call('vault.status', authed({}))) as VaultStatusResponse;
    if (network) {
      // Refresh only accounts for this network
      const networkAccounts = (result.accounts ?? []).filter((a: Account) => a.network === network);
      const otherAccounts = vault.accounts.filter((a: Account) => a.network !== network);
      vault.accounts = [...otherAccounts, ...networkAccounts];
    } else {
      vault.accounts = result.accounts ?? [];
    }
    vault.networks = result.networks ?? [];
  } catch (e) {
    setVaultError(e);
  }
}

export function disconnect(): void {
  client?.disconnect();
  client = null;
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

// ── Transaction pipeline actions ───────────────────────────────────────────

export async function validateAddress(address: string, network: string): Promise<boolean> {
  const c = await getClient();
  vault.error = null;
  const result = (await c.call('vault.validate_address', authed({ address, network }))) as VaultValidateAddressResponse;
  return result.valid;
}

export async function estimateFee(
  network: string,
  recipient: string,
  amount: string,
): Promise<FeeEstimate[]> {
  const c = await getClient();
  vault.error = null;
  // Backend shape: `{ fast, medium, slow, unit }` (wallet_plugin::FeeEstimate).
  const result = (await c.call('vault.estimate_fee', authed({ network, recipient, amount }))) as VaultEstimateFeeResponse;
  const levels: ReadonlyArray<{ level: FeeEstimate['level']; fee: unknown }> = [
    { level: 'fast', fee: result.fast },
    { level: 'medium', fee: result.medium },
    { level: 'slow', fee: result.slow },
  ];
  return levels
    .filter((entry): entry is { level: FeeEstimate['level']; fee: string | number } =>
      typeof entry.fee === 'string' || typeof entry.fee === 'number',
    )
    .map((entry) => ({ level: entry.level, fee: entry.fee }));
}

export async function signTransaction(params: {
  from: string;
  to: string;
  amount: string;
  network: string;
  feeLevel: string;
}): Promise<unknown> {
  const c = await getClient();
  vault.error = null;
  return await c.call('vault.sign_transaction', authed({ ...params }));
}

/**
 * Build, sign, finalise and broadcast a payment in one call.
 *
 * `amount` must be an integer string in the chain's base unit — convert with
 * `toBaseUnits()` at the call site. This is the product send path; the old
 * sign/broadcast pair could never succeed because nothing produced a tx_hex.
 */
export async function sendTransaction(params: {
  from: string;
  to: string;
  amount: string;
  network: string;
  feeLevel: 'fast' | 'medium' | 'slow';
  accountIndex?: number;
}): Promise<{ txid: string; raw_tx_hex: string; network: string }> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.send_transaction', authed({
    from: params.from,
    to: params.to,
    amount: params.amount,
    network: params.network,
    fee_level: params.feeLevel,
    account_index: params.accountIndex ?? 0,
  }))) as { txid: string; raw_tx_hex: string; network: string };
}

/**
 * Broadcast a finalized raw transaction (`vault.broadcast_transaction`).
 *
 * The backend requires the network alongside the signed transaction bytes and
 * accepts `signed_tx_hex` (or `signed_tx`). Protected: needs an unlocked vault.
 */
export async function broadcastTransaction(params: {
  network: string;
  tx_hex: string;
}): Promise<VaultBroadcastTransactionResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.broadcast_transaction', authed({
    network: params.network,
    signed_tx_hex: params.tx_hex.trim(),
  }))) as VaultBroadcastTransactionResponse;
}

// ── ERC-20 tokens + read-only contract calls ───────────────────────────────

/** Read token metadata (name/symbol/decimals) from a contract (Open). */
export async function tokenMetadata(network: string, token: string): Promise<TokenMetadata> {
  const c = await getClient();
  return (await c.call('vault.token_metadata', { network, token: token.trim() })) as TokenMetadata;
}

/** Raw base-unit token balance for an owner address (protected, mirrors get_balance). */
export async function tokenBalance(
  network: string,
  token: string,
  owner: string,
): Promise<string> {
  const c = await getClient();
  const result = (await c.call('vault.token_balance', authed({
    network,
    token: token.trim(),
    owner: owner.trim(),
  }))) as VaultTokenBalanceResponse;
  return result.balance;
}

/** Read-only contract call: returns the raw hex result (Open). */
export async function ethCall(network: string, to: string, data?: string): Promise<string> {
  const c = await getClient();
  const params: Record<string, unknown> = { network, to: to.trim() };
  if (data && data.trim()) params.data = data.trim();
  const result = (await c.call('vault.eth_call', params)) as VaultEthCallResponse;
  return result.result;
}

/**
 * Build, sign, finalise and broadcast an ERC-20 `transfer(address,uint256)`.
 *
 * `amount` must be an integer string in the token's raw units — convert with
 * `toBaseUnits()` using the token's decimals. Mirrors `sendTransaction`.
 */
export async function sendToken(params: {
  network: string;
  token: string;
  from: string;
  to: string;
  amount: string;
  accountIndex?: number;
}): Promise<VaultSendTokenResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.send_token', authed({
    network: params.network,
    token: params.token.trim(),
    from: params.from,
    to: params.to.trim(),
    amount: params.amount,
    account_index: params.accountIndex ?? 0,
  }))) as VaultSendTokenResponse;
}

// ── x402 payments + RBF fee bump ──────────────────────────────────────────

/**
 * Pay an HTTP 402 (x402) resource with the vault's EVM key.
 *
 * Always approval-gated: the call blocks until the user approves or denies
 * the payment in the vault approval prompt, so denial arrives as a rejected
 * promise (engine error, e.g. "User denied: …") and nothing is signed.
 * A response that never challenges (not 402) resolves with paid: false.
 */
export async function x402Pay(params: {
  url: string;
  method?: 'GET' | 'POST';
  body?: string;
  headers?: Record<string, string>;
  network?: 'base-sepolia' | 'base';
}): Promise<VaultX402PayResponse> {
  const c = await getClient();
  vault.error = null;
  const payload: Record<string, unknown> = {
    url: params.url.trim(),
    method: params.method ?? 'GET',
  };
  if (params.body) payload.body = params.body;
  if (params.headers && Object.keys(params.headers).length > 0) payload.headers = params.headers;
  if (params.network) payload.network = params.network;
  return (await c.call('vault.x402_pay', authed(payload))) as VaultX402PayResponse;
}

/**
 * Rebuild and re-sign an unconfirmed RBF-signalling transaction at a higher
 * fee (vault.replace_transaction).
 *
 * `broadcast` is opt-in: true relays the replacement immediately and returns
 * its txid; false/omitted returns the signed replacement hex only.
 */
export async function replaceTransaction(params: {
  network: string;
  tx_hex: string;
  fee_rate?: number;
  account_index?: number;
  broadcast?: boolean;
}): Promise<VaultReplaceTransactionResponse> {
  const c = await getClient();
  vault.error = null;
  const payload: Record<string, unknown> = {
    network: params.network,
    tx_hex: params.tx_hex.trim(),
  };
  if (typeof params.fee_rate === 'number' && Number.isFinite(params.fee_rate)) {
    payload.fee_rate = params.fee_rate;
  }
  if (typeof params.account_index === 'number') payload.account_index = params.account_index;
  if (typeof params.broadcast === 'boolean') payload.broadcast = params.broadcast;
  return (await c.call('vault.replace_transaction', authed(payload))) as VaultReplaceTransactionResponse;
}

// ── Bitcoin multisig (P2WSH) ──────────────────────────────────────────────

/**
 * Create an m-of-n P2WSH multisig descriptor. The vault canonicalizes the
 * compressed public keys (BIP-67), derives the witness script and address,
 * and stores it as a watch-only account carrying `multisig` metadata.
 */
export async function createMultisig(params: {
  network: string;
  m: number;
  pubkeys: string[];
  label?: string;
}): Promise<VaultCreateMultisigResponse> {
  const c = await getClient();
  vault.error = null;
  try {
    const payload: Record<string, unknown> = {
      network: params.network,
      m: params.m,
      pubkeys: params.pubkeys,
    };
    if (params.label && params.label.trim()) payload.label = params.label.trim();
    const result = (await c.call('vault.create_multisig', authed(payload))) as VaultCreateMultisigResponse;
    const account = result.account;
    if (account) {
      const exists = vault.accounts.some(
        (a: Account) => a.network === account.network && a.address === account.address,
      );
      if (!exists) vault.accounts = [...vault.accounts, account];
    }
    return result;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

/**
 * Build an unsigned spend PSBT for a stored multisig account. `amount` and
 * `fee` are integer satoshi strings.
 */
export async function buildMultisigSpend(params: {
  network: string;
  multisig_address: string;
  to: string;
  amount: string;
  fee: string;
}): Promise<VaultMultisigPsbtResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.build_multisig_spend', authed({
    network: params.network,
    multisig_address: params.multisig_address.trim(),
    to: params.to.trim(),
    amount: params.amount.trim(),
    fee: params.fee.trim(),
  }))) as VaultMultisigPsbtResponse;
}

/**
 * Partially sign a multisig PSBT with the key derived at `account_index`
 * (default 0). Repeat on each cosigner device with the same PSBT, then
 * finalize once enough signatures are present.
 */
export async function signMultisigPsbt(params: {
  network: string;
  psbt_hex: string;
  account_index?: number;
}): Promise<VaultMultisigPsbtResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.sign_multisig_psbt', authed({
    network: params.network,
    psbt_hex: params.psbt_hex.trim(),
    account_index: params.account_index ?? 0,
  }))) as VaultMultisigPsbtResponse;
}

/** Finalize a sufficiently signed multisig PSBT into raw transaction hex. */
export async function finalizeMultisigPsbt(params: {
  network: string;
  psbt_hex: string;
}): Promise<VaultMultisigFinalizeResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.finalize_multisig_psbt', {
    network: params.network,
    psbt_hex: params.psbt_hex.trim(),
  })) as VaultMultisigFinalizeResponse;
}

// ── Simulation ────────────────────────────────────────────────────────────

export interface BetaGateResponse {
  mainnet_acknowledged: boolean;
  notice: string;
}

/** Read the persisted beta-gate state (Open: works before unlock). */
export async function getBetaGate(): Promise<BetaGateResponse> {
  const c = await getClient();
  return (await c.call('vault.get_beta_gate', {})) as BetaGateResponse;
}

/** Persist the beta-warning acknowledgement (protected: needs unlock + capability). */
export async function setBetaGate(acknowledged: boolean): Promise<BetaGateResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.set_beta_gate', authed({ acknowledged }))) as BetaGateResponse;
}

export async function simulateTransfer(
  network: string,
  from: string,
  to: string,
  value: string,
): Promise<VaultSimulateTransferResponse> {
  vault.error = null;
  try {
    // Tauri invoke path (desktop)
    if (!IS_DEMO) {
      const { invoke } = await import('@tauri-apps/api/core');
      const result = await invoke('simulate_transfer', { network, from, to, value }) as VaultSimulateTransferResponse;
      return result;
    }
    // Demo mock path
    await new Promise(r => setTimeout(r, 500));
    return {
      success: true,
      gasUsed: 21000,
      gasEstimate: '21000',
      returnData: '0x',
      revertReason: null,
    };
  } catch (e) {
    setVaultError(e);
    return {
      success: false,
      gasUsed: 0,
      gasEstimate: '0',
      returnData: '',
      revertReason: vault.error,
    };
  }
}

// ── Encrypted account labels + address book (vault-store) ──────────────────

/**
 * Legacy client-side label map (`{address: label}`). One-time migrated into the
 * encrypted store's `labels` section (keyed by account id) after unlock.
 */
export const LEGACY_LABELS_KEY = 'foss_wallet_labels';

function sortAddressBook(entries: AddressBookEntry[]): AddressBookEntry[] {
  return [...entries].sort((a, b) => {
    const an = a.name.toLowerCase();
    const bn = b.name.toLowerCase();
    if (an !== bn) return an < bn ? -1 : 1;
    if (a.name !== b.name) return a.name < b.name ? -1 : 1;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
}

function readLegacyLabels(): Record<string, string> {
  if (typeof localStorage === 'undefined') return {};
  try {
    const parsed = JSON.parse(localStorage.getItem(LEGACY_LABELS_KEY) ?? '{}');
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out: Record<string, string> = {};
    for (const [address, label] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof label === 'string' && label.trim()) out[address] = label;
    }
    return out;
  } catch {
    return {};
  }
}

function clearLegacyLabels(): void {
  try {
    if (typeof localStorage !== 'undefined') localStorage.removeItem(LEGACY_LABELS_KEY);
  } catch { /* storage unavailable */ }
}

/** List the encrypted label map (`vault.list_labels`, protected). */
export async function listLabels(): Promise<Record<string, string>> {
  const c = await getClient();
  const result = (await c.call('vault.list_labels', authed({}))) as VaultListLabelsResponse;
  vault.labels = result?.labels ?? {};
  return vault.labels;
}

/** Best-effort label refresh: keep the current map when the call fails. */
export async function refreshLabels(): Promise<Record<string, string>> {
  try {
    return await listLabels();
  } catch {
    return vault.labels ?? {};
  }
}

/**
 * Persist an account label (`vault.set_account_label`, protected).
 * The label is trimmed; an empty label clears the entry. Returns the trimmed
 * label echoed by the backend and updates the in-memory map.
 */
export async function setAccountLabel(
  accountId: string,
  label: string,
): Promise<VaultSetAccountLabelResponse> {
  const c = await getClient();
  vault.error = null;
  try {
    const result = (await c.call(
      'vault.set_account_label',
      authed({ account_id: accountId, label }),
    )) as VaultSetAccountLabelResponse;
    const id = result?.account_id ?? accountId;
    const value = typeof result?.label === 'string' ? result.label : label.trim();
    const next = { ...(vault.labels ?? {}) };
    if (value) next[id] = value;
    else delete next[id];
    vault.labels = next;
    return { account_id: id, label: value };
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

/**
 * One-time migration of legacy localStorage labels into the encrypted store.
 * Legacy entries are keyed by address; the store is keyed by account id, so
 * each entry is matched to a vault account.
 *
 * Requires an unlocked vault (`vault.list_labels` / `vault.set_account_label`
 * are protected). The legacy key is removed ONLY when every eligible label
 * was written successfully and at least one was migrated; a locked vault or a
 * failed write leaves the legacy data intact for a later attempt.
 */
export async function migrateLegacyLabels(): Promise<number> {
  const legacy = readLegacyLabels();
  const addresses = Object.keys(legacy);
  if (addresses.length === 0) return 0;
  const c = client;
  if (!c || !vault.connected || !vault.capability) return 0;

  let migrated = 0;
  let failed = 0;
  for (const address of addresses) {
    const label = (legacy[address] ?? '').trim();
    if (!label) continue;
    const account = vault.accounts.find(
      (acct: Account) =>
        acct.address === address || acct.address.toLowerCase() === address.toLowerCase(),
    );
    if (!account) continue;
    try {
      await c.call('vault.set_account_label', authed({ account_id: account.id, label }));
      migrated += 1;
    } catch {
      failed += 1;
    }
  }
  if (migrated > 0) {
    try {
      const result = (await c.call('vault.list_labels', authed({}))) as VaultListLabelsResponse;
      vault.labels = result?.labels ?? vault.labels;
    } catch { /* keep existing map */ }
  }
  if (migrated > 0 && failed === 0) {
    clearLegacyLabels();
  }
  return migrated;
}

/** List encrypted address-book entries (`vault.address_book_list`, protected). */
export async function addressBookList(): Promise<AddressBookEntry[]> {
  const c = await getClient();
  const result = (await c.call('vault.address_book_list', authed({}))) as VaultAddressBookListResponse;
  vault.addressBook = Array.isArray(result?.entries) ? result.entries : [];
  return vault.addressBook;
}

/** Best-effort address-book refresh: keep current entries on failure. */
export async function refreshAddressBook(): Promise<AddressBookEntry[]> {
  try {
    return await addressBookList();
  } catch {
    return vault.addressBook ?? [];
  }
}

/**
 * Add or rename an address-book recipient (`vault.address_book_add`,
 * protected). The backend validates network/address and dedupes on
 * (network, address), returning the stored entry.
 */
export async function addressBookAdd(params: {
  network: string;
  address: string;
  name: string;
}): Promise<AddressBookEntry> {
  const c = await getClient();
  vault.error = null;
  try {
    const entry = (await c.call(
      'vault.address_book_add',
      authed({
        network: params.network,
        address: params.address.trim(),
        name: params.name.trim(),
      }),
    )) as AddressBookEntry;
    const rest = (vault.addressBook ?? []).filter((item) => item.id !== entry.id);
    vault.addressBook = sortAddressBook([...rest, entry]);
    return entry;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

/** Remove an address-book entry (`vault.address_book_remove`, protected). */
export async function addressBookRemove(id: string): Promise<VaultAddressBookRemoveResponse> {
  const c = await getClient();
  vault.error = null;
  try {
    const result = (await c.call(
      'vault.address_book_remove',
      authed({ id }),
    )) as VaultAddressBookRemoveResponse;
    vault.addressBook = (vault.addressBook ?? []).filter((item) => item.id !== id);
    return result;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

/**
 * List and reconcile tracked pending transactions
 * (`vault.list_pending_transactions`, protected — requires an unlocked vault).
 * The backend reconciles every `pending` row against plugin history before
 * responding, persists status/last_checked and prunes entries past the 7-day
 * TTL. A `-32002` failure sets `vault.error` so the global session lock
 * handling runs, and is rethrown for the caller to render via errors.ts.
 */
export async function listPendingTransactions(): Promise<PendingTransactionEntry[]> {
  const c = await getClient();
  vault.error = null;
  try {
    const result = (await c.call(
      'vault.list_pending_transactions',
      authed({}),
    )) as VaultListPendingTransactionsResponse;
    vault.pendingTransactions = Array.isArray(result?.entries) ? result.entries : [];
    return vault.pendingTransactions;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

/** Best-effort pending refresh: keep the current list when the call fails. */
export async function refreshPendingTransactions(): Promise<PendingTransactionEntry[]> {
  try {
    return await listPendingTransactions();
  } catch {
    return vault.pendingTransactions ?? [];
  }
}

/** Dismiss a tracked pending transaction (`vault.remove_pending_transaction`, protected). */
export async function removePendingTransaction(
  txid: string,
): Promise<VaultRemovePendingTransactionResponse> {
  const c = await getClient();
  vault.error = null;
  try {
    const result = (await c.call(
      'vault.remove_pending_transaction',
      authed({ txid }),
    )) as VaultRemovePendingTransactionResponse;
    vault.pendingTransactions = (vault.pendingTransactions ?? []).filter(
      (entry) => entry.txid !== txid,
    );
    return result;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}