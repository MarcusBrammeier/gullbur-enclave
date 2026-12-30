/**
 * Vault reactive state store — Svelte 5 runes module.
 *
 * Holds the single shared `vault` $state object, the WebSocket `client`
 * handle, capability-token helpers, and derived network/account accessors.
 * Re-exported through `../vault.svelte.ts` so existing imports are unchanged.
 */
import type { IpcClient } from '../IpcClient';
import type {
  Account,
  NetworkSpec,
  AddressBookEntry,
  PendingTransactionEntry,
  FiatPricesResponse,
} from '../types';
import { IS_DEMO } from '../constants';

export type AccentTheme = 'emerald' | 'violet' | 'amber' | 'cyan' | 'rose';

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

/** Current client instance (reactive read). */
export function getClientState(): IpcClient | null {
  return client;
}

/** Replace the active client instance (connect/disconnect). */
export function setClientState(next: IpcClient | null): void {
  client = next;
}

/**
 * Record the vault error message for the root layout's single toast surface.
 * Centralizes `vault.error = ...` so every catch site is surfaced exactly once
 * (the +layout error effect is the one place that calls pushError).
 */
export function setVaultError(msg: string | unknown): void {
  const text = msg instanceof Error ? msg.message : String(msg ?? '');
  vault.error = text;
}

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

export async function getClient(): Promise<IpcClient> {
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
export function authed(params: Record<string, unknown> = {}): Record<string, unknown> {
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
