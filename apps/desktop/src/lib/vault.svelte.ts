/**
 * Vault state store — Svelte 5 runes module.
 *
 * Uses object form $state({...}) which is valid for module export in Svelte 5.
 * Components access via `vault.connected`, `vault.accounts`, etc.
 *
 * The implementation is split across `./vault/*.svelte.ts`:
 * - `state`: the shared `vault` $state singleton, client handle, derived helpers.
 * - `session`: connect/disconnect, initialize, theme, security-lock listener.
 * - `balances`: balance/history refresh.
 * - `accounts`: account CRUD, labels, address book, pending transactions.
 * - `actions`: transaction pipeline, tokens, x402, multisig, simulation, settings.
 *
 * Everything is re-exported here so existing import sites stay unchanged.
 */
export {
  vault,
  setVaultError,
  setCapability,
  clearCapability,
  accountCount,
  networkCount,
  isReady,
  getNetworkSpec,
  getNetworkUnit,
} from './vault/state.svelte';
export type { AccentTheme } from './vault/state.svelte';
export * from './vault/session.svelte';
export * from './vault/balances.svelte';
export * from './vault/accounts.svelte';
export * from './vault/actions.svelte';
