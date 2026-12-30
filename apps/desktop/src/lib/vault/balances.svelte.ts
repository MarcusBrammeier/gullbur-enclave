/**
 * Vault balance and history refresh actions.
 *
 * Coalesces concurrent balance refreshes and merges outcomes onto the current
 * account list. Re-exported through `../vault.svelte.ts`.
 */
import type {
  Account,
  TxRecord,
  VaultGetBalanceResponse,
  VaultGetTransactionHistoryResponse,
  VaultStatusResponse,
} from '../types';
import { authed, getClient, getNetworkUnit, setVaultError, vault } from './state.svelte';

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
