/**
 * Vault account actions: create/watch-only/hardware accounts, seed export,
 * encrypted labels, address book, and pending-transaction tracking.
 *
 * Re-exported through `../vault.svelte.ts`.
 */
import type {
  Account,
  AddressBookEntry,
  PendingTransactionEntry,
  VaultAddressBookListResponse,
  VaultAddressBookRemoveResponse,
  VaultExportSeedResponse,
  VaultLedgerStatusResponse,
  VaultListLabelsResponse,
  VaultListPendingTransactionsResponse,
  VaultRemovePendingTransactionResponse,
  VaultSetAccountLabelResponse,
} from '../types';
import {
  authed,
  getClient,
  getClientState,
  setVaultError,
  vault,
} from './state.svelte';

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
  const c = getClientState();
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