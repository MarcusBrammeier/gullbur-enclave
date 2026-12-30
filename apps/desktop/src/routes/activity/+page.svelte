<script lang="ts">
  /**
   * Activity route (P2a) — cross-account transaction history.
   *
   * Loads `get_transaction_history` per account (all networks) on mount and on
   * refresh. Per-account failures are captured so one failing network never
   * blocks the rest; the list renders a warning banner per failed network with
   * retry. Row clicks open the TxInspector in the AppShell Inspector drawer;
   * "Speed up" opens it with the contextual RBF panel expanded.
   */
  import { onDestroy, onMount } from 'svelte';
  import ActivityList from '$lib/activity/ActivityList.svelte';
  import {
    loadActivityHistory,
    mergeActivityHistories,
    type ActivityEntry,
    type ActivityItem,
    type HistoryFailure,
  } from '$lib/activity/activityModel';
  import {
    activityInspector,
    closeTxInspector,
    openTxInspector,
  } from '$lib/activity/inspectorState.svelte';
  import {
    connect,
    getTransactionHistory,
    listPendingTransactions,
    removePendingTransaction,
    vault,
  } from '$lib/vault.svelte';
  import { describeIpcError, describeIpcErrorMessage } from '$lib/errors';
  import { isTypingTarget } from '$lib/shortcuts';
  import type { Account, PendingTransactionEntry, TxRecord } from '$lib/types';

  const HISTORY_LIMIT = 50;
  const CONNECT_ERROR_TEXT =
    'We couldn’t reach the vault. Check that the app is running, then try again.';

  let loading = $state(true);
  let busy = $state(false);
  let connectError = $state<string | null>(null);
  let entries = $state<ActivityEntry[]>([]);
  let failures = $state<HistoryFailure[]>([]);
  let pending = $state<PendingTransactionEntry[]>([]);
  let pendingError = $state<string | null>(null);
  let pendingBusyTxid = $state<string | null>(null);
  let pendingCleared = $state(false);

  let items = $derived(mergeActivityHistories(entries, vault.networks));

  /**
   * The store helper (`getTransactionHistory`) swallows errors and returns []
   * after setting `vault.error`; detect a new error so the activity loader can
   * treat it as a per-account failure and surface the network banner.
   */
  async function fetchAccount(account: Account): Promise<TxRecord[]> {
    const errorBefore = vault.error;
    const transactions = await getTransactionHistory(account.address, account.network, HISTORY_LIMIT);
    if (vault.error && vault.error !== errorBefore) {
      throw new Error(vault.error);
    }
    return transactions;
  }

  /**
   * Reconcile tracked pending transactions. Non-fatal: history rows stay
   * visible when this fails, and the mapped copy renders in its own callout.
   * A -32002 failure still runs the global lock handling inside the wrapper.
   */
  async function loadPending(): Promise<void> {
    try {
      const listed = await listPendingTransactions();
      pending = Array.isArray(listed) ? listed : [];
      pendingError = null;
      if (pending.length > 0) pendingCleared = false;
    } catch (e) {
      pendingError = describeIpcError(e, { action: 'general' }).message;
    }
  }

  async function loadAll(): Promise<void> {
    const accounts = [...vault.accounts];
    const result = await loadActivityHistory(accounts, fetchAccount);
    entries = result.entries;
    failures = result.failures;
    await loadPending();
  }

  onMount(() => {
    let cancelled = false;
    void (async () => {
      loading = true;
      connectError = null;
      try {
        if (!vault.connected) await connect();
        if (cancelled) return;
        if (!vault.connected) {
          connectError = CONNECT_ERROR_TEXT;
          loading = false;
          return;
        }
        await loadAll();
        if (cancelled) return;
      } catch (e) {
        if (cancelled) return;
        connectError = describeIpcErrorMessage(e, { action: 'general' });
      } finally {
        if (!cancelled) loading = false;
      }
    })();
    return () => {
      cancelled = true;
    };
  });

  async function handleRefresh(): Promise<void> {
    if (busy) return;
    busy = true;
    connectError = null;
    try {
      if (!vault.connected) await connect();
      if (vault.connected) {
        await loadAll();
      } else {
        connectError = CONNECT_ERROR_TEXT;
      }
    } catch (e) {
      connectError = describeIpcErrorMessage(e, { action: 'general' });
    } finally {
      busy = false;
    }
  }

  async function handleRetry(network: string): Promise<void> {
    if (busy) return;
    busy = true;
    try {
      const accounts = vault.accounts.filter((account) => account.network === network);
      if (accounts.length === 0) {
        await loadAll();
        return;
      }
      const result = await loadActivityHistory(accounts, fetchAccount);
      const retriedIds = new Set(accounts.map((account) => account.id));
      entries = [
        ...entries.filter((entry) => !retriedIds.has(entry.account.id)),
        ...result.entries,
      ];
      failures = [
        ...failures.filter((failure) => failure.network !== network),
        ...result.failures,
      ];
    } finally {
      busy = false;
    }
  }

  function handleSelect(item: ActivityItem): void {
    openTxInspector(item);
  }

  function handleSpeedUp(item: ActivityItem): void {
    openTxInspector(item, { speedUp: true });
  }

  function handlePendingOpen(_entry: PendingTransactionEntry, match: ActivityItem): void {
    openTxInspector(match);
  }

  async function handleDismissPending(entry: PendingTransactionEntry): Promise<void> {
    if (pendingBusyTxid) return;
    pendingBusyTxid = entry.txid;
    pendingError = null;
    try {
      await removePendingTransaction(entry.txid);
      pending = pending.filter((item) => item.txid !== entry.txid);
      if (pending.length === 0) pendingCleared = true;
    } catch (e) {
      pendingError = describeIpcError(e, { action: 'general' }).message;
    } finally {
      pendingBusyTxid = null;
    }
  }

  function onWindowKeydown(event: KeyboardEvent): void {
    if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
    if (event.key.toLowerCase() !== 'r') return;
    if (isTypingTarget(event.target)) return;
    event.preventDefault();
    void handleRefresh();
  }

  onDestroy(() => {
    if (activityInspector.item) closeTxInspector();
  });
</script>

<svelte:window onkeydown={onWindowKeydown} />

<ActivityList
  {items}
  networks={vault.networks}
  {loading}
  {failures}
  {busy}
  error={connectError}
  {pending}
  {pendingError}
  {pendingBusyTxid}
  {pendingCleared}
  onrefresh={handleRefresh}
  onretry={handleRetry}
  onselect={handleSelect}
  onspeedup={handleSpeedUp}
  onpendingopen={handlePendingOpen}
  ondismiss={handleDismissPending}
/>
