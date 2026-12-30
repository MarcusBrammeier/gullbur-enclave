<script lang="ts">
  /**
   * Activity list (P2a) — filter bar, date-grouped transaction rows, skeleton
   * and empty states, and non-blocking per-network history error banners.
   *
   * Pure filtering/grouping lives in activityModel.ts; this component owns the
   * local filter selection and delegates row click / Speed up actions to the
   * route, which opens the AppShell TxInspector.
   */
  import { goto } from '$app/navigation';
  import Badge from '$lib/ui/Badge.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import CopyButton from '$lib/ui/CopyButton.svelte';
  import EmptyState from '$lib/ui/EmptyState.svelte';
  import Icon from '$lib/ui/Icon.svelte';
  import type { IconName } from '$lib/ui/icons';
  import Segmented from '$lib/ui/Segmented.svelte';
  import Select from '$lib/ui/Select.svelte';
  import Skeleton from '$lib/ui/Skeleton.svelte';
  import TxRow from '$lib/wallet/TxRow.svelte';
  import type { NetworkSpec, PendingTransactionEntry, PendingTxKind } from '$lib/types';
  import { truncateTxid } from '$lib/utils';
  import {
    activityCounts,
    activityNetworkOptions,
    filterActivity,
    filterPendingEntries,
    findPendingHistoryMatch,
    formatAbsoluteTime,
    groupActivityByDate,
    groupFailuresByNetwork,
    networkDisplayName,
    pendingAmountText,
    pendingCount,
    pendingKindLabel,
    pendingKindTone,
    pendingLastCheckedText,
    pendingStatusLabel,
    pendingStatusTone,
    relativeTime,
    type ActivityFilter,
    type ActivityItem,
    type HistoryFailure,
  } from './activityModel';

  let {
    items = [],
    networks = [],
    loading = false,
    failures = [],
    busy = false,
    error = null,
    pending = [],
    pendingError = null,
    pendingBusyTxid = null,
    pendingCleared = false,
    onrefresh,
    onretry,
    onselect,
    onspeedup,
    onpendingopen,
    ondismiss,
  }: {
    items?: ActivityItem[];
    networks?: NetworkSpec[];
    loading?: boolean;
    failures?: HistoryFailure[];
    busy?: boolean;
    error?: string | null;
    /** Tracked broadcast transactions from `vault.list_pending_transactions`. */
    pending?: PendingTransactionEntry[];
    /** User-facing pending reconcile / dismiss error copy. */
    pendingError?: string | null;
    /** Txid currently being dismissed (disables the other Dismiss actions). */
    pendingBusyTxid?: string | null;
    /** True after the last tracked pending entry was dismissed. */
    pendingCleared?: boolean;
    onrefresh?: () => void;
    onretry?: (network: string) => void;
    onselect?: (item: ActivityItem) => void;
    onspeedup?: (item: ActivityItem) => void;
    onpendingopen?: (entry: PendingTransactionEntry, match: ActivityItem) => void;
    ondismiss?: (entry: PendingTransactionEntry) => void;
  } = $props();

  let filterValue = $state('all');
  let network = $state('');
  let expandedTxid = $state<string | null>(null);

  const PENDING_ICONS: Record<PendingTxKind, IconName> = {
    native: 'send',
    token: 'grid',
    multisig: 'key',
    replace: 'bolt',
  };

  let filter = $derived(filterValue as ActivityFilter);
  let counts = $derived(activityCounts(items));
  let networkOptions = $derived(activityNetworkOptions(items, networks));
  let failuresByNetwork = $derived(groupFailuresByNetwork(failures, networks));
  let visible = $derived(filterActivity(items, filter, network));
  let groups = $derived(groupActivityByDate(visible));
  let trackedPending = $derived(pending ?? []);
  let pendingHeaderCount = $derived(pendingCount(trackedPending));
  let pendingVisible = $derived(filterPendingEntries(trackedPending, filter, network));
  let showSkeleton = $derived(loading && items.length === 0);
  let showEmpty = $derived(
    !loading &&
      items.length === 0 &&
      trackedPending.length === 0 &&
      failuresByNetwork.length === 0 &&
      !error,
  );
  let showFilteredEmpty = $derived(
    !loading &&
      visible.length === 0 &&
      pendingVisible.length === 0 &&
      (items.length > 0 || trackedPending.length > 0),
  );

  const FILTER_OPTIONS = [
    { value: 'all', label: 'All' },
    { value: 'sent', label: 'Sent' },
    { value: 'received', label: 'Received' },
    { value: 'pending', label: 'Pending' },
  ];

  function clearFilters(): void {
    filterValue = 'all';
    network = '';
  }

  function handlePendingClick(entry: PendingTransactionEntry): void {
    const match = findPendingHistoryMatch(entry, items);
    if (match && onpendingopen) {
      onpendingopen(entry, match);
      return;
    }
    expandedTxid = expandedTxid === entry.txid ? null : entry.txid;
  }
</script>

<div class="activity-page" data-testid="activity-page">
  <header class="page-header">
    <div class="heading">
      <div class="title-line">
        <h1>Activity</h1>
        {#if pendingHeaderCount > 0}
          <span class="pending-count-badge" data-testid="activity-pending-count">
            <Badge tone="warn" label={`${pendingHeaderCount} pending`} />
          </span>
        {/if}
      </div>
      <p class="lede" data-testid="activity-summary">
        {counts.all} transaction{counts.all === 1 ? '' : 's'} across your accounts
      </p>
    </div>
    <div class="header-actions">
      <Button
        variant="secondary"
        size="sm"
        icon="refresh"
        label="Refresh"
        busy={busy}
        onclick={() => onrefresh?.()}
      />
    </div>
  </header>

  <div class="toolbar" data-testid="activity-filters">
    <Segmented
      options={FILTER_OPTIONS}
      bind:value={filterValue}
      ariaLabel="Filter transactions"
    />
    <div class="network-filter">
      <Select
        id="activity-network"
        label="Network"
        bind:value={network}
        options={networkOptions}
      />
    </div>
  </div>

  {#if error}
    <div data-testid="activity-error">
      <Callout tone="error" title="Couldn't load activity">
        <p>{error}</p>
        {#if onrefresh}
          <div class="callout-action">
            <Button size="sm" variant="secondary" label="Retry" onclick={() => onrefresh?.()} />
          </div>
        {/if}
      </Callout>
    </div>
  {/if}

  {#each failuresByNetwork as failure (failure.network)}
    <div
      data-testid="activity-partial-error"
      data-network={failure.network}
      class="partial-error"
    >
      <Callout tone="warn" title={`Couldn't load ${failure.label} history`}>
        <p>
          {failure.message}{#if failure.count > 1}
            ({failure.count} accounts){/if}
        </p>
        {#if onretry}
          <div class="callout-action">
            <Button
              size="sm"
              variant="secondary"
              label="Retry"
              ariaLabel={`Retry ${failure.label}`}
              onclick={() => onretry?.(failure.network)}
            />
          </div>
        {/if}
      </Callout>
    </div>
  {/each}

  {#if pendingError}
    <div data-testid="activity-pending-error">
      <Callout tone="warn" title="Pending transactions">
        <p>{pendingError}</p>
      </Callout>
    </div>
  {/if}

  {#if pendingCleared && trackedPending.length === 0}
    <div data-testid="activity-pending-cleared">
      <Callout tone="success" title="Pending transactions cleared">
        <p>All tracked pending transactions have been dismissed.</p>
      </Callout>
    </div>
  {/if}

  {#if pendingVisible.length > 0}
    <section
      class="pending-section"
      data-testid="activity-pending"
      aria-label="Pending transactions"
    >
      <div class="pending-head">
        <h2 class="group-label">Pending</h2>
        <span class="pending-tracked">{pendingVisible.length} tracked</span>
      </div>
      <ul class="rows pending-rows">
        {#each pendingVisible as entry (entry.txid)}
          {@const amountText = pendingAmountText(entry, networks)}
          <li
            class="pending-row"
            data-testid="activity-pending-row"
            data-status={entry.status}
            data-kind={entry.kind}
            data-network={entry.network}
            data-txid={entry.txid}
          >
            <div class="pending-line">
              <button
                type="button"
                class="pending-hit"
                data-testid="activity-pending-open"
                aria-expanded={expandedTxid === entry.txid}
                onclick={() => handlePendingClick(entry)}
              >
                <span class="glyph" aria-hidden="true">
                  <Icon name={PENDING_ICONS[entry.kind] ?? 'activity'} size={14} />
                </span>
                <div class="pending-main">
                  <div class="pending-line-main">
                    <code
                      class="pending-txid mono"
                      data-testid="activity-pending-txid"
                      title={entry.txid}
                    >
                      {truncateTxid(entry.txid)}
                    </code>
                    <Badge tone="neutral" label={networkDisplayName(entry.network, networks)} />
                    <Badge tone={pendingKindTone(entry.kind)} label={pendingKindLabel(entry.kind)} />
                    <span data-testid="activity-pending-status" data-status={entry.status}>
                      <Badge
                        tone={pendingStatusTone(entry.status)}
                        label={pendingStatusLabel(entry.status)}
                      />
                    </span>
                  </div>
                  <div class="pending-meta">
                    {#if amountText}
                      <span class="pending-amount" data-testid="activity-pending-amount">
                        {amountText}
                      </span>
                      <span class="dot" aria-hidden="true">·</span>
                    {/if}
                    <span class="when">{relativeTime(entry.created_at)}</span>
                    <span class="dot" aria-hidden="true">·</span>
                    <span data-testid="activity-pending-checked">
                      {pendingLastCheckedText(entry)}
                    </span>
                  </div>
                </div>
              </button>
              <div class="pending-actions">
                <CopyButton
                  iconOnly
                  value={entry.txid}
                  label="Copy txid"
                  ariaLabel={`Copy txid ${truncateTxid(entry.txid)}`}
                />
                {#if entry.status !== 'confirmed' && ondismiss}
                  <span data-testid="activity-pending-dismiss">
                    <Button
                      variant="ghost"
                      size="sm"
                      label="Dismiss"
                      ariaLabel={`Dismiss pending transaction ${truncateTxid(entry.txid)}`}
                      busy={pendingBusyTxid === entry.txid}
                      disabled={pendingBusyTxid !== null && pendingBusyTxid !== entry.txid}
                      onclick={() => ondismiss?.(entry)}
                    />
                  </span>
                {/if}
              </div>
            </div>
            {#if expandedTxid === entry.txid}
              <div class="pending-detail" data-testid="activity-pending-detail">
                <dl class="pending-facts">
                  <div class="pending-fact">
                    <dt>Transaction ID</dt>
                    <dd class="mono">{entry.txid}</dd>
                  </div>
                  <div class="pending-fact">
                    <dt>From</dt>
                    <dd class="mono">{entry.address || '—'}</dd>
                  </div>
                  <div class="pending-fact">
                    <dt>Created</dt>
                    <dd>
                      {formatAbsoluteTime(entry.created_at)}
                      <span class="muted">· {relativeTime(entry.created_at)}</span>
                    </dd>
                  </div>
                  <div class="pending-fact">
                    <dt>Last checked</dt>
                    <dd>{pendingLastCheckedText(entry)}</dd>
                  </div>
                  <div class="pending-fact">
                    <dt>Status</dt>
                    <dd>{pendingStatusLabel(entry.status)}</dd>
                  </div>
                </dl>
              </div>
            {/if}
          </li>
        {/each}
      </ul>
    </section>
  {/if}

  {#if showSkeleton}
    <div
      class="skeleton-list"
      data-testid="activity-skeleton"
      aria-busy="true"
      aria-label="Loading activity"
    >
      {#each [0, 1, 2, 3, 4] as slot (slot)}
        <div class="skeleton-row" data-testid="activity-skeleton-row">
          <Skeleton width="32px" height="32px" radius="chip" />
          <div class="skeleton-text">
            <Skeleton width="45%" height="12px" radius="chip" />
            <Skeleton width="30%" height="10px" radius="chip" />
          </div>
          <Skeleton width="72px" height="12px" radius="chip" />
        </div>
      {/each}
    </div>
  {:else if showEmpty}
    <div data-testid="activity-empty">
      <EmptyState
        icon="activity"
        title="No transactions yet"
        description="Activity from every account appears here once it has on-chain history."
      >
        <Button
          variant="primary"
          icon="receive"
          label="Receive"
          onclick={() => void goto('/receive')}
        />
        <Button
          variant="secondary"
          icon="send"
          label="Send"
          onclick={() => void goto('/send')}
        />
      </EmptyState>
    </div>
  {:else if showFilteredEmpty}
    <div data-testid="activity-filtered-empty">
      <EmptyState
        icon="filter"
        title="No matching transactions"
        description="No transactions match this filter. Try another filter or network."
      >
        <Button variant="secondary" size="sm" label="Clear filters" onclick={clearFilters} />
      </EmptyState>
    </div>
  {:else}
    {#if failuresByNetwork.length > 0 && items.length === 0}
      <p class="failed-note" data-testid="activity-all-failed">
        Activity will appear as soon as a network responds. Retry above.
      </p>
    {/if}
    <div class="groups" data-testid="activity-list">
      {#each groups as group (group.key)}
        <section class="group" data-testid="activity-group" data-date={group.key}>
          <h2 class="group-label">{group.label}</h2>
          <ul class="rows">
            {#each group.items as item (item.key)}
              <TxRow
                {item}
                showNetwork
                networkLabel={item.networkLabel}
                {onselect}
                {onspeedup}
              />
            {/each}
          </ul>
        </section>
      {/each}
    </div>
  {/if}
</div>

<style>
  .activity-page {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .page-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--g-space-16);
  }
  .heading {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    min-inline-size: 0;
  }
  .title-line {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .pending-count-badge {
    display: inline-flex;
  }
  h1 {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-heading-size);
    line-height: var(--g-type-heading-line);
    font-weight: var(--g-weight-semibold);
  }
  .lede {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .header-actions {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
  }
  .toolbar {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--g-space-12);
  }
  .network-filter {
    inline-size: 220px;
    max-inline-size: 100%;
  }
  .callout-action {
    margin-block-start: var(--g-space-8);
  }
  .partial-error {
    display: flex;
    flex-direction: column;
  }
  .skeleton-list {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .skeleton-row {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
  }
  .skeleton-text {
    flex: 1 1 auto;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    min-inline-size: 0;
  }
  .failed-note {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .groups {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .group {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  .group-label {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }
  .rows {
    margin: 0;
    padding: 0 var(--g-space-12);
    list-style: none;
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .pending-section {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  .pending-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: var(--g-space-8);
  }
  .pending-tracked {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .pending-rows {
    display: flex;
    flex-direction: column;
  }
  .pending-row {
    display: flex;
    flex-direction: column;
    border-block-end: 1px solid var(--g-hairline);
    list-style: none;
  }
  .pending-row:last-child {
    border-block-end: none;
  }
  .pending-line {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    min-inline-size: 0;
  }
  .pending-hit {
    flex: 1 1 auto;
    min-inline-size: 0;
    display: grid;
    grid-template-columns: auto minmax(0, 1fr);
    align-items: center;
    column-gap: var(--g-space-12);
    padding-block: var(--g-space-12);
    padding-inline: var(--g-space-8);
    margin-inline: calc(-1 * var(--g-space-8));
    background: transparent;
    border: none;
    border-radius: var(--g-radius-input);
    color: inherit;
    font: inherit;
    text-align: start;
    cursor: pointer;
    transition: background-color var(--g-dur-fast) var(--g-ease-std);
  }
  .pending-hit:hover {
    background: var(--g-surface-2);
  }
  .pending-hit:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .pending-main {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .pending-line-main {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    min-inline-size: 0;
  }
  .pending-txid {
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  .pending-meta {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-4);
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .pending-amount {
    color: var(--g-text-secondary);
    font-variant-numeric: tabular-nums;
  }
  .pending-actions {
    flex: none;
    display: flex;
    align-items: center;
    gap: var(--g-space-4);
  }
  .pending-detail {
    padding: var(--g-space-12);
    margin-block-end: var(--g-space-8);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
  }
  .pending-facts {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    margin: 0;
    padding: 0;
  }
  .pending-fact {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: var(--g-space-12);
    min-inline-size: 0;
  }
  .pending-fact dt {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .pending-fact dd {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    text-align: end;
    min-inline-size: 0;
    overflow-wrap: anywhere;
  }
  .glyph {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    inline-size: 32px;
    block-size: 32px;
    border-radius: var(--g-radius-chip);
    background: var(--g-surface-2);
    color: var(--g-text-secondary);
  }
  .mono {
    font-family: var(--g-font-mono);
  }
  .when {
    font-family: var(--g-font-sans);
  }
  .dot {
    color: var(--g-text-tertiary);
  }
  .muted {
    color: var(--g-text-tertiary);
  }
  @media (max-width: 599px) {
    .network-filter {
      inline-size: 100%;
    }
  }
</style>
