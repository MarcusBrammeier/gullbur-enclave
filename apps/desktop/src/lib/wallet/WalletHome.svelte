<script lang="ts">
  /**
   * WalletHome (P1b) — high-signal Home / Dashboard.
   *
   * Cold start paints structured skeletons (never the old "Offline" + four
   * "No funds yet" lie). Once loaded it shows: portfolio header with Refresh
   * and Add Account, offline banner only when truly disconnected, per-chain
   * group cards with multi-account rows (Identicon, truncated address,
   * Watch-only / Hardware / Multisig badges), a recent-activity preview and a
   * global error callout with retry.
   */
  import { goto } from '$app/navigation';
  import Field from '$lib/ambient/Field.svelte';
  import OfflineBanner from '$lib/ui/OfflineBanner.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Card from '$lib/ui/Card.svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import EmptyState from '$lib/ui/EmptyState.svelte';
  import Skeleton from '$lib/ui/Skeleton.svelte';
  import ChainRow from './ChainRow.svelte';
  import TxRow from './TxRow.svelte';
  import AddAccountDialog from './AddAccountDialog.svelte';
  import { staggerDelayMs } from './motion';
  import type { Account, FiatPricesResponse } from '$lib/types';
  import {
    enabledFiatPriceForChain,
    fiatProvenance,
    fiatTotal,
    formatFiat,
    hasUsableFiat,
    isFiatStale,
  } from '$lib/fiat';
  import type { ChainGroup, RecentActivityItem } from './walletModel';

  let {
    groups = null,
    loading = false,
    offline = false,
    lastUpdated = '',
    error = null,
    busy = false,
    testnetOnly = true,
    recent = [],
    recentLoading = false,
    onretry,
    onrefresh,
    onaccountadded,
    fieldActive = true,
    fiat = null,
    fiatNow = 0,
  }: {
    /** Null until the first load resolves — renders the cold-start skeleton. */
    groups?: ChainGroup[] | null;
    loading?: boolean;
    offline?: boolean;
    lastUpdated?: string;
    error?: string | null;
    busy?: boolean;
    testnetOnly?: boolean;
    recent?: RecentActivityItem[];
    recentLoading?: boolean;
    onretry?: (chain: string) => void;
    onrefresh?: () => void;
    onaccountadded?: (account: Account) => void;
    fieldActive?: boolean;
    /** Opt-in fiat snapshot (`vault.get_fiat_prices`); hidden when off/empty. */
    fiat?: FiatPricesResponse | null;
    /** Unix seconds used for the provenance age (tests pass a fixed clock). */
    fiatNow?: number;
  } = $props();

  let addOpen = $state(false);

  let showSkeleton = $derived(loading || groups === null);
  let safeGroups = $derived(groups ?? []);
  let totalAccounts = $derived(
    safeGroups.reduce((count, group) => count + group.accounts.length, 0),
  );
  let showEmpty = $derived(!showSkeleton && totalAccounts === 0 && !error);

  let fiatNowSeconds = $derived(fiatNow > 0 ? fiatNow : Math.floor(Date.now() / 1000));
  let showFiat = $derived(!showEmpty && hasUsableFiat(fiat));
  let fiatCurrency = $derived(fiat?.currency ?? 'usd');
  let fiatTotalValue = $derived(showFiat ? fiatTotal(safeGroups, fiat) : null);
  let fiatTotalProvenance = $derived(
    showFiat && fiat ? fiatProvenance(fiat, fiatNowSeconds) : '',
  );
  let fiatTotalStale = $derived(showFiat ? isFiatStale(fiat, fiatNowSeconds) : false);

  function handleAdded(account: Account): void {
    onaccountadded?.(account);
  }
</script>

<div class="wallet-home" data-testid="wallet-home">
  <Field active={fieldActive} />

  {#if offline && !showSkeleton}
    <OfflineBanner {lastUpdated} />
  {/if}

  <header class="page-header" data-testid="page-header">
    <div class="heading">
      <h1>Portfolio Overview</h1>
      {#if showSkeleton}
        <div class="summary-skeleton" data-testid="summary-skeleton">
          <Skeleton width="220px" height="16px" radius="chip" />
        </div>
      {:else}
        <p class="summary" data-testid="home-summary">
          <span>{safeGroups.length} Chains</span>
          <span class="sep" aria-hidden="true">·</span>
          <span>{totalAccounts} {totalAccounts === 1 ? 'Account' : 'Accounts'}</span>
          <span class="sep" aria-hidden="true">·</span>
          {#if testnetOnly}
            <Badge tone="warn" label="Testnet Only" />
          {:else}
            <Badge tone="accent" label="Mainnet Enabled" />
          {/if}
          {#if lastUpdated}
            <span class="sep" aria-hidden="true">·</span>
            <span class="updated">Updated {lastUpdated}</span>
          {/if}
        </p>
        {#if showFiat && fiatTotalValue !== null && fiatTotalValue > 0}
          <p class="fiat-total" data-testid="home-fiat-total">
            <span class="fiat-total-value">≈ {formatFiat(fiatTotalValue, fiatCurrency)}</span>
            {#if fiatTotalProvenance}
              <span class="fiat-provenance" data-testid="home-fiat-provenance">
                {fiatTotalProvenance}
              </span>
            {/if}
            {#if fiatTotalStale}
              <Badge tone="warn" label="Stale" />
            {/if}
          </p>
        {/if}
      {/if}
    </div>

    <div class="header-actions">
      <span data-testid="home-refresh">
        <Button
          variant="secondary"
          icon="refresh"
          label="Refresh"
          busy={busy}
          disabled={showSkeleton}
          onclick={() => onrefresh?.()}
        />
      </span>
      <span data-testid="home-add-account">
        <Button variant="primary" icon="plus" label="Add Account" onclick={() => (addOpen = true)} />
      </span>
    </div>
  </header>

  {#if error && !showSkeleton}
    <div data-testid="home-error">
      <Callout tone="error" title="Couldn't load balances">
        <p class="callout-copy">{error}</p>
        <div class="callout-actions">
          <Button size="sm" variant="secondary" label="Retry" onclick={() => onrefresh?.()} />
        </div>
      </Callout>
    </div>
  {/if}

  {#if showSkeleton}
    <div class="skeleton-list" data-testid="home-skeleton" aria-label="Loading accounts" aria-busy="true">
      {#each [0, 1, 2, 3] as slot (slot)}
        <div class="skeleton-card" data-testid="chain-skeleton">
          <div class="skeleton-head">
            <Skeleton width="140px" height="22px" radius="input" />
            <Skeleton width="120px" height="24px" radius="input" />
          </div>
          <Skeleton width="100%" height="12px" radius="chip" />
          <Skeleton width="72%" height="12px" radius="chip" />
        </div>
      {/each}
    </div>
  {:else if showEmpty}
    <Card padding="md">
      <div data-testid="home-empty">
        <EmptyState
          icon="wallet"
          title="No accounts yet"
          description="Derive an account from your seed, track a watch-only address, or import a Ledger address to get started."
        >
          <span data-testid="empty-add-account">
            <Button variant="primary" icon="plus" label="Add Account" onclick={() => (addOpen = true)} />
          </span>
          <Button variant="secondary" icon="receive" label="Receive" onclick={() => void goto('/receive')} />
        </EmptyState>
      </div>
    </Card>
  {:else}
    <section class="chain-section" aria-label="Chains and accounts">
      <h2 class="section-label">Chains &amp; Accounts</h2>
      <ul class="chain-list" data-testid="chain-list">
        {#each safeGroups as group, index (group.chain)}
          <li
            class="chain-group"
            data-testid="chain-group"
            data-chain={group.chain}
            style={`animation-delay: ${staggerDelayMs(index)}ms`}
          >
            <ChainRow
              {group}
              {testnetOnly}
              {onretry}
              fiatPrice={group.fiatChain ? enabledFiatPriceForChain(group.fiatChain, fiat) : null}
              {fiatCurrency}
              {fiat}
            />
          </li>
        {/each}
      </ul>
    </section>

    <Card padding="md">
      <div data-testid="recent-activity">
        <div class="recent-head">
          <h2 class="section-title">Recent Activity</h2>
          <a class="view-all" href="/activity" data-testid="recent-view-all">View all →</a>
        </div>
        {#if recentLoading}
          <div class="recent-loading" data-testid="recent-loading" aria-busy="true">
            {#each [0, 1, 2] as slot (slot)}
              <div class="recent-skeleton">
                <Skeleton width="32px" height="32px" radius="chip" />
                <div class="recent-skeleton-text">
                  <Skeleton width="45%" height="12px" radius="chip" />
                  <Skeleton width="30%" height="10px" radius="chip" />
                </div>
              </div>
            {/each}
          </div>
        {:else if recent.length > 0}
          <ul class="recent-list" data-testid="recent-list">
            {#each recent as item (item.key)}
              <TxRow {item} showNetwork />
            {/each}
          </ul>
        {:else}
          <p class="recent-empty" data-testid="recent-empty">No recent activity yet.</p>
        {/if}
      </div>
    </Card>
  {/if}

  <AddAccountDialog bind:open={addOpen} onadded={handleAdded} />
</div>

<style>
  .wallet-home {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-24);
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
  h1 {
    margin: 0;
    font-size: var(--g-type-heading-size);
    line-height: var(--g-type-heading-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .summary {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .sep {
    color: var(--g-text-tertiary);
  }
  .updated {
    color: var(--g-text-tertiary);
  }
  .fiat-total {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
    font-variant-numeric: tabular-nums;
  }
  .fiat-total-value {
    color: var(--g-text-primary);
    font-weight: var(--g-weight-medium);
  }
  .fiat-provenance {
    color: var(--g-text-tertiary);
  }
  .header-actions {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .callout-copy {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .callout-actions {
    margin-block-start: var(--g-space-8);
  }
  .skeleton-list {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .skeleton-card {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .skeleton-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .chain-section {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .section-label {
    margin: 0;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--g-text-tertiary);
  }
  .chain-list {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .chain-group {
    animation: group-in var(--g-dur-base) var(--g-ease-out) both;
  }
  @keyframes group-in {
    from {
      opacity: 0;
      transform: translateY(6px);
    }
    to {
      opacity: 1;
      transform: none;
    }
  }
  .recent-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-12);
    margin-block-end: var(--g-space-4);
  }
  .section-title {
    margin: 0;
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .view-all {
    color: var(--g-accent);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    text-decoration: none;
    border-radius: var(--g-radius-input);
  }
  .view-all:hover {
    color: var(--g-accent-hover);
  }
  .view-all:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .recent-list {
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .recent-empty {
    margin: 0;
    padding-block: var(--g-space-8);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-tertiary);
  }
  .recent-loading {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .recent-skeleton {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
  }
  .recent-skeleton-text {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    flex: 1;
  }
  @media (prefers-reduced-motion: reduce) {
    .chain-group {
      animation: none;
    }
  }
  :global([data-motion='reduced']) .chain-group {
    animation: none;
  }
  @media (max-width: 599px) {
    .page-header {
      flex-direction: column;
      align-items: stretch;
    }
  }
</style>
