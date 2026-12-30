<script lang="ts">
  /**
   * One transaction row shared by the Home recent-activity preview, the
   * account Activity tab, and the Activity route (P2a).
   *
   * When `onselect` is provided the row body becomes a real button that opens
   * the TxInspector; when `item.canSpeedUp` and `onspeedup` are provided a
   * separate "Speed up" action opens the contextual RBF panel. The two
   * controls are siblings so there is no nested-button markup.
   */
  import Icon from '$lib/ui/Icon.svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import { truncateAddress } from '$lib/utils';
  import { relativeTime, type RecentActivityItem } from './walletModel';

  let {
    item,
    showNetwork = false,
    networkLabel = '',
    onselect,
    onspeedup,
    selected = false,
  }: {
    item: RecentActivityItem & { canSpeedUp?: boolean };
    showNetwork?: boolean;
    networkLabel?: string;
    onselect?: (item: RecentActivityItem) => void;
    onspeedup?: (item: RecentActivityItem) => void;
    selected?: boolean;
  } = $props();

  let sent = $derived(item.direction === 'sent');
  let statusTone = $derived(
    item.status === 'confirmed' ? 'verified' : item.status === 'pending' ? 'warn' : 'critical',
  );
  let statusLabel = $derived(
    item.status === 'confirmed' ? 'Confirmed' : item.status === 'pending' ? 'Pending' : 'Failed',
  );
  let signedAmount = $derived(`${sent ? '−' : '+'}${item.amount}`);
  let clickable = $derived(typeof onselect === 'function');
  let canSpeedUp = $derived(item.canSpeedUp === true && typeof onspeedup === 'function');
</script>

{#snippet body()}
  <span class="glyph" class:outgoing={sent} aria-hidden="true">
    <Icon name={sent ? 'send' : 'receive'} size={14} />
  </span>
  <div class="main">
    <div class="line">
      <span class="direction">{sent ? 'Sent' : 'Received'}</span>
      {#if showNetwork && networkLabel}
        <span class="network">{networkLabel}</span>
      {/if}
      <Badge tone={statusTone} label={statusLabel} />
    </div>
    <div class="sub">
      <span class="counterparty">{truncateAddress(item.counterparty) || '—'}</span>
      <span class="dot" aria-hidden="true">·</span>
      <span class="when">{relativeTime(item.timestamp)}</span>
    </div>
  </div>
  <div class="amount-col">
    <span class="amount" class:outgoing={sent}>{signedAmount}</span>
    <span class="unit">{item.unit}</span>
  </div>
{/snippet}

<li
  class="tx-row"
  class:selected
  data-testid="activity-row"
  data-direction={item.direction}
  data-status={item.status}
  data-txid={item.txid}
  title={item.txid}
>
  {#if onselect}
    <button
      type="button"
      class="hit interactive"
      data-testid="activity-row-open"
      onclick={() => onselect?.(item)}
    >
      {@render body()}
    </button>
  {:else}
    <div class="hit">{@render body()}</div>
  {/if}

  {#if canSpeedUp}
    <button
      type="button"
      class="speedup-btn"
      data-testid="activity-speedup"
      onclick={() => onspeedup?.(item)}
    >
      <Icon name="bolt" size={14} />
      <span>Speed up</span>
    </button>
  {/if}
</li>

<style>
  .tx-row {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    border-block-end: 1px solid var(--g-hairline);
    list-style: none;
  }
  .tx-row:last-child {
    border-block-end: none;
  }
  .hit {
    flex: 1 1 auto;
    min-inline-size: 0;
    display: grid;
    grid-template-columns: auto minmax(0, 1fr) auto;
    align-items: center;
    column-gap: var(--g-space-12);
    padding-block: var(--g-space-12);
    color: inherit;
    font: inherit;
    text-align: start;
  }
  .hit.interactive {
    padding-inline: var(--g-space-8);
    margin-inline: calc(-1 * var(--g-space-8));
    background: transparent;
    border: none;
    border-radius: var(--g-radius-input);
    cursor: pointer;
    transition: background-color var(--g-dur-fast) var(--g-ease-std);
  }
  .hit.interactive:hover {
    background: var(--g-surface-2);
  }
  .hit.interactive:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .tx-row.selected .hit.interactive {
    background: var(--g-accent-subtle);
  }
  .glyph {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    inline-size: 32px;
    block-size: 32px;
    border-radius: var(--g-radius-chip);
    background: var(--g-verified-subtle);
    color: var(--g-trust-verified);
  }
  .glyph.outgoing {
    background: var(--g-surface-2);
    color: var(--g-text-secondary);
  }
  .main {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .line {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .direction {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .network {
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-tertiary);
  }
  .sub {
    display: flex;
    align-items: center;
    gap: var(--g-space-4);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-tertiary);
    font-family: var(--g-font-mono);
  }
  .dot {
    color: var(--g-text-tertiary);
  }
  .when {
    font-family: var(--g-font-sans);
  }
  .amount-col {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: var(--g-space-4);
    text-align: end;
    font-variant-numeric: tabular-nums;
  }
  .amount {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-trust-verified);
  }
  .amount.outgoing {
    color: var(--g-text-primary);
  }
  .unit {
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-tertiary);
  }
  .speedup-btn {
    flex: none;
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-4);
    block-size: var(--g-control-sm);
    padding-inline: var(--g-space-8);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-button);
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      border-color var(--g-dur-fast) var(--g-ease-std);
  }
  .speedup-btn:hover {
    background: var(--g-surface-hover);
    border-color: var(--g-accent);
  }
  .speedup-btn:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
</style>
