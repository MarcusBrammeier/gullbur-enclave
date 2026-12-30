<script lang="ts">
  /**
   * TxInspector (P2a) — full transaction details rendered in the AppShell
   * Inspector drawer. Shows the complete txid with copy, network/direction,
   * amount, status, confirmations, block height, fee (when reported) and
   * timestamps, plus the contextual RBF "Speed up" action for pending
   * outgoing BTC/LTC transactions.
   */
  import { untrack } from 'svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import Button from '$lib/ui/Button.svelte';
  import CopyButton from '$lib/ui/CopyButton.svelte';
  import AddressBlock from '$lib/ui/AddressBlock.svelte';
  import AmountText from '$lib/ui/AmountText.svelte';
  import Icon from '$lib/ui/Icon.svelte';
  import SpeedUpPanel from '$lib/tx/SpeedUpPanel.svelte';
  import { RBF_NOTE } from '$lib/tx/speedUpModel';
  import { formatAbsoluteTime, relativeTime, type ActivityItem } from './activityModel';

  let {
    item,
    speedUpInitial = false,
  }: {
    item: ActivityItem;
    speedUpInitial?: boolean;
  } = $props();

  let speedUpOpen = $state(untrack(() => speedUpInitial));

  $effect(() => {
    if (speedUpInitial) speedUpOpen = true;
  });

  let sent = $derived(item.direction === 'sent');
  let statusTone = $derived(
    item.status === 'confirmed' ? 'verified' : item.status === 'pending' ? 'warn' : 'critical',
  );
  let statusLabel = $derived(
    item.status === 'confirmed' ? 'Confirmed' : item.status === 'pending' ? 'Pending' : 'Failed',
  );
  let confirmationsText = $derived(
    item.confirmations !== null
      ? `${item.confirmations} confirmation${item.confirmations === 1 ? '' : 's'}`
      : '—',
  );
  let blockHeightText = $derived(item.blockHeight !== null ? String(item.blockHeight) : '—');
  let absoluteTime = $derived(formatAbsoluteTime(item.timestamp));
  let timeAgo = $derived(item.timestamp ? relativeTime(item.timestamp) : '');
</script>

<div class="tx-inspector" data-testid="tx-inspector" data-txid={item.txid}>
  <header class="head">
    <div class="head-row">
      <span class="glyph" class:outgoing={sent} aria-hidden="true">
        <Icon name={sent ? 'send' : 'receive'} size={16} />
      </span>
      <div class="head-text">
        <p class="title">{sent ? 'Sent' : 'Received'}</p>
        <p class="sub" data-testid="inspector-network">{item.networkLabel}</p>
      </div>
      <Badge tone={statusTone} label={statusLabel} />
    </div>
    <div data-testid="inspector-amount">
      <AmountText value={`${sent ? '−' : '+'}${item.amount}`} size={28} suffix={item.unit} />
    </div>
  </header>

  <section class="block">
    <h3 class="label">Transaction ID</h3>
    <div class="txid-row">
      <code class="txid mono" data-testid="inspector-txid">{item.txid}</code>
    </div>
    <div class="txid-copy" data-testid="inspector-copy-txid">
      <CopyButton value={item.txid} label="Copy txid" />
    </div>
  </section>

  <dl class="facts">
    <div class="fact">
      <dt>Direction</dt>
      <dd data-testid="inspector-direction">{sent ? 'Sent' : 'Received'}</dd>
    </div>
    <div class="fact">
      <dt>Status</dt>
      <dd data-testid="inspector-status"><Badge tone={statusTone} label={statusLabel} /></dd>
    </div>
    <div class="fact">
      <dt>Confirmations</dt>
      <dd data-testid="inspector-confirmations">{confirmationsText}</dd>
    </div>
    <div class="fact">
      <dt>Block height</dt>
      <dd data-testid="inspector-block-height">{blockHeightText}</dd>
    </div>
    {#if item.fee}
      <div class="fact">
        <dt>Fee</dt>
        <dd data-testid="inspector-fee">{item.fee}</dd>
      </div>
    {/if}
    <div class="fact">
      <dt>Timestamp</dt>
      <dd data-testid="inspector-time">
        {#if absoluteTime}
          <time>{absoluteTime}</time>
          {#if timeAgo}<span class="muted">· {timeAgo}</span>{/if}
        {:else}
          <span class="muted">Pending / not reported</span>
        {/if}
      </dd>
    </div>
    <div class="fact">
      <dt>Account</dt>
      <dd data-testid="inspector-account">{item.accountName}</dd>
    </div>
  </dl>

  <section class="block">
    <h3 class="label">From</h3>
    <div data-testid="inspector-from">
      <AddressBlock address={item.from || '—'} />
    </div>
  </section>

  <section class="block">
    <h3 class="label">To</h3>
    <div data-testid="inspector-to">
      <AddressBlock address={item.to || '—'} />
    </div>
  </section>

  {#if item.canSpeedUp}
    <section class="block speedup" data-testid="inspector-speedup">
      <div class="speedup-head">
        <h3 class="label">Replace transaction</h3>
        {#if !speedUpOpen}
          <Button
            variant="secondary"
            size="sm"
            icon="bolt"
            label="Speed up (RBF)"
            onclick={() => (speedUpOpen = true)}
          />
        {/if}
      </div>
      {#if speedUpOpen}
        <SpeedUpPanel
          context={{
            network: item.network,
            txid: item.txid,
            from: item.address,
            accountIndex: item.accountIndex,
            accountLabel: item.accountName,
          }}
        />
      {:else}
        <p class="hint">{RBF_NOTE}</p>
      {/if}
    </section>
  {/if}
</div>

<style>
  .tx-inspector {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
    min-inline-size: 0;
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
  }
  .head {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .head-row {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
  }
  .glyph {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    inline-size: 32px;
    block-size: 32px;
    flex: none;
    border-radius: var(--g-radius-chip);
    background: var(--g-verified-subtle);
    color: var(--g-trust-verified);
  }
  .glyph.outgoing {
    background: var(--g-surface-1);
    color: var(--g-text-secondary);
  }
  .head-text {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    flex: 1 1 auto;
    min-inline-size: 0;
  }
  .title {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-weight: var(--g-weight-medium);
  }
  .sub {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .block {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    min-inline-size: 0;
  }
  .label {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }
  .txid-row {
    display: flex;
    min-inline-size: 0;
  }
  .txid {
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    color: var(--g-text-primary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    overflow-wrap: anywhere;
    word-break: break-all;
  }
  .txid-copy {
    display: flex;
  }
  .mono {
    font-family: var(--g-font-mono);
  }
  .facts {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    margin: 0;
    padding: 0;
  }
  .fact {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: var(--g-space-12);
    padding-block-end: var(--g-space-8);
    border-block-end: 1px solid var(--g-hairline);
  }
  .fact:last-child {
    border-block-end: none;
    padding-block-end: 0;
  }
  .fact dt {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .fact dd {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    text-align: end;
    min-inline-size: 0;
    overflow-wrap: anywhere;
  }
  .muted {
    color: var(--g-text-tertiary);
  }
  .speedup {
    padding-block-start: var(--g-space-12);
    border-block-start: 1px solid var(--g-hairline);
  }
  .speedup-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .hint {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
</style>
