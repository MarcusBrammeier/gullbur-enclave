<script lang="ts">
  import type { TrustEvidence, TrustFact, TrustState } from './types';
  import { chipShape } from './types';

  let { fact, onclose }: { fact: TrustFact; onclose?: () => void } = $props();

  const STATE_LABEL: Record<TrustState, string> = {
    verified: 'Verified',
    unverified: 'Not verified',
    failed: 'Failed',
    read_only: 'Receive only',
  };

  // Every sentence on this panel comes from the fact or its evidence; the UI adds labels only.
  function claimOf(f: TrustFact): string {
    switch (f.state) {
      case 'verified':
        return f.summary;
      case 'failed':
        return f.reason;
      case 'unverified':
        return f.summary;
      case 'read_only':
        return f.why;
    }
  }

  function evidenceOf(f: TrustFact): TrustEvidence | null {
    return f.state === 'verified' || f.state === 'failed' ? f.evidence : null;
  }

  let stateLabel = $derived(STATE_LABEL[fact.state]);
  let shape = $derived(chipShape(fact.state));
  let evidence = $derived(evidenceOf(fact));
  let producedAt = $derived(evidence ? new Date(evidence.checked_at).toISOString() : '');
  // `build` has its own row; everything else in `raw` is listed verbatim.
  let rawRows = $derived(
    evidence ? Object.entries(evidence.raw).filter(([key]) => key !== 'build') : [],
  );
</script>

<section class="evidence-panel" aria-label="Trust evidence" aria-live="polite">
  <header class="panel-head">
    <span class="panel-fact">{fact.label}</span>
    <span class="state-badge shape-{shape}" data-state={fact.state}>{stateLabel}</span>
  </header>

  <dl class="fields">
    <div class="row" data-field="claim">
      <dt>Claim</dt>
      <dd>{claimOf(fact)}</dd>
    </div>
    <div class="row" data-field="state">
      <dt>State</dt>
      <dd>{stateLabel}</dd>
    </div>
    {#if evidence}
      <div class="row" data-field="source">
        <dt>Source</dt>
        <dd>{evidence.source}</dd>
      </div>
      <div class="row" data-field="produced-at">
        <dt>Produced at</dt>
        <dd><time datetime={producedAt}>{producedAt}</time></dd>
      </div>
      <div class="row" data-field="build-version">
        <dt>Build version</dt>
        <dd>{evidence.raw.build ?? '—'}</dd>
      </div>
      <div class="row" data-field="meaning">
        <dt>What this means</dt>
        <dd>{evidence.meaning}</dd>
      </div>
      <div class="row" data-field="action">
        <dt>What you can do</dt>
        <dd>{evidence.action}</dd>
      </div>
    {:else if fact.state === 'unverified'}
      <div class="row" data-field="reason">
        <dt>Reason</dt>
        <dd>{fact.reason}</dd>
      </div>
    {/if}
  </dl>

  {#if rawRows.length > 0}
    <section class="raw" aria-label="Raw evidence">
      <h3>Raw values</h3>
      <dl class="raw-list">
        {#each rawRows as [key, value] (key)}
          <div class="row">
            <dt>{key}</dt>
            <dd>{value}</dd>
          </div>
        {/each}
      </dl>
    </section>
  {/if}

  {#if onclose}
    <button type="button" class="close" aria-label="Close trust evidence" onclick={onclose}>
      Close
    </button>
  {/if}
</section>

<style>
  .evidence-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .panel-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-8);
  }
  .panel-fact {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .state-badge {
    display: inline-flex;
    align-items: center;
    block-size: 20px;
    padding-inline: var(--g-space-8);
    border: 1px solid transparent;
    border-radius: var(--g-radius-chip);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  .shape-filled {
    background: color-mix(in srgb, var(--g-trust-verified) 14%, transparent);
    color: var(--g-trust-verified);
  }
  .shape-bare {
    color: var(--g-trust-unverified);
    padding-inline: 0;
  }
  .shape-inverted {
    background: var(--g-trust-failed);
    border-color: var(--g-trust-failed);
    color: var(--g-canvas);
    font-weight: var(--g-weight-semibold);
  }
  .shape-outlined {
    border-color: var(--g-read-only-border);
    color: var(--g-read-only-text);
  }
  .fields,
  .raw-list {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .row {
    display: grid;
    grid-template-columns: 128px 1fr;
    gap: var(--g-space-8);
  }
  dt {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
  .raw {
    padding-top: var(--g-space-12);
    border-top: 1px solid var(--g-hairline);
  }
  .raw h3 {
    margin: 0 0 var(--g-space-8);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-secondary);
  }
  .close {
    align-self: flex-end;
    padding: var(--g-space-4) var(--g-space-12);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-button);
    background: transparent;
    color: var(--g-text-primary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
  }
  .close:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
</style>
