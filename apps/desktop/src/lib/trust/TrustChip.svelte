<script lang="ts">
  import type { TrustChipContext, TrustFact, TrustState } from './types';
  import { chipShape } from './types';

  let {
    fact,
    chain,
    rowBar = false,
    context = 'send',
    onopen,
  }: {
    fact: TrustFact;
    chain: string;
    rowBar?: boolean;
    context?: TrustChipContext;
    onopen?: (fact: TrustFact) => void;
  } = $props();

  // The chip's word is the state, never the fact's summary — the claim belongs to the panel.
  // Unverified reads "Not verified" per the typed contract (trust/types.ts).
  const STATE_LABEL: Record<TrustState, string> = {
    verified: 'Verified',
    unverified: 'Not verified',
    failed: 'Failed',
    read_only: 'Receive only',
  };

  let label = $derived(STATE_LABEL[fact.state]);
  let shape = $derived(chipShape(fact.state));
  let showBar = $derived(rowBar && fact.state === 'failed');
  // The subject must match the context: a matrix cell names its own fact
  // ("BTC Signing"), while Wallet/Send/Receive name the chain + action.
  let subject = $derived(
    context === 'capability' ? fact.label : `${chain} ${context}`,
  );
  let ariaLabel = $derived(`${subject}: ${label}, show evidence`);
</script>

<div
  class="trust-chip"
  class:has-bar={showBar}
  data-state={fact.state}
  data-shape={shape}
  data-context={context}
>
  {#if showBar}
    <span class="bar" aria-hidden="true"></span>
  {/if}
  <button
    type="button"
    class="chip shape-{shape}"
    aria-label={ariaLabel}
    title={fact.label}
    onclick={() => onopen?.(fact)}
  >
    <span class="glyph" aria-hidden="true">
      {#if fact.state === 'verified'}
        <svg viewBox="0 0 12 12" width="12" height="12" focusable="false">
          <path
            d="M2.4 6.4 4.8 8.8 9.6 3.4"
            fill="none"
            stroke="currentColor"
            stroke-width="1.7"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
        </svg>
      {:else if fact.state === 'unverified'}
        <svg viewBox="0 0 12 12" width="12" height="12" focusable="false">
          <circle
            cx="6"
            cy="6"
            r="4.2"
            fill="none"
            stroke="currentColor"
            stroke-width="1.3"
            stroke-dasharray="1.9 1.9"
          />
        </svg>
      {:else if fact.state === 'failed'}
        <svg viewBox="0 0 12 12" width="12" height="12" focusable="false">
          <path
            d="M4 1.2h4l2.8 2.8v4L8 10.8H4L1.2 8V4Z"
            fill="none"
            stroke="currentColor"
            stroke-width="1.3"
            stroke-linejoin="round"
          />
          <path
            d="m4.4 4.4 3.2 3.2m0-3.2L4.4 7.6"
            fill="none"
            stroke="currentColor"
            stroke-width="1.5"
            stroke-linecap="round"
          />
        </svg>
      {:else}
        <svg viewBox="0 0 12 12" width="12" height="12" focusable="false">
          <path
            d="M0.8 6s1.9-3.2 5.2-3.2S11.2 6 11.2 6 9.3 9.2 6 9.2 0.8 6 0.8 6Z"
            fill="none"
            stroke="currentColor"
            stroke-width="1.2"
            stroke-linejoin="round"
          />
          <circle cx="6" cy="6" r="1.4" fill="currentColor" />
        </svg>
      {/if}
    </span>
    <span class="text">{label}</span>
  </button>
</div>

<style>
  .trust-chip {
    display: inline-flex;
    align-items: center;
  }
  .bar {
    inline-size: 2px;
    block-size: 20px;
    margin-inline-end: var(--g-space-4);
    background: var(--g-trust-failed);
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-4);
    block-size: 20px;
    padding-inline: var(--g-space-8);
    border: 1px solid transparent;
    border-radius: var(--g-radius-chip);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    background: transparent;
    color: var(--g-text-secondary);
    cursor: pointer;
  }
  .chip:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .glyph {
    display: inline-flex;
    inline-size: 12px;
    block-size: 12px;
  }

  /* Grayscale-distinct shapes: filled / bare / inverted / outlined. */
  .shape-filled {
    background: color-mix(in srgb, var(--g-trust-verified) 14%, transparent);
    border-color: transparent;
    color: var(--g-trust-verified);
  }
  .shape-bare {
    background: transparent;
    border-color: transparent;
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
    background: transparent;
    border-color: var(--g-read-only-border);
    color: var(--g-read-only-text);
  }
</style>
