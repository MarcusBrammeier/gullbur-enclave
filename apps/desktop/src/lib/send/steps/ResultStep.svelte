<script lang="ts">
  import { onDestroy } from 'svelte';
  import CopyButton from '$lib/ui/CopyButton.svelte';
  import { EXPIRED_TEXT } from '../sendModel';

  let {
    phase,
    txid = '',
    failure = '',
    failureDetails = '',
    symbol = '',
    amount = '',
    onanother,
    onback,
  }: {
    phase: 'success' | 'expired' | 'error';
    txid?: string;
    failure?: string;
    failureDetails?: string;
    symbol?: string;
    amount?: string;
    onanother: () => void;
    onback: () => void;
  } = $props();

  let copiedDetails = $state(false);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;

  onDestroy(() => {
    if (copyTimer) clearTimeout(copyTimer);
  });

  async function copyDetails(): Promise<void> {
    try {
      if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
        throw new Error('Clipboard unavailable');
      }
      await navigator.clipboard.writeText(failureDetails || failure);
      copiedDetails = true;
      if (copyTimer) clearTimeout(copyTimer);
      copyTimer = setTimeout(() => {
        copiedDetails = false;
        copyTimer = null;
      }, 2000);
    } catch {
      copiedDetails = false;
    }
  }
</script>

{#if phase === 'success'}
  <section class="result-panel" data-testid="send-success">
    <div class="success-mark" aria-hidden="true">
      <svg viewBox="0 0 24 24" width="40" height="40" fill="none" data-testid="result-check">
        <circle class="check-ring" cx="12" cy="12" r="10.5" />
        <path class="check-path" d="M6.5 12.5l3.8 3.8L17.8 8" />
      </svg>
    </div>
    <h2>Sent</h2>
    {#if amount && symbol}
      <p class="result-lede" data-testid="send-result-amount">{amount} {symbol} sent.</p>
    {/if}
    <div class="txid-block">
      <p class="result-label">Transaction ID</p>
      <p class="mono txid" data-testid="send-txid">{txid}</p>
      <CopyButton value={txid} label="Copy TXID" />
    </div>
    <div class="result-links">
      <a class="link" href="/activity" data-testid="view-activity">View in Activity</a>
      <button type="button" class="btn secondary" data-testid="send-another" onclick={onanother}>
        Send another
      </button>
    </div>
  </section>
{:else if phase === 'expired'}
  <section class="result-panel" data-testid="send-expired">
    <p class="inline-error" role="alert">{EXPIRED_TEXT}</p>
    <div class="result-links">
      <button type="button" class="btn secondary" data-testid="send-another" onclick={onanother}>
        Send another
      </button>
    </div>
  </section>
{:else}
  <section class="result-panel" data-testid="send-error">
    <p class="inline-error" role="alert" data-testid="send-error-text">{failure}</p>
    <div class="result-links">
      <button
        type="button"
        class="btn secondary"
        data-testid="copy-details"
        onclick={() => void copyDetails()}
      >
        {copiedDetails ? 'Copied' : 'Copy details'}
      </button>
      <button type="button" class="btn secondary" data-testid="error-back" onclick={onback}>
        Back to Review
      </button>
    </div>
  </section>
{/if}

<style>
  .result-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  h2 {
    margin: 0;
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .success-mark {
    color: var(--g-trust-verified);
  }
  .check-ring {
    stroke: var(--g-trust-verified);
    stroke-width: 1.5;
    opacity: 0.35;
  }
  .check-path {
    stroke: currentColor;
    stroke-width: 2;
    stroke-linecap: round;
    stroke-linejoin: round;
    stroke-dasharray: 40;
    stroke-dashoffset: 40;
    animation: check-draw var(--g-dur-celebrate) var(--g-ease-out) forwards;
  }
  @keyframes check-draw {
    to {
      stroke-dashoffset: 0;
    }
  }
  .result-lede,
  .result-label {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .txid-block {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--g-space-8);
  }
  .mono {
    font-family: var(--g-font-mono, monospace);
  }
  .txid {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-primary);
    overflow-wrap: anywhere;
  }
  .inline-error {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .result-links {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
    flex-wrap: wrap;
  }
  .link {
    color: var(--g-accent);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  .btn {
    block-size: var(--g-control-md);
    padding-inline: var(--g-space-16);
    border-radius: var(--g-radius-button);
    border: 1px solid transparent;
    font-family: var(--g-font-sans);
    font-size: var(--g-type-small-size);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
  }
  .btn:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .btn.secondary {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border-color: var(--g-hairline);
  }
  @media (prefers-reduced-motion: reduce) {
    .check-path {
      animation-name: none;
      stroke-dashoffset: 0;
    }
  }
  :global([data-motion='reduced']) .check-path {
    animation-name: none;
    stroke-dashoffset: 0;
  }
</style>
