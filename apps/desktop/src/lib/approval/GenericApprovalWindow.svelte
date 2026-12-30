<script lang="ts">
  /**
   * GenericApprovalWindow — approval prompt for requests not owned by the send
   * flow (M6a): extension relay, agent MCP server, any other client.
   *
   * Renders only the engine's pending request. A request without a valid
   * 64-hex SHA-256 digest disables Sign and shows an inline alert. Sign is
   * hold-to-sign (one second) through the shared Button primitive; nothing
   * here animates and there is no CSS transition or animation.
   */
  import { onMount } from 'svelte';
  import Button from '../ui/Button.svelte';
  import {
    EXPIRED_TEXT,
    MISSING_DIGEST_TEXT,
    digestIsValid,
    digestShort,
    expirySecondsLeft,
    formatCountdown,
    type ApprovalRequest,
  } from '../send/sendModel';
  import { approvalWatch } from './approvalWatch.svelte';
  import { ESCAPE_PRIORITY, registerEscape } from '../shortcuts';

  interface Props {
    request: ApprovalRequest;
  }

  let { request }: Props = $props();

  let rejectButton: HTMLButtonElement | undefined = $state();
  let nowMs = $state(Date.now());
  let answered = $state(false);

  // Reset the one-shot answer latch when a different approval request binds.
  $effect(() => {
    request.id;
    answered = false;
  });

  let secondsLeft = $derived(expirySecondsLeft(request.created_at, nowMs));
  let expired = $derived(secondsLeft <= 0);
  let digestValid = $derived(digestIsValid(request.digest));
  let digestError = $derived(digestValid ? '' : MISSING_DIGEST_TEXT);
  let busy = $derived(approvalWatch.respondingId === request.id);
  let signDisabled = $derived(Boolean(busy) || expired || !digestValid || answered);
  let rejectDisabled = $derived(Boolean(busy) || answered);
  let summaryEntries = $derived(Object.entries(request.summary ?? {}));

  onMount(() => {
    // Focus starts on Reject: Sign needs an explicit Tab then a held Space/pointer.
    rejectButton?.focus();
    const timer = setInterval(() => {
      nowMs = Date.now();
    }, 1000);
    return () => clearInterval(timer);
  });

  async function sign(): Promise<void> {
    if (signDisabled) return;
    answered = true;
    try {
      await approvalWatch.respond(request.id, true);
    } catch {
      answered = false;
    }
  }

  async function reject(): Promise<void> {
    if (rejectDisabled) return;
    answered = true;
    try {
      await approvalWatch.respond(request.id, false);
    } catch {
      answered = false;
    }
  }

  // Escape = reject, but only while this approval is the top app-tier layer
  // (the shared Escape stack makes approval 100 > inspector 40 > step 20).
  $effect(() => {
    return registerEscape(() => {
      void reject();
    }, ESCAPE_PRIORITY.approval);
  });
</script>

<div class="approval-overlay" role="presentation">
  <div
    class="approval-window"
    role="dialog"
    aria-modal="true"
    aria-label="Approve request"
    data-testid="approval-window"
  >
    <header class="approval-head">
      <span class="origin-label">Approval requested</span>
      <h2>Approve request</h2>
    </header>

    <dl class="detail-rows">
      <div class="detail-row">
        <dt>Origin</dt>
        <dd class="mono" data-testid="approval-origin">{request.origin}</dd>
      </div>
      <div class="detail-row">
        <dt>Method</dt>
        <dd class="mono" data-testid="approval-method">{request.method}</dd>
      </div>
      <div class="detail-row">
        <dt>Description</dt>
        <dd data-testid="approval-description">{request.description}</dd>
      </div>
      <div class="detail-row">
        <dt>Digest</dt>
        <dd
          class="mono"
          data-testid="approval-digest"
          title={digestValid ? request.digest : undefined}
        >{digestValid ? digestShort(request.digest) : '—'}</dd>
      </div>
    </dl>

    {#if summaryEntries.length > 0}
      <dl class="summary-rows" data-testid="approval-summary">
        {#each summaryEntries as [key, value] (key)}
          <div class="detail-row">
            <dt class="mono">{key}</dt>
            <dd class="mono" data-testid="approval-summary-{key}">{value}</dd>
          </div>
        {/each}
      </dl>
    {/if}

    {#if expired}
      <p class="expired" role="alert" data-testid="approval-expired">{EXPIRED_TEXT}</p>
    {:else}
      <p class="countdown" data-testid="approval-countdown">{formatCountdown(secondsLeft)}</p>
    {/if}

    {#if digestError}
      <p class="error" role="alert" data-testid="approval-digest-error">{digestError}</p>
    {/if}

    <div class="actions">
      <button
        type="button"
        class="btn reject"
        data-testid="approval-reject"
        bind:this={rejectButton}
        disabled={rejectDisabled}
        onclick={() => void reject()}
      >
        Reject
      </button>
      <Button
        variant="primary"
        hold={true}
        holdms={1000}
        disabled={signDisabled}
        label="Sign"
        onclick={() => void sign()}
      />
    </div>
  </div>
</div>

<style>
  .approval-overlay {
    position: fixed;
    inset: 0;
    z-index: var(--g-z-approval);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--g-space-16);
    background: color-mix(in srgb, var(--g-canvas) 72%, transparent);
  }
  .approval-window {
    inline-size: min(480px, calc(100vw - 32px));
    max-block-size: calc(100vh - 32px);
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
    padding: var(--g-space-24);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-dialog);
  }
  .approval-head {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .origin-label {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-secondary);
    letter-spacing: 0.04em;
  }
  h2 {
    margin: 0;
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .detail-rows,
  .summary-rows {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  .summary-rows {
    padding-block-start: var(--g-space-12);
    border-block-start: 1px solid var(--g-hairline);
  }
  .detail-row {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: var(--g-space-16);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  dt {
    color: var(--g-text-secondary);
  }
  dd {
    margin: 0;
    color: var(--g-text-primary);
    font-variant-numeric: tabular-nums;
    text-align: end;
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: var(--g-font-mono, monospace);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .countdown {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
    font-variant-numeric: tabular-nums;
  }
  .expired,
  .error {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--g-space-8);
    margin-block-start: var(--g-space-8);
  }
  .btn {
    height: 36px;
    padding-inline: var(--g-space-16);
    border-radius: var(--g-radius-input);
    border: none;
    font-size: var(--g-type-small-size);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
  }
  .btn:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }
  .reject {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
  }
  @media (max-width: 599px) {
    .actions {
      flex-direction: column;
    }
    .btn {
      inline-size: 100%;
      height: 44px;
    }
  }
</style>
