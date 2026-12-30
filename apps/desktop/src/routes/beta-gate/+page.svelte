<script lang="ts">
  /**
   * Separate beta-gate confirmation page (P2c polish).
   *
   * Shows the full warning again and is the only place that calls
   * `vault.set_beta_gate {acknowledged: true}` — reached from the Beta gate
   * card and from the warning dialog's "Do not warn me again" path.
   *
   * Polish: status icon, explicit mainnet risk copy, busy label on Confirm,
   * Escape returns without persisting, and focus lands on the heading.
   */
  import { onMount, tick } from 'svelte';
  import { goto } from '$app/navigation';
  import { Button } from '$lib/ui';
  import Icon from '$lib/ui/Icon.svelte';
  import {
    BETA_NOTICE,
    betaGate,
    CONFIRM_MAINNET_LABEL,
    confirmBetaGate,
    loadBetaGate,
  } from '$lib/beta/betaGate.svelte';

  let busy = $state(false);
  let confirmedNow = $state(false);
  let heading: HTMLHeadingElement | undefined = $state();
  let acknowledged = $derived(confirmedNow || betaGate.mainnet_acknowledged);

  onMount(() => {
    void loadBetaGate();
    void tick().then(() => {
      heading?.focus({ preventScroll: true });
    });
    const onKeydown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented || busy) return;
      event.preventDefault();
      back();
    };
    window.addEventListener('keydown', onKeydown);
    return () => window.removeEventListener('keydown', onKeydown);
  });

  async function handleConfirm(): Promise<void> {
    if (busy) return;
    busy = true;
    try {
      const ok = await confirmBetaGate();
      if (ok) {
        confirmedNow = true;
        void tick().then(() => {
          heading?.focus({ preventScroll: true });
        });
      }
    } finally {
      busy = false;
    }
  }

  function back(): void {
    void goto('/capabilities');
  }
</script>

<div class="beta-gate-confirm" data-testid="beta-gate-confirm-page">
  <header class="page-header" data-testid="page-header">
    <span
      class="status-icon"
      class:confirmed={acknowledged}
      data-testid="beta-gate-status-icon"
      data-state={acknowledged ? 'confirmed' : 'warning'}
      aria-hidden="true"
    >
      <Icon name={acknowledged ? 'checkCircle' : 'alertTriangle'} size={24} />
    </span>
    <div class="heading-copy">
      <h1 tabindex="-1" bind:this={heading}>
        {acknowledged ? 'Mainnet enabled (beta)' : 'Enable mainnet (beta)'}
      </h1>
      <p class="lede" data-testid="beta-gate-lede">
        {#if acknowledged}
          The beta warning is acknowledged for mainnet operations on this device.
        {:else}
          This screen is the only place that saves the mainnet beta acknowledgement.
        {/if}
      </p>
    </div>
  </header>

  {#if acknowledged}
    <section
      class="card confirmed-card"
      role="status"
      aria-live="polite"
      data-testid="beta-gate-confirmed"
    >
      <p class="confirmed">
        Mainnet is enabled. You have acknowledged the beta warning — mainnet operations will no
        longer show the warning dialog until you re-enable warnings.
      </p>
      <p class="notice">{betaGate.notice}</p>
      <div class="actions">
        <Button label="Back to Capabilities" onclick={back} />
      </div>
    </section>
  {:else}
    <section class="card">
      <p class="warning" data-testid="beta-gate-confirm-notice">
        {betaGate.notice || BETA_NOTICE}
      </p>
      <div class="risk" data-testid="beta-gate-risk">
        <p class="risk-title">Mainnet lets you move real funds</p>
        <p class="detail">
          Confirm only if you understand Gullbúr Enclave is beta software under active development
          and you accept the risk to real funds. This acknowledgement does not turn off testnet-only
          mode — both gates must be open for mainnet operations.
        </p>
      </div>
      <div class="actions">
        <Button label="Cancel" variant="secondary" disabled={busy} onclick={back} />
        <Button
          label={busy ? 'Confirming…' : CONFIRM_MAINNET_LABEL}
          busy={busy}
          disabled={busy}
          onclick={() => void handleConfirm()}
        />
      </div>
      {#if betaGate.error}
        <p class="error" role="alert" data-testid="beta-gate-confirm-error">{betaGate.error}</p>
      {/if}
    </section>
  {/if}
</div>

<style>
  .beta-gate-confirm {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
    max-inline-size: 560px;
  }
  .page-header {
    display: flex;
    align-items: flex-start;
    gap: var(--g-space-12);
    margin-block-end: var(--g-space-8);
  }
  .status-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex: none;
    inline-size: 40px;
    block-size: 40px;
    border-radius: var(--g-radius-card);
    background: var(--g-warn-subtle);
    color: var(--g-warn);
  }
  .status-icon.confirmed {
    background: var(--g-verified-subtle);
    color: var(--g-trust-verified);
  }
  .heading-copy {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  h1 {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-heading-size);
    line-height: var(--g-type-heading-line);
    font-weight: var(--g-weight-semibold);
  }
  h1:focus {
    outline: none;
  }
  .lede {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .card {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .warning,
  .confirmed,
  .notice,
  .detail {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  .risk {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    padding: var(--g-space-12);
    background: var(--g-critical-subtle);
    border: 1px solid var(--g-hairline);
    border-inline-start: 2px solid var(--g-critical);
    border-radius: var(--g-radius-input);
  }
  .risk-title {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-semibold);
  }
  .detail,
  .notice {
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--g-space-8);
  }
  .error {
    margin: 0;
    color: var(--g-critical);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
</style>
