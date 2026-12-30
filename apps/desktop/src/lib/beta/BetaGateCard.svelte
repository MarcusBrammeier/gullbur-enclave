<script lang="ts">
  /**
   * Beta gate settings section (Capabilities screen): status, shared notice
   * text, and the toggle. Enabling mainnet does not persist here — it routes
   * to the separate `/beta-gate` confirmation page, where only Confirm calls
   * `vault.set_beta_gate {acknowledged: true}`.
   */
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { Button } from '../ui';
  import {
    betaGate,
    ENABLE_MAINNET_LABEL,
    ensureBetaGateLoaded,
    REENABLE_WARNINGS_LABEL,
    reenableBetaWarnings,
  } from './betaGate.svelte';

  let busy = $state(false);

  onMount(() => {
    void ensureBetaGateLoaded();
  });

  function enableMainnet(): void {
    void goto('/beta-gate');
  }

  async function reenable(): Promise<void> {
    if (busy) return;
    busy = true;
    try {
      await reenableBetaWarnings();
    } finally {
      busy = false;
    }
  }
</script>

<section class="beta-gate" data-testid="beta-gate-card" aria-label="Beta gate">
  <h2 class="card-title">Beta gate</h2>
  <p class="lede" data-testid="beta-gate-status">
    {#if betaGate.mainnet_acknowledged}
      Mainnet is enabled — you have acknowledged the beta warning.
    {:else}
      Mainnet is behind the beta warning. Test networks and the local regtest devnet are always
      available.
    {/if}
  </p>
  <p class="notice" data-testid="beta-gate-notice">{betaGate.notice}</p>

  <div class="actions">
    {#if betaGate.mainnet_acknowledged}
      <Button
        label={REENABLE_WARNINGS_LABEL}
        variant="secondary"
        disabled={busy}
        onclick={() => void reenable()}
      />
    {:else}
      <Button label={ENABLE_MAINNET_LABEL} disabled={busy} onclick={enableMainnet} />
    {/if}
  </div>

  {#if betaGate.error}
    <p class="error" role="alert" data-testid="beta-gate-error">{betaGate.error}</p>
  {/if}
</section>

<style>
  .beta-gate {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    margin-block-start: var(--g-space-24);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .card-title {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
  }
  .lede {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .notice {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .actions {
    display: flex;
    gap: var(--g-space-8);
  }
  .error {
    margin: 0;
    color: var(--g-critical);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
</style>
