<script lang="ts">
  import Button from '$lib/ui/Button.svelte';
  import ReadinessSummary from './ReadinessSummary.svelte';

  let {
    busy = false,
    error = '',
    ready = false,
    onretry,
    onfinish,
  }: {
    busy?: boolean;
    error?: string;
    ready?: boolean;
    onretry: () => void;
    onfinish: () => void;
  } = $props();
</script>

<div class="step" data-testid="ready-step">
  <h1 id="onboarding-heading" tabindex="-1">Wallet ready</h1>
  <p class="lede">
    Review what this release can do for each chain before you receive funds.
  </p>

  <ReadinessSummary />

  {#if busy}
    <p class="status" role="status" data-testid="ready-busy">Setting up your wallet…</p>
  {:else if error}
    <p class="error" role="alert" data-testid="ready-error">{error}</p>
    <div class="actions">
      <Button variant="primary" label="Try again" onclick={onretry} />
    </div>
  {:else if ready}
    <p class="ready-note" data-testid="ready-note">
      Your wallet is ready. You can now receive funds.
    </p>
    <div class="actions">
      <Button variant="primary" label="Continue to wallet" onclick={onfinish} />
    </div>
  {/if}

  <p class="testnet-note" data-testid="ready-testnet-note">
    Starts in Testnet-Only mode — mainnet requires accepting the beta warning in Settings → Networks.
  </p>
</div>

<style>
  .step {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  h1 {
    margin: 0;
    font-size: var(--g-type-heading-size);
    line-height: var(--g-type-heading-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .lede {
    margin: 0;
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    color: var(--g-text-secondary);
  }
  .status {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .error {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .ready-note {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .testnet-note {
    margin: 0;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-tertiary);
  }
  .actions {
    display: flex;
    gap: var(--g-space-12);
  }
  .actions :global(.btn) {
    flex: 1 1 auto;
    inline-size: 100%;
  }
</style>
