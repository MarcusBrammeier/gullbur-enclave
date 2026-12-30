<script lang="ts">
  import Icon from '$lib/ui/Icon.svelte';
  import Callout from '$lib/ui/Callout.svelte';

  let {
    busy = false,
    error = '',
    oncreate,
    onrestore,
  }: {
    busy?: boolean;
    error?: string;
    oncreate: () => void;
    onrestore: () => void;
  } = $props();
</script>

<div class="step" data-testid="welcome-step">
  <p class="eyebrow">Gullbúr Enclave</p>
  <h1 id="onboarding-heading" tabindex="-1">Welcome</h1>
  <p class="lede">Create a new wallet or restore one from your recovery phrase.</p>

  <div class="choices">
    <button
      type="button"
      class="choice"
      data-testid="choose-create"
      aria-label="Create a new wallet"
      disabled={busy}
      onclick={oncreate}
    >
      <span class="choice-icon" aria-hidden="true"><Icon name="wallet" size={20} /></span>
      <span class="choice-body">
        <span class="choice-title">{busy ? 'Creating…' : 'Create a new wallet'}</span>
        <span class="choice-desc">Generate a fresh 24-word recovery phrase.</span>
      </span>
    </button>
    <button
      type="button"
      class="choice"
      data-testid="choose-restore"
      aria-label="Restore from seed"
      disabled={busy}
      onclick={onrestore}
    >
      <span class="choice-icon" aria-hidden="true"><Icon name="key" size={20} /></span>
      <span class="choice-body">
        <span class="choice-title">Restore from seed</span>
        <span class="choice-desc">Recover with a 12 or 24-word recovery phrase.</span>
      </span>
    </button>
  </div>

  <div data-testid="testnet-note">
    <Callout tone="info">
      Gullbúr starts in Testnet-Only mode. Mainnet requires accepting the beta warning in Settings →
      Networks.
    </Callout>
  </div>

  {#if error}
    <p class="error" role="alert" data-testid="welcome-error">{error}</p>
  {/if}
</div>

<style>
  .step {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .eyebrow {
    margin: 0;
    color: var(--g-accent-hover);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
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
  .choices {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--g-space-12);
  }
  @media (max-width: 599px) {
    .choices {
      grid-template-columns: 1fr;
    }
  }
  .choice {
    display: flex;
    align-items: flex-start;
    gap: var(--g-space-12);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    color: var(--g-text-primary);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    text-align: start;
    cursor: pointer;
    font-family: var(--g-font-sans);
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      border-color var(--g-dur-fast) var(--g-ease-std);
  }
  .choice:hover:not(:disabled) {
    background: var(--g-surface-2);
    border-color: var(--g-accent);
  }
  .choice:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .choice:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }
  .choice-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex: none;
    inline-size: var(--g-control-md);
    block-size: var(--g-control-md);
    background: var(--g-accent-subtle);
    color: var(--g-accent);
    border-radius: var(--g-radius-card);
  }
  .choice-body {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .choice-title {
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .choice-desc {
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
</style>
