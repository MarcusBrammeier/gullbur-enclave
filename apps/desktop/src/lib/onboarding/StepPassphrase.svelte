<script lang="ts">
  import Button from '$lib/ui/Button.svelte';
  import Field from '$lib/ui/Field.svelte';
  import Icon from '$lib/ui/Icon.svelte';
  import { passwordStrength } from './onboardingModel';

  let {
    password = $bindable(''),
    confirm = $bindable(''),
    error = '',
    onclearerror,
    onback,
    oncontinue,
  }: {
    password?: string;
    confirm?: string;
    error?: string;
    onclearerror?: () => void;
    onback: () => void;
    oncontinue: () => void;
  } = $props();

  let showPassword = $state(false);
  let showConfirm = $state(false);

  let strength = $derived(passwordStrength(password));
  let filledSegments = $derived(
    password.length === 0 ? 0 : strength === 'Strong' ? 4 : strength === 'Fair' ? 2 : 1,
  );
</script>

{#snippet passwordSuffix()}
  <button
    type="button"
    class="toggle"
    aria-label={showPassword ? 'Hide vault passphrase' : 'Show vault passphrase'}
    aria-pressed={showPassword ? 'true' : 'false'}
    data-testid="password-visibility"
    onclick={() => (showPassword = !showPassword)}
  >
    <Icon name={showPassword ? 'eyeOff' : 'eye'} size={16} />
  </button>
{/snippet}

{#snippet confirmSuffix()}
  <button
    type="button"
    class="toggle"
    aria-label={showConfirm ? 'Hide confirmation passphrase' : 'Show confirmation passphrase'}
    aria-pressed={showConfirm ? 'true' : 'false'}
    data-testid="confirm-visibility"
    onclick={() => (showConfirm = !showConfirm)}
  >
    <Icon name={showConfirm ? 'eyeOff' : 'eye'} size={16} />
  </button>
{/snippet}

<div class="step" data-testid="password-step">
  <h1 id="onboarding-heading" tabindex="-1">Vault Passphrase</h1>
  <p class="lede">
    Your BIP-39 passphrase derives the recovery seed that seals this vault. Choose something only
    you remember — there is no password reset.
  </p>

  <Field
    id="onboarding-password"
    label="Vault Passphrase (BIP-39)"
    type={showPassword ? 'text' : 'password'}
    autocomplete="new-password"
    bind:value={password}
    helper="Derives your recovery seed and seals the vault — it cannot be changed later without restoring. Optional, but strongly recommended."
    oninput={() => onclearerror?.()}
    suffix={passwordSuffix}
  />

  <div class="strength" data-testid="strength-meter" data-strength={strength.toLowerCase()}>
    <span class="strength-label">Strength: {strength}</span>
    <span class="strength-bars" aria-hidden="true">
      {#each [1, 2, 3, 4] as segment (segment)}
        <span class="bar" class:on={segment <= filledSegments}></span>
      {/each}
    </span>
  </div>

  <Field
    id="onboarding-confirm"
    label="Confirm vault passphrase"
    type={showConfirm ? 'text' : 'password'}
    autocomplete="new-password"
    bind:value={confirm}
    oninput={() => onclearerror?.()}
    suffix={confirmSuffix}
  />

  {#if error}
    <p class="error" role="alert" data-testid="password-error">{error}</p>
  {/if}

  <div class="actions row">
    <Button variant="secondary" label="Back" onclick={onback} />
    <Button variant="primary" label="Continue" onclick={oncontinue} />
  </div>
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
  .strength {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-12);
  }
  .strength-label {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .strength-bars {
    display: inline-flex;
    gap: var(--g-space-4);
  }
  .bar {
    inline-size: var(--g-space-24);
    block-size: var(--g-space-4);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-chip);
    transition: background-color var(--g-dur-fast) var(--g-ease-std);
  }
  .bar.on {
    background: var(--g-accent);
    border-color: var(--g-accent);
  }
  .error {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .actions {
    display: flex;
    gap: var(--g-space-12);
  }
  .actions :global(.btn) {
    flex: 1 1 auto;
    inline-size: 100%;
  }
  .toggle {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    block-size: 100%;
    padding-inline: var(--g-space-8);
    border: none;
    background: transparent;
    color: var(--g-text-secondary);
    cursor: pointer;
    border-start-end-radius: var(--g-radius-input);
    border-end-end-radius: var(--g-radius-input);
    transition: color var(--g-dur-fast) var(--g-ease-std);
  }
  .toggle:hover {
    color: var(--g-text-primary);
  }
  .toggle:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
</style>
