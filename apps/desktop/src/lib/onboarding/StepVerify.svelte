<script lang="ts">
  import Button from '$lib/ui/Button.svelte';
  import Kbd from '$lib/ui/Kbd.svelte';
  import type { VerifyChallenge } from './onboardingModel';

  let {
    challenges = [],
    index = 0,
    error = '',
    done = false,
    onpick,
    onback,
    oncontinue,
  }: {
    challenges?: VerifyChallenge[];
    index?: number;
    error?: string;
    done?: boolean;
    onpick: (choiceIndex: number) => void;
    onback: () => void;
    oncontinue: () => void;
  } = $props();

  let current = $derived(index < challenges.length ? challenges[index] : null);
</script>

<div class="step" data-testid="verify-step">
  <h1 id="onboarding-heading" tabindex="-1">Verify your recovery phrase</h1>
  <p class="lede">Pick the correct word for each position. Press 1–4 to choose.</p>

  {#if current}
    <p class="verify-progress" data-testid="verify-progress">
      Word {index + 1} of {challenges.length}
    </p>
    <p class="verify-prompt" data-testid="verify-prompt">
      Word #{current.index + 1}
    </p>
    <div class="verify-choices" role="group" aria-label="Word choices">
      {#each current.choices as choice, i (i)}
        <button
          type="button"
          class="verify-choice"
          data-testid="verify-choice-{i}"
          onclick={() => onpick(i)}
        >
          <Kbd keys={String(i + 1)} />
          <span class="choice-word">{choice}</span>
        </button>
      {/each}
    </div>
    {#if error}
      <p class="error" role="alert" data-testid="verify-error">{error}</p>
    {/if}
  {:else}
    <p class="verify-complete" data-testid="verify-complete">All three words match.</p>
  {/if}

  <div class="actions row">
    <Button variant="secondary" label="Back" onclick={onback} />
    <Button variant="primary" label="Continue" disabled={!done} onclick={oncontinue} />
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
  .verify-progress {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-normal);
  }
  .verify-prompt {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
  }
  .verify-choices {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--g-space-8);
  }
  .verify-choice {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    padding: var(--g-space-12);
    background: var(--g-surface-1);
    color: var(--g-text-primary);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    cursor: pointer;
    text-align: start;
    font-family: var(--g-font-sans);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-weight: var(--g-weight-normal);
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      border-color var(--g-dur-fast) var(--g-ease-std);
  }
  .verify-choice:hover {
    background: var(--g-surface-2);
  }
  .verify-choice:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .choice-word {
    font-family: var(--g-font-mono);
  }
  .error {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .verify-complete {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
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
