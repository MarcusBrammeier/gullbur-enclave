<script lang="ts">
  import type { Snippet } from 'svelte';
  import { fly } from 'svelte/transition';
  import { motionMs } from './motion';

  let {
    step,
    index,
    total,
    direction = 'forward' as 'forward' | 'back',
    children,
  }: {
    step: string;
    index: number;
    total: number;
    direction?: 'forward' | 'back';
    children?: Snippet;
  } = $props();

  let duration = $derived(motionMs('--g-dur-base'));
  let fraction = $derived(total > 0 ? Math.min(1, index / total) : 0);
</script>

<div class="onboarding-page" data-testid="onboarding-page" data-step={step}>
  <section
    class="onboarding-column"
    data-testid="onboarding-column"
    aria-labelledby="onboarding-heading"
  >
    <header class="progress-row">
      <span class="step-count" data-testid="step-progress">Step {index} of {total}</span>
      <div
        class="progress-track"
        role="progressbar"
        aria-label="Onboarding progress"
        aria-valuemin="1"
        aria-valuemax={total}
        aria-valuenow={index}
        data-testid="progress-bar"
      >
        <div class="progress-fill" style={`transform: scaleX(${fraction});`}></div>
      </div>
    </header>

    {#key step}
      {#if step === 'seed'}
        <!-- Zero motion while the recovery phrase is under inspection. -->
        <div class="step-view" data-motion="off">
          {@render children?.()}
        </div>
      {:else}
        <div
          class="step-view"
          in:fly={{ x: direction === 'back' ? -16 : 16, duration, opacity: 0 }}
        >
          {@render children?.()}
        </div>
      {/if}
    {/key}
  </section>
</div>

<style>
  .onboarding-page {
    display: flex;
    justify-content: center;
    inline-size: 100%;
  }
  .onboarding-column {
    inline-size: 100%;
    max-inline-size: 560px;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-24);
    padding-block: var(--g-space-24);
  }
  .progress-row {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .step-count {
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-tertiary);
    font-variant-numeric: tabular-nums;
  }
  .progress-track {
    position: relative;
    block-size: var(--g-space-4);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-chip);
    overflow: hidden;
  }
  .progress-fill {
    position: absolute;
    inset: 0;
    background: var(--g-accent);
    transform-origin: left center;
    transition: transform var(--g-dur-base) var(--g-ease-out);
  }
  .step-view {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
    min-inline-size: 0;
  }
  .step-view :global(#onboarding-heading:focus) {
    outline: none;
  }
</style>
