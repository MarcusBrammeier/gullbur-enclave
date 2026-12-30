<script lang="ts">
  import Skeleton from '$lib/ui/Skeleton.svelte';
  import type { FeeEstimate } from '$lib/types';
  import { addDecimals, feeToDecimal, type FeeLevel } from '../sendModel';
  import './feeStep.css';

  let {
    estimates = [],
    level = 'medium' as FeeLevel,
    loading = false,
    error = '',
    symbol = '',
    amount = '',
    isToken = false,
    fee = '',
    onselect,
    onretry,
    onback,
    oncontinue,
  }: {
    estimates?: FeeEstimate[];
    level?: FeeLevel;
    loading?: boolean;
    error?: string;
    symbol?: string;
    amount?: string;
    isToken?: boolean;
    fee?: string;
    onselect: (level: FeeLevel) => void;
    onretry: () => void;
    onback: () => void;
    oncontinue: () => void;
  } = $props();

  const FEE_LEVELS: readonly FeeLevel[] = ['slow', 'medium', 'fast'];
  const FEE_LABELS: Record<FeeLevel, string> = { slow: 'Slow', medium: 'Medium', fast: 'Fast' };

  let groupEl: HTMLDivElement | undefined = $state();

  let selectedLevel = $derived(
    estimates.some((estimate) => estimate.level === level)
      ? level
      : (estimates.find((estimate) => estimate.level === 'medium')?.level ??
          estimates[0]?.level ??
          level),
  );
  let showSkeleton = $derived(loading && estimates.length === 0);

  function estimateFor(target: FeeLevel): FeeEstimate | undefined {
    return estimates.find((estimate) => estimate.level === target);
  }

  function focusLevel(target: FeeLevel): void {
    const button = groupEl?.querySelector<HTMLButtonElement>(`[data-testid="fee-${target}"]`);
    button?.focus();
  }

  function onRadioKeydown(event: KeyboardEvent, current: FeeLevel): void {
    const keys = ['ArrowDown', 'ArrowRight', 'ArrowUp', 'ArrowLeft', 'Home', 'End'];
    if (!keys.includes(event.key)) return;
    const available = FEE_LEVELS.filter((item) => Boolean(estimateFor(item)));
    if (available.length === 0) return;
    event.preventDefault();
    const index = available.indexOf(current);
    let nextIndex = index;
    if (event.key === 'ArrowDown' || event.key === 'ArrowRight') nextIndex = (index + 1) % available.length;
    else if (event.key === 'ArrowUp' || event.key === 'ArrowLeft') nextIndex = (index - 1 + available.length) % available.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = available.length - 1;
    const next = available[nextIndex];
    if (!next) return;
    onselect(next);
    focusLevel(next);
  }

  function totalFor(feeValue: string): string {
    if (isToken) return '';
    return addDecimals(amount.trim(), feeValue);
  }
</script>

<section class="fee-step" data-testid="step-fee">
  <h2 class="question">Which fee?</h2>

  {#if showSkeleton}
    <div class="fee-options" data-testid="fee-skeleton" aria-hidden="true">
      {#each FEE_LEVELS as item (item)}
        <div class="fee-option skeleton-card">
          <Skeleton width="72px" height="16px" radius="chip" />
          <Skeleton width="120px" height="16px" radius="chip" />
        </div>
      {/each}
    </div>
  {:else}
    <div class="fee-options" role="radiogroup" aria-label="Fee level" bind:this={groupEl}>
      {#each FEE_LEVELS as item (item)}
        {@const estimate = estimateFor(item)}
        {@const feeValue = estimate ? feeToDecimal(estimate.fee) : ''}
        <button
          type="button"
          role="radio"
          aria-checked={selectedLevel === item}
          class="fee-option"
          class:selected={selectedLevel === item}
          data-testid="fee-{item}"
          tabindex={selectedLevel === item && estimate ? 0 : -1}
          disabled={!estimate}
          onclick={() => onselect(item)}
          onkeydown={(event) => onRadioKeydown(event, item)}
        >
          <span class="fee-name">{FEE_LABELS[item]}</span>
          {#if estimate}
            <span class="fee-value">{feeValue} {symbol}</span>
            {#if estimate.estimatedTime}
              <span class="fee-time">{estimate.estimatedTime}</span>
            {/if}
            {#if totalFor(feeValue)}
              <span class="fee-total" data-testid="fee-total-{item}">Total {totalFor(feeValue)} {symbol}</span>
            {/if}
          {/if}
        </button>
      {/each}
    </div>
  {/if}

  {#if error}
    <p class="inline-error" role="alert" data-testid="fee-error">{error}</p>
    <div class="retry-row">
      <button type="button" class="btn ghost" data-testid="fee-retry" onclick={onretry}>Retry</button>
    </div>
  {/if}

  <div class="actions">
    <button type="button" class="btn secondary" data-testid="fee-back" onclick={onback}>Back</button>
    <button
      type="button"
      class="btn primary"
      data-testid="fee-continue"
      disabled={!fee || loading}
      onclick={oncontinue}
    >
      Continue
    </button>
  </div>
</section>
