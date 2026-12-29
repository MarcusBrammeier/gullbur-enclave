<script lang="ts">
  import Icon from './Icon.svelte';
  import type { SegmentedOption } from './types';

  let {
    options,
    value = $bindable(''),
    label = '',
    ariaLabel = '',
    disabled = false,
  }: {
    options: SegmentedOption[];
    value?: string;
    label?: string;
    ariaLabel?: string;
    disabled?: boolean;
  } = $props();

  let group: HTMLDivElement | undefined = $state();

  function select(next: string) {
    if (disabled) return;
    value = next;
  }

  function focusIndex(index: number) {
    const buttons = group?.querySelectorAll<HTMLButtonElement>('[role="radio"]');
    buttons?.[index]?.focus();
  }

  function onkeydown(e: KeyboardEvent, index: number) {
    if (disabled || options.length === 0) return;
    const last = options.length - 1;
    let next = index;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
      next = index === last ? 0 : index + 1;
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
      next = index === 0 ? last : index - 1;
    } else if (e.key === 'Home') {
      next = 0;
    } else if (e.key === 'End') {
      next = last;
    } else {
      return;
    }
    e.preventDefault();
    const option = options[next];
    if (!option || option.disabled) return;
    value = option.value;
    focusIndex(next);
  }
</script>

<div class="segmented" role="radiogroup" aria-label={ariaLabel || label || undefined} bind:this={group}>
  {#each options as option, index (option.value)}
    <button
      type="button"
      role="radio"
      class="seg"
      class:active={option.value === value}
      aria-checked={option.value === value ? 'true' : 'false'}
      tabindex={option.value === value ? 0 : -1}
      disabled={disabled || option.disabled}
      onclick={() => select(option.value)}
      onkeydown={(e) => onkeydown(e, index)}
    >
      {#if option.icon}<Icon name={option.icon} size={14} />{/if}
      <span>{option.label}</span>
    </button>
  {/each}
</div>

<style>
  .segmented {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 2px;
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    font-family: var(--g-font-sans);
  }
  .seg {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-4);
    block-size: var(--g-control-sm);
    padding: 0 var(--g-space-12);
    border: 1px solid transparent;
    border-radius: var(--g-radius-chip);
    background: transparent;
    color: var(--g-text-secondary);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      color var(--g-dur-fast) var(--g-ease-std);
  }
  .seg:hover:not(:disabled):not(.active) {
    background: var(--g-surface-hover);
    color: var(--g-text-primary);
  }
  .seg.active {
    background: var(--g-accent-subtle);
    color: var(--g-text-primary);
    border-color: var(--g-hairline);
  }
  .seg:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .seg:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }
</style>
