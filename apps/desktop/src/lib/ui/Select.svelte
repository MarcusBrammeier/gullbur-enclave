<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { SelectOption } from './types';
  import Icon from './Icon.svelte';

  let {
    id,
    label,
    value = $bindable(''),
    options = [],
    placeholder = '',
    error = '',
    helper = '',
    disabled = false,
    onchange,
    children,
  }: {
    id: string;
    label: string;
    value?: string;
    options?: SelectOption[];
    placeholder?: string;
    error?: string;
    helper?: string;
    disabled?: boolean;
    onchange?: (value: string) => void;
    children?: Snippet;
  } = $props();

  const describedBy = $derived(
    [error ? `${id}-error` : '', helper ? `${id}-helper` : ''].filter(Boolean).join(' ') || undefined,
  );
</script>

<div class="field">
  <label for={id}>{label}</label>
  <div class="select-wrap" class:invalid={!!error}>
    <select
      {id}
      bind:value
      {disabled}
      aria-invalid={error ? 'true' : undefined}
      aria-describedby={describedBy}
      onchange={(e) => onchange?.((e.currentTarget as HTMLSelectElement).value)}
    >
      {#if placeholder}<option value="" disabled>{placeholder}</option>{/if}
      {#if children}
        {@render children()}
      {:else}
        {#each options as opt (opt.value)}
          <option value={opt.value} disabled={opt.disabled}>{opt.label}</option>
        {/each}
      {/if}
    </select>
    <span class="chev" aria-hidden="true">
      <Icon name="chevronDown" size={14} />
    </span>
  </div>
  {#if error}<p class="error" id="{id}-error" role="alert">{error}</p>{/if}
  {#if helper}<p class="helper" id="{id}-helper">{helper}</p>{/if}
</div>

<style>
  .field {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    font-family: var(--g-font-sans);
  }
  label {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-secondary);
  }
  .select-wrap {
    position: relative;
    display: flex;
    align-items: center;
  }
  select {
    inline-size: 100%;
    block-size: var(--g-control-md);
    padding: 0 var(--g-space-32) 0 var(--g-space-12);
    appearance: none;
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    cursor: pointer;
    transition:
      border-color var(--g-dur-fast) var(--g-ease-std),
      background-color var(--g-dur-fast) var(--g-ease-std);
  }
  select:hover:not(:disabled) {
    background: var(--g-surface-hover);
  }
  select:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  select:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }
  .select-wrap.invalid select {
    border-color: var(--g-critical);
  }
  .chev {
    position: absolute;
    inset-inline-end: var(--g-space-12);
    display: inline-flex;
    pointer-events: none;
    color: var(--g-text-tertiary);
  }
  .error {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .helper {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-tertiary);
  }
</style>
