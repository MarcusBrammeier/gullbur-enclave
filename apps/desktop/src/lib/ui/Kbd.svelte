<script lang="ts">
  import type { Snippet } from 'svelte';

  let {
    keys = '',
    label = '',
    children,
  }: {
    keys?: string;
    label?: string;
    children?: Snippet;
  } = $props();
</script>

<kbd aria-label={label || undefined}>
  {#if children}{@render children()}{:else}{keys}{/if}
</kbd>

<style>
  kbd {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-inline-size: 20px;
    min-block-size: 20px;
    padding: 0 var(--g-space-4);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-chip);
    background: var(--g-surface-2);
    box-shadow: var(--g-shadow-sm);
    color: var(--g-text-secondary);
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
</style>
