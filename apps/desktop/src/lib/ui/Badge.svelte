<script lang="ts">
  import type { Snippet } from 'svelte';

  type Tone = 'neutral' | 'accent' | 'verified' | 'warn' | 'critical' | 'readonly';

  let {
    tone = 'neutral' as Tone,
    label = '',
    children,
  }: {
    tone?: Tone;
    label?: string;
    children?: Snippet;
  } = $props();
</script>

<span class="badge {tone}">
  {#if children}{@render children()}{:else}{label}{/if}
</span>

<style>
  .badge {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-4);
    min-block-size: 20px;
    padding: 0 var(--g-space-8);
    border: 1px solid transparent;
    border-radius: var(--g-radius-chip);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    white-space: nowrap;
  }
  .neutral {
    background: var(--g-surface-2);
    color: var(--g-text-secondary);
    border-color: var(--g-hairline);
  }
  .accent {
    background: var(--g-accent-subtle);
    color: var(--g-accent);
  }
  .verified {
    background: var(--g-verified-subtle);
    color: var(--g-trust-verified);
  }
  .warn {
    background: var(--g-warn-subtle);
    color: var(--g-warn);
  }
  .critical {
    background: var(--g-critical-subtle);
    color: var(--g-critical);
  }
  .readonly {
    background: transparent;
    color: var(--g-read-only-text);
    border-color: var(--g-read-only-border);
  }
</style>
