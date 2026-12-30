<script lang="ts">
  import { onDestroy } from 'svelte';
  import Icon from './Icon.svelte';
  import { pushError } from '$lib/toasts.svelte';

  let {
    value,
    label = 'Copy',
    copiedLabel = 'Copied',
    iconOnly = false,
    ariaLabel = '',
    size = 'sm' as 'sm' | 'md',
    variant = 'secondary' as 'secondary' | 'ghost',
  }: {
    value: string;
    label?: string;
    copiedLabel?: string;
    iconOnly?: boolean;
    ariaLabel?: string;
    size?: 'sm' | 'md';
    variant?: 'secondary' | 'ghost';
  } = $props();

  let copied = $state(false);
  let timer: ReturnType<typeof setTimeout> | null = null;

  onDestroy(() => {
    if (timer) clearTimeout(timer);
  });

  async function copy() {
    try {
      if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
        throw new Error('Clipboard unavailable');
      }
      await navigator.clipboard.writeText(value);
      copied = true;
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        copied = false;
        timer = null;
      }, 2000);
    } catch {
      copied = false;
      pushError('Could not copy to clipboard.');
    }
  }
</script>

<span class="copy">
  <button
    type="button"
    class="copy-btn {variant} {size}"
    aria-label={iconOnly ? ariaLabel || label : ariaLabel || undefined}
    onclick={copy}
  >
    <Icon name={copied ? 'check' : 'copy'} size={size === 'sm' ? 14 : 16} />
    {#if !iconOnly}<span class="text">{copied ? copiedLabel : label}</span>{/if}
  </button>
  <span class="sr" aria-live="polite">{copied ? 'Copied to clipboard' : ''}</span>
</span>

<style>
  .copy {
    display: inline-flex;
    align-items: center;
  }
  .copy-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: var(--g-space-4);
    min-block-size: var(--g-control-sm);
    padding: 0 var(--g-space-8);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-button);
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      border-color var(--g-dur-fast) var(--g-ease-std),
      transform var(--g-dur-fast) var(--g-ease-std);
  }
  .copy-btn.md {
    min-block-size: var(--g-control-md);
    padding: 0 var(--g-space-12);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .copy-btn:hover {
    background: var(--g-surface-hover);
  }
  .copy-btn:active {
    transform: translateY(1px);
  }
  .copy-btn.ghost {
    background: transparent;
    border-color: transparent;
  }
  .copy-btn.ghost:hover {
    background: var(--g-surface-2);
  }
  .copy-btn:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .sr {
    position: absolute;
    inline-size: 1px;
    block-size: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }
</style>
