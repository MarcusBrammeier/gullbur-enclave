<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import type { IconName } from './icons';

  type Tone = 'info' | 'warn' | 'error' | 'success';

  let {
    tone = 'info' as Tone,
    title = '',
    role,
    children,
  }: {
    tone?: Tone;
    title?: string;
    role?: 'alert' | 'status' | 'note' | null;
    children?: Snippet;
  } = $props();

  const ICONS: Record<Tone, IconName> = {
    info: 'info',
    warn: 'alertTriangle',
    error: 'alertCircle',
    success: 'checkCircle',
  };
  const resolvedRole = $derived(role === undefined ? (tone === 'error' ? 'alert' : 'status') : role);
</script>

<div class="callout {tone}" role={resolvedRole}>
  <span class="glyph" aria-hidden="true">
    <Icon name={ICONS[tone]} size={16} />
  </span>
  <div class="content">
    {#if title}<p class="title">{title}</p>{/if}
    {#if children}<div class="body">{@render children()}</div>{/if}
  </div>
</div>

<style>
  .callout {
    display: flex;
    align-items: flex-start;
    gap: var(--g-space-8);
    padding: var(--g-space-12);
    border: 1px solid var(--g-hairline);
    border-inline-start-width: 2px;
    border-radius: var(--g-radius-input);
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
  }
  .glyph {
    display: inline-flex;
    flex: none;
    margin-block-start: 1px;
  }
  .content {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .title {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .body {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .info {
    background: var(--g-accent-subtle);
    border-inline-start-color: var(--g-accent);
  }
  .info .glyph {
    color: var(--g-accent);
  }
  .warn {
    background: var(--g-warn-subtle);
    border-inline-start-color: var(--g-warn);
  }
  .warn .glyph {
    color: var(--g-warn);
  }
  .error {
    background: var(--g-critical-subtle);
    border-inline-start-color: var(--g-critical);
  }
  .error .glyph {
    color: var(--g-critical);
  }
  .success {
    background: var(--g-verified-subtle);
    border-inline-start-color: var(--g-trust-verified);
  }
  .success .glyph {
    color: var(--g-trust-verified);
  }
</style>
