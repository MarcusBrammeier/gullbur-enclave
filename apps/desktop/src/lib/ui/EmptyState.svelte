<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import type { IconName } from './icons';

  let {
    title,
    description = '',
    icon = 'folder' as IconName,
    children,
  }: {
    title: string;
    description?: string;
    icon?: IconName;
    /** Optional action row (usually one primary Button). */
    children?: Snippet;
  } = $props();
</script>

<div class="empty">
  <span class="glyph" aria-hidden="true">
    <Icon name={icon} size={20} />
  </span>
  <h3>{title}</h3>
  {#if description}<p class="desc">{description}</p>{/if}
  {#if children}<div class="actions">{@render children()}</div>{/if}
</div>

<style>
  .empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: var(--g-space-8);
    padding: var(--g-space-32) var(--g-space-24);
    text-align: center;
    color: var(--g-text-secondary);
    font-family: var(--g-font-sans);
  }
  .glyph {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    inline-size: 40px;
    block-size: 40px;
    border-radius: var(--g-radius-card);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    color: var(--g-text-tertiary);
    margin-block-end: var(--g-space-4);
  }
  h3 {
    margin: 0;
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .desc {
    margin: 0;
    max-inline-size: 380px;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .actions {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    margin-block-start: var(--g-space-8);
  }
</style>
