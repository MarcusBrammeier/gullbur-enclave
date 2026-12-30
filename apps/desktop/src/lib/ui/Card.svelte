<script lang="ts">
  import type { Snippet } from 'svelte';

  let {
    title = '',
    lede = '',
    padding = 'md' as 'none' | 'sm' | 'md',
    children,
    header,
    actions,
    footer,
  }: {
    title?: string;
    lede?: string;
    padding?: 'none' | 'sm' | 'md';
    children?: Snippet;
    header?: Snippet;
    actions?: Snippet;
    footer?: Snippet;
  } = $props();

  const uid = $props.id();
  const titleId = `${uid}-title`;
</script>

<section class="card pad-{padding}" aria-labelledby={title ? titleId : undefined}>
  {#if header || title || lede || actions}
    <header class="head">
      {#if header}
        {@render header()}
      {:else}
        <div class="heading">
          {#if title}<h2 id={titleId}>{title}</h2>{/if}
          {#if lede}<p class="lede">{lede}</p>{/if}
        </div>
        {#if actions}<div class="actions">{@render actions()}</div>{/if}
      {/if}
    </header>
  {/if}
  {#if children}
    <div class="body">{@render children()}</div>
  {/if}
  {#if footer}
    <footer class="foot">{@render footer()}</footer>
  {/if}
</section>

<style>
  .card {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    box-shadow: var(--g-shadow-sm);
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
  }
  .pad-none {
    padding: 0;
  }
  .pad-sm {
    padding: var(--g-space-12);
  }
  .pad-md {
    padding: var(--g-space-16);
  }
  .head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--g-space-12);
  }
  .heading {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  h2 {
    margin: 0;
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .lede {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .actions {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex: none;
  }
  .body {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    min-inline-size: 0;
  }
  .foot {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: var(--g-space-8);
    padding-block-start: var(--g-space-8);
    border-block-start: 1px solid var(--g-hairline);
  }
</style>
