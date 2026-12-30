<script lang="ts">
  import type { Snippet } from 'svelte';

  let {
    open = $bindable(false),
    title,
    children,
  }: { open?: boolean; title: string; children?: Snippet } = $props();

  let panel: HTMLElement | undefined = $state();
  let previouslyFocused: Element | null = null;

  $effect(() => {
    if (open) {
      previouslyFocused = document.activeElement;
      panel?.focus();
    } else if (previouslyFocused instanceof HTMLElement) {
      previouslyFocused.focus();
    }
  });

  function onkeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      open = false;
      return;
    }
    if (e.key !== 'Tab' || !panel) return;
    const focusable = panel.querySelectorAll<HTMLElement>(
      'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
    );
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }
</script>

{#if open}
  <div class="scrim" role="presentation"></div>
  <dialog class="sheet" open aria-modal="true" aria-label={title} bind:this={panel} onkeydown={onkeydown}>
    <div class="grab" aria-hidden="true"></div>
    <h2>{title}</h2>
    {@render children?.()}
  </dialog>
{/if}

<style>
  .scrim { position: fixed; inset: 0; background: var(--g-scrim); }
  .sheet {
    position: fixed;
    inset-inline: 0;
    inset-block-end: 0;
    max-height: 90vh;
    background: var(--g-surface-1);
    border-start-start-radius: var(--g-radius-sheet);
    border-start-end-radius: var(--g-radius-sheet);
    padding: var(--g-space-16);
  }
  .sheet:focus-visible { outline: none; }
  .grab { width: 32px; height: 4px; margin: 0 auto var(--g-space-12); background: var(--g-read-only-border); border-radius: var(--g-radius-chip); }
  h2 { font-family: var(--g-font-sans); font-size: var(--g-type-title-size); line-height: var(--g-type-title-line); font-weight: var(--g-weight-medium); color: var(--g-text-primary); margin: 0 0 var(--g-space-12); }
</style>
