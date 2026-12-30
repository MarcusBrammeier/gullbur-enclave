<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import { isTopDialog, pushDialog, removeDialog } from './dialogStack';

  type DialogSize = 'sm' | 'md' | 'lg';

  let {
    open = $bindable(false),
    title,
    description = '',
    size = 'md' as DialogSize,
    dismissible = true,
    onclose,
    children,
    footer,
  }: {
    open?: boolean;
    title: string;
    description?: string;
    size?: DialogSize;
    dismissible?: boolean;
    onclose?: () => void;
    children?: Snippet;
    footer?: Snippet;
  } = $props();

  const uid = $props.id();
  const titleId = `${uid}-title`;
  const descId = `${uid}-desc`;
  const stackId = Symbol('dialog');

  let layerEl: HTMLElement | undefined = $state();
  let dialogEl: HTMLElement | undefined = $state();
  let previouslyFocused: HTMLElement | null = null;
  let inerted: HTMLElement[] = [];
  let active = false;

  const FOCUSABLE =
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

  function focusableElements(): HTMLElement[] {
    if (!dialogEl) return [];
    return Array.from(dialogEl.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
      (el) => !el.hasAttribute('inert') && !el.hasAttribute('hidden'),
    );
  }

  function inertSiblings() {
    inerted = [];
    if (typeof document === 'undefined' || !layerEl) return;
    let node: Element | null = layerEl;
    while (node && node !== document.body && node.parentElement) {
      const parent: Element = node.parentElement;
      for (const sibling of Array.from(parent.children)) {
        if (sibling === node) continue;
        if (sibling instanceof HTMLElement && !sibling.hasAttribute('data-dialog-layer')) {
          if (!sibling.hasAttribute('inert')) {
            sibling.setAttribute('inert', '');
            inerted.push(sibling);
          }
        }
      }
      node = parent;
    }
  }

  function restoreBackground() {
    for (const el of inerted) el.removeAttribute('inert');
    inerted = [];
  }

  function setup() {
    if (active) return;
    active = true;
    previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    pushDialog(stackId);
    queueMicrotask(() => {
      if (!active || !dialogEl) return;
      inertSiblings();
      const autofocus = dialogEl.querySelector<HTMLElement>('[autofocus]');
      const focusable = focusableElements();
      (autofocus ?? focusable[0] ?? dialogEl).focus();
    });
  }

  function teardown() {
    if (!active) return;
    active = false;
    removeDialog(stackId);
    restoreBackground();
    const target = previouslyFocused;
    previouslyFocused = null;
    if (target && document.contains(target)) target.focus();
  }

  $effect(() => {
    if (!open) return;
    setup();
    return () => teardown();
  });

  function close() {
    if (!dismissible) return;
    open = false;
    onclose?.();
  }

  function isTop() {
    return isTopDialog(stackId);
  }

  function handleKeydown(e: KeyboardEvent) {
    if (!open || !isTop()) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      close();
      return;
    }
    if (e.key !== 'Tab') return;
    const focusable = focusableElements();
    if (focusable.length === 0) {
      e.preventDefault();
      dialogEl?.focus();
      return;
    }
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    const activeEl = document.activeElement;
    if (e.shiftKey) {
      if (activeEl === first || activeEl === dialogEl || !dialogEl?.contains(activeEl)) {
        e.preventDefault();
        last.focus();
      }
    } else if (activeEl === last || activeEl === dialogEl || !dialogEl?.contains(activeEl)) {
      e.preventDefault();
      first.focus();
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#if open}
  <div class="dialog-layer" data-dialog-layer bind:this={layerEl}>
    <div
      class="scrim"
      role="presentation"
      onclick={() => {
        if (dismissible) close();
      }}
    ></div>
    <div
      class="dialog {size}"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={description ? descId : undefined}
      tabindex="-1"
      bind:this={dialogEl}
    >
      <header class="head">
        <div class="heading">
          <h2 id={titleId}>{title}</h2>
          {#if description}<p class="desc" id={descId}>{description}</p>{/if}
        </div>
        {#if dismissible}
          <button type="button" class="close" aria-label="Close dialog" onclick={close}>
            <Icon name="close" size={16} />
          </button>
        {/if}
      </header>
      {#if children}
        <div class="body">{@render children()}</div>
      {/if}
      {#if footer}
        <footer class="foot">{@render footer()}</footer>
      {/if}
    </div>
  </div>
{/if}

<style>
  .dialog-layer {
    position: fixed;
    inset: 0;
    z-index: var(--g-z-dialog);
    display: grid;
    place-items: center;
    padding: var(--g-space-16);
    font-family: var(--g-font-sans);
  }
  .scrim {
    position: absolute;
    inset: 0;
    background: var(--g-scrim);
    animation: scrim-in var(--g-dur-base) var(--g-ease-out);
  }
  .dialog {
    position: relative;
    inline-size: 100%;
    max-block-size: calc(100vh - var(--g-space-32));
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-dialog);
    box-shadow: var(--g-shadow-md);
    color: var(--g-text-primary);
    animation: dialog-in var(--g-dur-base) var(--g-ease-out);
  }
  .dialog:focus {
    outline: none;
  }
  .dialog.sm {
    max-inline-size: 380px;
  }
  .dialog.md {
    max-inline-size: 480px;
  }
  .dialog.lg {
    max-inline-size: 560px;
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
  .desc {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .close {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex: none;
    inline-size: var(--g-control-sm);
    block-size: var(--g-control-sm);
    padding: 0;
    border: 1px solid transparent;
    border-radius: var(--g-radius-button);
    background: transparent;
    color: var(--g-text-secondary);
    cursor: pointer;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      color var(--g-dur-fast) var(--g-ease-std);
  }
  .close:hover {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
  }
  .close:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .body {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    color: var(--g-text-primary);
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
  @keyframes scrim-in {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }
  @keyframes dialog-in {
    from {
      opacity: 0;
      transform: scale(0.97) translateY(6px);
    }
    to {
      opacity: 1;
      transform: none;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    .scrim,
    .dialog {
      animation: none;
    }
  }
  :global([data-motion='reduced']) .scrim,
  :global([data-motion='reduced']) .dialog {
    animation: none;
  }
</style>
