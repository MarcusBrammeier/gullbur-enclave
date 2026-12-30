<script lang="ts">
  import { currentToast, dismissToast } from '$lib/toasts.svelte';
  import Icon from './Icon.svelte';

  const toast = $derived(currentToast());
  const alert = $derived(toast?.level === 'error' || toast?.level === 'warning');
</script>

<div class="toast-host" data-toast-root aria-live="polite" aria-atomic="false">
  {#if toast}
    <div
      class="toast {toast.level}"
      role={alert ? 'alert' : 'status'}
      aria-live={alert ? 'assertive' : 'polite'}
    >
      <span class="msg">{toast.message}</span>
      <button
        type="button"
        class="dismiss"
        aria-label="Dismiss notification"
        onclick={() => dismissToast()}
      >
        <Icon name="close" size={14} />
      </button>
    </div>
  {/if}
</div>

<style>
  .toast-host {
    position: fixed;
    inset-block-end: var(--g-space-24);
    inset-inline-end: var(--g-space-24);
    z-index: var(--g-z-toast);
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: var(--g-space-8);
    max-inline-size: min(420px, calc(100vw - var(--g-space-32)));
    pointer-events: none;
    font-family: var(--g-font-sans);
  }
  .toast {
    pointer-events: auto;
    display: flex;
    align-items: flex-start;
    gap: var(--g-space-12);
    padding: var(--g-space-12) var(--g-space-16);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    box-shadow: var(--g-shadow-md);
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    animation: toast-in var(--g-dur-base) var(--g-ease-out);
  }
  .toast.error {
    border-color: var(--g-critical);
  }
  .toast.warning {
    border-color: var(--g-warn);
  }
  .toast.info {
    border-color: var(--g-hairline);
  }
  .msg {
    min-inline-size: 0;
    overflow-wrap: anywhere;
  }
  .dismiss {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex: none;
    inline-size: 20px;
    block-size: 20px;
    padding: 0;
    border: none;
    border-radius: var(--g-radius-chip);
    background: transparent;
    color: var(--g-text-tertiary);
    cursor: pointer;
  }
  .dismiss:hover {
    color: var(--g-text-primary);
    background: var(--g-surface-hover);
  }
  .dismiss:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  @keyframes toast-in {
    from {
      opacity: 0;
      transform: translateY(10px);
    }
    to {
      opacity: 1;
      transform: none;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    .toast {
      animation: none;
    }
  }
  :global([data-motion='reduced']) .toast {
    animation: none;
  }
</style>
