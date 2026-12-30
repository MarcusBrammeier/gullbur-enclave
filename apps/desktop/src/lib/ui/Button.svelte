<script lang="ts">
  import type { Snippet } from 'svelte';
  import { onDestroy, onMount } from 'svelte';
  import Icon from './Icon.svelte';
  import Spinner from './Spinner.svelte';
  import type { IconName } from './icons';

  type Variant = 'primary' | 'secondary' | 'ghost' | 'critical';
  type Size = 'sm' | 'md' | 'lg';

  let {
    variant = 'primary' as Variant,
    size = 'md' as Size,
    hold = false,
    disabled = false,
    busy = false,
    label = '',
    onclick,
    holdms = 1000,
    type = 'button' as 'button' | 'submit' | 'reset',
    icon,
    ariaLabel = '',
    fullWidth = false,
    children,
  }: {
    variant?: Variant;
    size?: Size;
    hold?: boolean;
    disabled?: boolean;
    /** Shows an inline spinner, sets aria-busy and blocks activation. */
    busy?: boolean;
    label?: string;
    onclick?: (event?: MouseEvent) => void;
    holdms?: number;
    type?: 'button' | 'submit' | 'reset';
    icon?: IconName;
    ariaLabel?: string;
    fullWidth?: boolean;
    children?: Snippet;
  } = $props();

  // A critical action is irreversible by definition, so it may not be a click. This is enforced at
  // construction rather than by convention: a critical Button without hold is a bug, not a style choice.
  // Irreversible actions are held, not clicked. Enforced reactively so it holds for the mounted props
  // and for any later change of variant.
  $effect(() => {
    if (variant === 'critical' && !hold) {
      throw new Error('Button: variant="critical" requires hold={true} (irreversible actions are held, not clicked)');
    }
  });

  const isDisabled = $derived(disabled || busy);

  let progress = $state(0);
  let holding = $state(false);
  let rafId: number | null = null;
  let fallbackTimer: ReturnType<typeof setTimeout> | null = null;
  let completeTimer: ReturnType<typeof setTimeout> | null = null;
  let holdStart = 0;
  let holdFinished = false;

  // A hold in progress must never complete after the button becomes disabled
  // (busy/disabled flips mid-hold, e.g. an approval window opens or a request
  // starts). Abort the hold and reset the fill immediately.
  $effect(() => {
    if (isDisabled) stop();
  });

  function now(): number {
    return typeof performance !== 'undefined' && typeof performance.now === 'function'
      ? performance.now()
      : Date.now();
  }

  function stopFrames() {
    if (rafId !== null && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(rafId);
    rafId = null;
    if (fallbackTimer) {
      clearTimeout(fallbackTimer);
      fallbackTimer = null;
    }
  }

  function clearCompleteTimer() {
    if (completeTimer) {
      clearTimeout(completeTimer);
      completeTimer = null;
    }
  }

  function scheduleFrame() {
    if (typeof requestAnimationFrame === 'function') {
      rafId = requestAnimationFrame(frame);
    } else {
      fallbackTimer = setTimeout(() => frame(now()), 16);
    }
  }

  function frame(_timestamp: number) {
    if (!holding) return;
    // Sample the shared clock so rAF timestamps with a different epoch (jsdom/fake timers)
    // never desync the fill from the completion timer.
    const elapsed = Math.max(0, now() - holdStart);
    progress = Math.min(100, (elapsed / Math.max(1, holdms)) * 100);
    if (progress >= 100) {
      finish();
      return;
    }
    scheduleFrame();
  }

  function finish() {
    if (!holding || holdFinished) return;
    holdFinished = true;
    stopFrames();
    clearCompleteTimer();
    holding = false;
    progress = 100;
    onclick?.();
  }

  function start() {
    if (isDisabled || !hold || holding) return;
    holding = true;
    holdFinished = false;
    progress = 0;
    holdStart = now();
    // Exact completion independent of frame cadence; rAF only animates the fill.
    completeTimer = setTimeout(finish, Math.max(0, holdms));
    scheduleFrame();
  }

  function stop() {
    stopFrames();
    clearCompleteTimer();
    if (!holding) {
      if (progress > 0 && progress < 100) progress = 0;
      return;
    }
    holding = false;
    holdFinished = false;
    progress = 0;
  }

  /** Primary/left pointer only: right-click must never begin a hold. */
  function onpointerdown(e: PointerEvent) {
    if (e.button !== 0) return;
    start();
  }

  /** Right-click opens the context menu and suppresses pointerup — cancel. */
  function oncontextmenu(e: MouseEvent) {
    if (!hold) return;
    e.preventDefault();
    stop();
  }

  function onWindowBlur() {
    if (holding) stop();
  }

  function onVisibilityChange() {
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden' && holding) {
      stop();
    }
  }

  /** Catch key release even when focus moved away (Tab/Alt-Tab) mid-hold. */
  function onWindowKeyUp(e: KeyboardEvent) {
    if (!hold) return;
    if (isHoldKey(e)) stop();
  }

  function isHoldKey(e: KeyboardEvent): boolean {
    return (
      e.code === 'Space' ||
      e.code === 'Enter' ||
      e.key === ' ' ||
      e.key === 'Spacebar' ||
      e.key === 'Enter'
    );
  }

  onMount(() => {
    window.addEventListener('blur', onWindowBlur);
    window.addEventListener('keyup', onWindowKeyUp, true);
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      window.removeEventListener('blur', onWindowBlur);
      window.removeEventListener('keyup', onWindowKeyUp, true);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  });

  onDestroy(() => {
    stopFrames();
    clearCompleteTimer();
  });

  function onkeydown(e: KeyboardEvent) {
    if (!hold || isDisabled) return;
    if (holding && (e.key === 'Tab' || e.key === 'Escape')) {
      stop();
      return;
    }
    if (isHoldKey(e) && !e.repeat) {
      e.preventDefault();
      start();
    }
  }

  function onkeyup(e: KeyboardEvent) {
    if (hold && isHoldKey(e)) stop();
  }

  function handleClick(event: MouseEvent) {
    if (hold || isDisabled) return;
    onclick?.(event);
  }
</script>

<button
  class="btn {variant} {size}"
  class:full-width={fullWidth}
  class:holding
  class:busy
  {type}
  disabled={isDisabled}
  aria-disabled={isDisabled ? 'true' : undefined}
  aria-busy={busy ? 'true' : undefined}
  aria-label={ariaLabel || undefined}
  onpointerdown={hold ? onpointerdown : undefined}
  onpointerup={hold ? stop : undefined}
  onpointerleave={hold ? stop : undefined}
  onpointercancel={hold ? stop : undefined}
  oncontextmenu={hold ? oncontextmenu : undefined}
  onblur={hold ? () => stop() : undefined}
  onkeydown={hold ? onkeydown : undefined}
  onkeyup={hold ? onkeyup : undefined}
  onclick={handleClick}
>
  {#if hold}
    <span
      class="fill"
      style={`transform: scaleX(${progress / 100});`}
      role="progressbar"
      aria-label="Hold to confirm"
      aria-valuemin="0"
      aria-valuemax="100"
      aria-valuenow={Math.round(progress)}
    ></span>
  {/if}
  <span class="content">
    {#if busy}
      <Spinner size={size === 'sm' ? 12 : 14} />
    {:else if icon}
      <Icon name={icon} size={size === 'sm' ? 14 : 16} />
    {/if}
    {#if children}{@render children()}{:else}<span class="label">{label}</span>{/if}
  </span>
</button>

<style>
  .btn {
    position: relative;
    overflow: hidden;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: var(--g-space-8);
    block-size: var(--g-control-md);
    padding: 0 var(--g-space-12);
    border: 1px solid transparent;
    border-radius: var(--g-radius-button);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
    user-select: none;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      border-color var(--g-dur-fast) var(--g-ease-std),
      color var(--g-dur-fast) var(--g-ease-std),
      transform var(--g-dur-fast) var(--g-ease-std),
      box-shadow var(--g-dur-fast) var(--g-ease-std);
  }
  .sm {
    block-size: var(--g-control-sm);
    padding: 0 var(--g-space-8);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .lg {
    block-size: var(--g-control-lg);
    padding: 0 var(--g-space-16);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  .full-width {
    inline-size: 100%;
  }
  .btn:active:not(:disabled),
  .btn.holding:not(:disabled) {
    transform: translateY(1px);
  }
  .btn:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }
  .btn.busy {
    cursor: progress;
    opacity: 0.8;
  }
  .primary {
    background: var(--g-accent);
    color: var(--g-accent-text);
  }
  .primary:hover:not(:disabled) {
    background: var(--g-accent-hover);
  }
  .primary:active:not(:disabled) {
    background: var(--g-accent-pressed);
  }
  .secondary {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border-color: var(--g-hairline);
  }
  .secondary:hover:not(:disabled) {
    background: var(--g-surface-hover);
  }
  .secondary:active:not(:disabled) {
    background: var(--g-surface-3);
  }
  .ghost {
    background: transparent;
    color: var(--g-text-primary);
  }
  .ghost:hover:not(:disabled) {
    background: var(--g-surface-2);
  }
  .ghost:active:not(:disabled) {
    background: var(--g-surface-3);
  }
  .critical {
    background: var(--g-critical);
    color: var(--g-text-primary);
  }
  .critical:hover:not(:disabled) {
    background: var(--g-critical-hover);
  }
  .critical:active:not(:disabled) {
    background: var(--g-critical);
  }
  .content {
    position: relative;
    z-index: 1;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: var(--g-space-8);
  }
  .label {
    white-space: nowrap;
  }
  .fill {
    position: absolute;
    inset: 0;
    z-index: 0;
    transform-origin: left center;
    pointer-events: none;
    background: var(--g-surface-3);
    transition: transform var(--g-dur-fast) var(--g-ease-spring);
  }
  .holding .fill {
    transition: none;
  }
  .primary .fill {
    background: var(--g-accent-pressed);
  }
  .critical .fill {
    background: var(--g-critical-hover);
  }
  .ghost .fill {
    background: var(--g-surface-2);
  }
  @media (max-width: 599px) {
    .md {
      block-size: var(--g-control-lg);
    }
  }
</style>
