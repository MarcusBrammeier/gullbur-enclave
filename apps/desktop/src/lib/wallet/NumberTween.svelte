<script lang="ts">
  /**
   * Tabular balance text that tweens between numeric values with rAF.
   *
   * The initial mount renders the value immediately (never animates cold
   * start). Later value changes interpolate with the `--g-dur-tween` token and a cubic
   * deceleration curve; reduced-motion users get the new value instantly.
   * Never used on signing/verification screens — balances only.
   */
  import { onDestroy, onMount } from 'svelte';
  import { motionMs, prefersReducedMotion } from './motion';

  let {
    value,
    suffix = '',
    size = 20,
  }: { value: string; suffix?: string; size?: 20 | 28 | 40 } = $props();

  const SCALE = 10;

  let display = $state('');
  let rendered = '';
  let raf: number | null = null;
  let mounted = false;

  function toNumber(text: string): number | null {
    const trimmed = text.trim();
    if (!/^-?\d+(?:\.\d+)?$/.test(trimmed)) return null;
    return Number(trimmed);
  }

  function decimalsOf(text: string): number {
    const dot = text.indexOf('.');
    if (dot < 0) return 0;
    return Math.min(SCALE, text.length - dot - 1);
  }

  function cancelFrame(): void {
    if (raf !== null && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(raf);
    raf = null;
  }

  function animateTo(next: string): void {
    cancelFrame();
    const from = toNumber(rendered);
    const target = toNumber(next);
    const duration = motionMs('--g-dur-tween');
    if (
      !mounted ||
      from === null ||
      target === null ||
      from === target ||
      prefersReducedMotion() ||
      duration <= 0 ||
      typeof requestAnimationFrame !== 'function'
    ) {
      rendered = next;
      display = next;
      return;
    }
    const decimals = decimalsOf(next);
    let start: number | null = null;
    rendered = next;
    const step = (now: number): void => {
      if (start === null) start = now;
      const elapsed = Math.max(0, now - start);
      const t = Math.min(1, elapsed / duration);
      if (t >= 1) {
        display = next;
        raf = null;
        return;
      }
      const eased = 1 - Math.pow(1 - t, 3);
      display = (from + (target - from) * eased).toFixed(decimals);
      raf = requestAnimationFrame(step);
    };
    display = from.toFixed(decimals);
    raf = requestAnimationFrame(step);
  }

  onMount(() => {
    mounted = true;
    rendered = value;
    display = value;
  });

  $effect(() => {
    const next = value;
    if (!mounted || next === rendered) return;
    animateTo(next);
  });

  onDestroy(cancelFrame);
</script>

<span class="amount size-{size}">{display}{#if suffix}<span class="suffix">{suffix}</span>{/if}</span>

<style>
  .amount {
    font-variant-numeric: tabular-nums;
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
  }
  .size-20 {
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
  }
  .size-28 {
    font-size: var(--g-type-heading-size);
    line-height: var(--g-type-heading-line);
  }
  .size-40 {
    font-size: var(--g-type-display-size);
    line-height: var(--g-type-display-line);
    font-weight: var(--g-weight-semibold);
  }
  .suffix {
    margin-inline-start: var(--g-space-4);
    font-size: var(--g-type-small-size);
    font-weight: var(--g-weight-normal);
    color: var(--g-text-secondary);
  }
</style>
