/**
 * Motion preference helper for wallet micro-interactions (P1b).
 *
 * Honours both the explicit UI preference (`[data-motion="reduced"]` written
 * by lib/theme.svelte.ts) and the OS-level `prefers-reduced-motion` media
 * query. Number tweens and list staggers fall back to instant updates.
 */
export function prefersReducedMotion(): boolean {
  if (typeof document !== 'undefined') {
    const attr = document.documentElement.getAttribute('data-motion');
    if (attr === 'reduced') return true;
  }
  if (typeof window === 'undefined') return false;
  try {
    return (
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    );
  } catch {
    return false;
  }
}

/** Stagger delay in milliseconds for item `index`, capped at 8 items. */
export function staggerDelayMs(index: number): number {
  if (prefersReducedMotion()) return 0;
  return Math.min(Math.max(0, index), 8) * 24;
}

/**
 * Read a motion duration token (in ms) for JS-driven animations, collapsing
 * to 0 under reduced motion. Tokens load with tokens.css; if the variable is
 * missing (jsdom / before styles apply) the animation is instant.
 */
export function motionMs(token = '--g-dur-base'): number {
  if (prefersReducedMotion()) return 0;
  if (typeof document === 'undefined') return 0;
  const raw = getComputedStyle(document.documentElement).getPropertyValue(token).trim();
  const match = /^(\d*\.?\d+)(ms|s)$/.exec(raw);
  if (!match) return 0;
  const value = Number(match[1]);
  return match[2] === 's' ? value * 1000 : value;
}
