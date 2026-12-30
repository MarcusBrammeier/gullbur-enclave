/**
 * Read a motion duration token (in ms) for JS-driven Svelte transitions,
 * collapsing to 0 under reduced motion. Tokens load with tokens.css; if the
 * variable is missing the transition is instant (safe default for tests).
 */
export function motionMs(token = '--g-dur-base'): number {
  if (typeof window === 'undefined' || typeof document === 'undefined') return 0;
  if (
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  ) {
    return 0;
  }
  if (document.documentElement.dataset.motion === 'reduced') return 0;
  const raw = getComputedStyle(document.documentElement).getPropertyValue(token).trim();
  const match = /^(\d*\.?\d+)(ms|s)$/.exec(raw);
  if (!match) return 0;
  const value = Number(match[1]);
  return match[2] === 's' ? value * 1000 : value;
}
