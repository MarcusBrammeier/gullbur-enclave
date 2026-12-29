import { layoutModeForWidth, type LayoutMode } from './layout';

const DEFAULT_VIEWPORT_WIDTH = 1440;

/**
 * Reactive viewport width. Defaults to 1440 (desktop) so jsdom tests and
 * non-window environments have a deterministic mode; the layout attaches a
 * resize listener via attachViewport() in the browser. Tests may pass
 * `viewportWidth` to AppShell directly or set `viewport.width`.
 */
class ViewportStore {
  width = $state(DEFAULT_VIEWPORT_WIDTH);

  get mode(): LayoutMode {
    return layoutModeForWidth(this.width);
  }
}

export const viewport = new ViewportStore();

/** Attach the browser resize listener if matchMedia/window exists. */
export function attachViewport(): () => void {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return () => {};
  }
  const sync = () => {
    viewport.width = window.innerWidth;
  };
  sync();
  window.addEventListener('resize', sync);
  return () => window.removeEventListener('resize', sync);
}
