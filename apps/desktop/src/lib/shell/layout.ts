/**
 * Shell breakpoints (UI v2 §2) and the geometry constants the shell uses.
 * Kept free of runes so the mapping is unit-testable in plain jsdom.
 */
export type LayoutMode = 'desktop' | 'compact' | 'tablet' | 'phone';

export const BREAKPOINT_DESKTOP = 1200;
export const BREAKPOINT_COMPACT = 960;
export const BREAKPOINT_TABLET = 600;

export const RAIL_WIDTH_DESKTOP = 232;
export const RAIL_WIDTH_COMPACT = 72;
export const INSPECTOR_PANEL_WIDTH = 360;
export const INSPECTOR_DRAWER_WIDTH = 400;
export const TAB_BAR_HEIGHT = 64;

/** >=1200 desktop · 960-1199 compact · 600-959 tablet · <600 phone. */
export function layoutModeForWidth(width: number): LayoutMode {
  if (width >= BREAKPOINT_DESKTOP) return 'desktop';
  if (width >= BREAKPOINT_COMPACT) return 'compact';
  if (width >= BREAKPOINT_TABLET) return 'tablet';
  return 'phone';
}
