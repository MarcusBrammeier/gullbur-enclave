/*
 * Gullbúr Enclave — ratified design tokens, typed mirror of
 * ./tokens.css. The lint (apps/desktop/scripts/lint-tokens.mjs) enforces
 * that nothing outside src/lib/tokens/ hard-codes these values.
 */

/** Ratified palette (dark default). Keys match the `--g-<key>` custom properties. */
export const color = {
	canvas: "#0B0C0E",
	"surface-1": "#131417",
	"surface-2": "#191A1E",
	"surface-3": "#232429",
	"surface-hover": "#1F2025",
	overlay: "#1D1E23",
	scrim: "rgba(7, 8, 10, 0.72)",
	"text-primary": "#F4F5F6",
	"text-secondary": "#9DA1A8",
	"text-tertiary": "#6E7278",
	accent: "#6E79F0",
	"accent-hover": "#828FFF",
	"accent-pressed": "#5C67DB",
	"accent-subtle": "rgba(110, 121, 240, 0.10)",
	"accent-text": "#0B0C0E",
	critical: "#E5484D",
	"critical-hover": "#F55A5E",
	"critical-subtle": "rgba(229, 72, 77, 0.12)",
	"trust-verified": "#27A64A",
	"trust-unverified": "#8A8F98",
	"trust-failed": "#F0474B",
	"verified-subtle": "rgba(39, 166, 74, 0.14)",
	warn: "#F5A524",
	"warn-subtle": "rgba(245, 165, 36, 0.12)",
	"read-only-text": "#9DA1A8",
	"read-only-border": "#4A4D55",
	hairline: "#232429",
	"focus-ring": "#828FFF",
} as const;

/** Light palette values — mirrored from `[data-theme="light"]` in tokens.css. */
export const lightColor = {
	canvas: "#F6F7F9",
	"surface-1": "#FFFFFF",
	"surface-2": "#EEF0F4",
	"surface-3": "#E2E5EC",
	"surface-hover": "#E8EBF0",
	overlay: "#FFFFFF",
	scrim: "rgba(11, 12, 14, 0.42)",
	"text-primary": "#111318",
	"text-secondary": "#4B505B",
	"text-tertiary": "#717682",
	accent: "#4F5BD5",
	"accent-hover": "#4650C4",
	"accent-pressed": "#3A44B0",
	"accent-subtle": "rgba(79, 91, 213, 0.10)",
	"accent-text": "#FFFFFF",
	critical: "#C22C31",
	"critical-hover": "#A82328",
	"critical-subtle": "rgba(194, 44, 49, 0.09)",
	"trust-verified": "#157F3B",
	"trust-unverified": "#5C6370",
	"trust-failed": "#C22C31",
	"verified-subtle": "rgba(21, 127, 59, 0.10)",
	warn: "#B45309",
	"warn-subtle": "rgba(180, 83, 9, 0.10)",
	"read-only-text": "#5C6370",
	"read-only-border": "#B8BEC9",
	hairline: "#D8DCE3",
	"focus-ring": "#4F5BD5",
} as const;

/** Supported accent presets (`data-accent="…"`). */
export const accentPresets = ["indigo", "emerald", "amber", "cyan", "rose"] as const;
export type AccentPreset = (typeof accentPresets)[number];

/** Font family stacks (`--g-font-sans` / `--g-font-mono`). */
export const font = {
	sans: '"Inter", system-ui, -apple-system, "Segoe UI", sans-serif',
	mono: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
} as const;

/** Ratified type scale: font size / line height in px, per step. */
export const type = {
	caption: { size: 12, line: 16 },
	small: { size: 13, line: 18 },
	body: { size: 15, line: 22 },
	title: { size: 20, line: 28 },
	heading: { size: 28, line: 34 },
	display: { size: 40, line: 44 },
} as const;

/** The only font weights allowed anywhere. */
export const weight = {
	normal: 400,
	medium: 510,
	semibold: 590,
} as const;

/** Ratified spacing scale — the only spacing values allowed. */
export const space = [4, 8, 12, 16, 24, 32, 48] as const;

/** Corner radii in px, by component class. */
export const radius = {
	chip: 4,
	input: 6,
	button: 6,
	card: 8,
	sheet: 12,
	dialog: 12,
} as const;

/** Radii scale aliases (sm/md/lg/xl) used by the CSS custom properties. */
export const radiusScale = {
	sm: 4,
	md: 6,
	lg: 8,
	xl: 12,
} as const;

/** Control heights in px (`--g-control-*`). */
export const control = {
	sm: 28,
	md: 36,
	lg: 44,
} as const;

/** Elevation shadows (`--g-shadow-*`), dark-default values. */
export const shadow = {
	sm: "0 1px 2px rgba(0, 0, 0, 0.35)",
	md: "0 8px 24px rgba(0, 0, 0, 0.45)",
	ring: "0 0 0 1px var(--g-hairline)",
} as const;

/** Single z-index scale (`--g-z-*`). */
export const z = {
	base: 0,
	sticky: 10,
	drawer: 20,
	sheet: 30,
	palette: 80,
	dialog: 100,
	"approval-badge": 155,
	approval: 160,
	toast: 180,
	"demo-banner": 200,
} as const;

/** Motion durations in ms. */
export const duration = {
	instant: 60,
	fast: 100,
	base: 160,
	slow: 280,
	celebrate: 420,
	tween: 260,
	pulse: 1200,
	spin: 900,
} as const;

/** Motion easing curves. */
export const easing = {
	enter: "cubic-bezier(0.2, 0, 0, 1)",
	exit: "cubic-bezier(0.4, 0, 1, 1)",
	out: "cubic-bezier(0.16, 1, 0.3, 1)",
	in: "cubic-bezier(0.4, 0, 1, 1)",
	std: "cubic-bezier(0.2, 0, 0, 1)",
	spring: "cubic-bezier(0.34, 1.4, 0.64, 1)",
} as const;

/**
 * Build a CSS `var()` reference for a token custom property.
 * `token("accent")` → `"var(--g-accent)"`.
 */
export function token(name: string): string {
	return `var(--g-${name})`;
}
