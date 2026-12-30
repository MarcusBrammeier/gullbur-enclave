/**
 * Gullbúr Enclave — lean UI preference store (P0b).
 *
 * Single localStorage key `gullbur_ui_prefs` holds:
 *   { theme: 'dark' | 'light', accent: 'indigo' | 'emerald' | 'amber' | 'cyan' | 'rose',
 *     motion: 'normal' | 'reduced' | 'expressive' }
 *
 * The store drives `<html data-theme="…" data-accent="…" data-motion="…">`; every
 * palette / duration lives in `$lib/tokens/tokens.css` and is keyed off those
 * attributes. No inline CSS variables are written from JS.
 */

export const UI_PREFS_KEY = 'gullbur_ui_prefs';

/** Legacy keys written by the retired theme engine; cleaned up once on init. */
export const LEGACY_THEME_KEYS = [
  'gullbur_theme_def',
  'gullbur_custom_themes',
  'gullbur_accent',
  'gullbur_motion',
] as const;

export const THEME_MODES = ['dark', 'light'] as const;
export type ThemeMode = (typeof THEME_MODES)[number];

export const ACCENT_PRESETS = ['indigo', 'emerald', 'amber', 'cyan', 'rose'] as const;
export type AccentPreset = (typeof ACCENT_PRESETS)[number];

export const MOTION_PREFS = ['normal', 'reduced', 'expressive'] as const;
export type MotionPref = (typeof MOTION_PREFS)[number];

export interface UiPrefs {
  theme: ThemeMode;
  accent: AccentPreset;
  motion: MotionPref;
}

export const DEFAULT_UI_PREFS: UiPrefs = Object.freeze({
  theme: 'dark',
  accent: 'indigo',
  motion: 'normal',
});

/** Reactive singleton preference state. Mutate through the setters below. */
export const uiPrefs = $state<UiPrefs>({ ...DEFAULT_UI_PREFS });

function safeStorage(override?: Storage | null): Storage | null {
  if (override !== undefined) return override;
  try {
    if (typeof localStorage !== 'undefined') return localStorage;
  } catch {
    /* opaque origin / privacy mode */
  }
  return null;
}

export function isThemeMode(value: unknown): value is ThemeMode {
  return typeof value === 'string' && (THEME_MODES as readonly string[]).includes(value);
}

export function isAccentPreset(value: unknown): value is AccentPreset {
  return typeof value === 'string' && (ACCENT_PRESETS as readonly string[]).includes(value);
}

export function isMotionPref(value: unknown): value is MotionPref {
  return typeof value === 'string' && (MOTION_PREFS as readonly string[]).includes(value);
}

/** Validate an untrusted record into complete prefs, falling back per-field. */
export function normalizePrefs(input: unknown): UiPrefs {
  const record = input && typeof input === 'object' ? (input as Record<string, unknown>) : {};
  return {
    theme: isThemeMode(record.theme) ? record.theme : DEFAULT_UI_PREFS.theme,
    accent: isAccentPreset(record.accent) ? record.accent : DEFAULT_UI_PREFS.accent,
    motion: isMotionPref(record.motion) ? record.motion : DEFAULT_UI_PREFS.motion,
  };
}

/** Read persisted prefs; corrupt JSON or unknown values fall back to defaults. */
export function readStoredPrefs(storageOverride?: Storage | null): UiPrefs {
  const storage = safeStorage(storageOverride);
  if (!storage) return { ...DEFAULT_UI_PREFS };
  try {
    const raw = storage.getItem(UI_PREFS_KEY);
    if (!raw) return { ...DEFAULT_UI_PREFS };
    return normalizePrefs(JSON.parse(raw));
  } catch {
    return { ...DEFAULT_UI_PREFS };
  }
}

/** Persist prefs to the single key. Failures (quota / privacy mode) are ignored. */
export function writeStoredPrefs(prefs: UiPrefs, storageOverride?: Storage | null): void {
  const storage = safeStorage(storageOverride);
  if (!storage) return;
  try {
    storage.setItem(UI_PREFS_KEY, JSON.stringify(normalizePrefs(prefs)));
  } catch {
    /* storage unavailable — preferences stay in-memory for this session */
  }
}

export function removeLegacyThemeKeys(storageOverride?: Storage | null): void {
  const storage = safeStorage(storageOverride);
  if (!storage) return;
  for (const key of LEGACY_THEME_KEYS) {
    try {
      storage.removeItem(key);
    } catch {
      /* ignore */
    }
  }
}

/** Apply the current prefs to an element (defaults to <html>). */
export function applyPrefs(root?: HTMLElement | null): void {
  if (typeof document === 'undefined' && !root) return;
  const el = root ?? document.documentElement;
  if (!el) return;
  el.dataset.theme = uiPrefs.theme;
  el.dataset.accent = uiPrefs.accent;
  el.dataset.motion = uiPrefs.motion;
}

function commit(): void {
  writeStoredPrefs(uiPrefs);
  applyPrefs();
}

/** Boot: load persisted prefs, drop legacy keys and apply attributes. */
export function initTheme(root?: HTMLElement | null): void {
  Object.assign(uiPrefs, readStoredPrefs());
  removeLegacyThemeKeys();
  applyPrefs(root);
}

export function setTheme(theme: ThemeMode): void {
  if (!isThemeMode(theme)) return;
  uiPrefs.theme = theme;
  commit();
}

export function setAccent(accent: AccentPreset): void {
  if (!isAccentPreset(accent)) return;
  uiPrefs.accent = accent;
  commit();
}

export function setMotion(motion: MotionPref): void {
  if (!isMotionPref(motion)) return;
  uiPrefs.motion = motion;
  commit();
}

export function toggleTheme(): ThemeMode {
  setTheme(uiPrefs.theme === 'dark' ? 'light' : 'dark');
  return uiPrefs.theme;
}

/** True when motion should be suppressed: explicit reduced pref, or OS reduce-motion. */
export function prefersReducedMotion(): boolean {
  if (uiPrefs.motion === 'reduced') return true;
  try {
    return (
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    );
  } catch {
    return false;
  }
}

/**
 * Duration multiplier for JS-driven choreography (rAF timers, stagger delays).
 * CSS motion is collapsed by tokens.css; this keeps JS in step with it.
 */
export function motionScale(): number {
  if (prefersReducedMotion()) return 0;
  return uiPrefs.motion === 'expressive' ? 1.25 : 1;
}

/** Test helper / hard reset: defaults applied, storage key removed. */
export function resetThemeStore(root?: HTMLElement | null): void {
  Object.assign(uiPrefs, DEFAULT_UI_PREFS);
  const storage = safeStorage();
  try {
    storage?.removeItem(UI_PREFS_KEY);
  } catch {
    /* ignore */
  }
  applyPrefs(root);
}

// Auto-boot in the browser; SSR (ssr=false) and Node test imports stay inert until initTheme().
if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  initTheme();
}
