import { describe, it, expect, beforeEach, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  ACCENT_PRESETS,
  DEFAULT_UI_PREFS,
  LEGACY_THEME_KEYS,
  UI_PREFS_KEY,
  applyPrefs,
  initTheme,
  motionScale,
  normalizePrefs,
  prefersReducedMotion,
  readStoredPrefs,
  removeLegacyThemeKeys,
  resetThemeStore,
  setAccent,
  setMotion,
  setTheme,
  toggleTheme,
  uiPrefs,
  writeStoredPrefs,
} from './theme.svelte';

const tokensCss = readFileSync(resolve(process.cwd(), 'src/lib/tokens/tokens.css'), 'utf8');

beforeEach(() => {
  localStorage.clear();
  resetThemeStore();
});

describe('theme store defaults and application', () => {
  it('defaults to dark / indigo / normal and applies them to <html>', () => {
    expect(uiPrefs.theme).toBe('dark');
    expect(uiPrefs.accent).toBe('indigo');
    expect(uiPrefs.motion).toBe('normal');
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(document.documentElement.dataset.accent).toBe('indigo');
    expect(document.documentElement.dataset.motion).toBe('normal');
  });

  it('applies data-theme to an explicit root element', () => {
    const root = document.createElement('div');
    uiPrefs.theme = 'light';
    applyPrefs(root);
    expect(root.dataset.theme).toBe('light');
    expect(root.dataset.accent).toBe('indigo');
    expect(root.dataset.motion).toBe('normal');
    uiPrefs.theme = 'dark';
  });

  it('uses a single localStorage key', () => {
    expect(UI_PREFS_KEY).toBe('gullbur_ui_prefs');
  });
});

describe('theme persistence', () => {
  it('persists theme, accent and motion under gullbur_ui_prefs', () => {
    setTheme('light');
    setAccent('emerald');
    setMotion('reduced');
    const stored = JSON.parse(localStorage.getItem('gullbur_ui_prefs') ?? '{}');
    expect(stored).toEqual({ theme: 'light', accent: 'emerald', motion: 'reduced' });
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(document.documentElement.dataset.accent).toBe('emerald');
    expect(document.documentElement.dataset.motion).toBe('reduced');
  });

  it('supports all five accent presets', () => {
    expect([...ACCENT_PRESETS]).toEqual(['indigo', 'emerald', 'amber', 'cyan', 'rose']);
    for (const accent of ACCENT_PRESETS) {
      setAccent(accent);
      expect(uiPrefs.accent).toBe(accent);
      expect(document.documentElement.dataset.accent).toBe(accent);
      expect(JSON.parse(localStorage.getItem('gullbur_ui_prefs') ?? '{}').accent).toBe(accent);
    }
  });

  it('toggles between dark and light', () => {
    expect(toggleTheme()).toBe('light');
    expect(uiPrefs.theme).toBe('light');
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(toggleTheme()).toBe('dark');
    expect(document.documentElement.dataset.theme).toBe('dark');
  });

  it('restores persisted preferences on initTheme', () => {
    localStorage.setItem(
      'gullbur_ui_prefs',
      JSON.stringify({ theme: 'light', accent: 'rose', motion: 'expressive' }),
    );
    initTheme();
    expect(uiPrefs.theme).toBe('light');
    expect(uiPrefs.accent).toBe('rose');
    expect(uiPrefs.motion).toBe('expressive');
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(document.documentElement.dataset.accent).toBe('rose');
    expect(document.documentElement.dataset.motion).toBe('expressive');
  });

  it('falls back to defaults when stored JSON is corrupt', () => {
    localStorage.setItem('gullbur_ui_prefs', '{not valid json');
    initTheme();
    expect(uiPrefs).toMatchObject(DEFAULT_UI_PREFS);
    expect(document.documentElement.dataset.theme).toBe('dark');
  });

  it('normalizes invalid fields individually and keeps valid ones', () => {
    expect(normalizePrefs({ theme: 'neon', accent: 'cyan', motion: 'warp' })).toEqual({
      theme: 'dark',
      accent: 'cyan',
      motion: 'normal',
    });
    expect(normalizePrefs(null)).toEqual(DEFAULT_UI_PREFS);
    expect(normalizePrefs('nope')).toEqual(DEFAULT_UI_PREFS);
  });

  it('removes legacy theme keys on init', () => {
    for (const key of LEGACY_THEME_KEYS) localStorage.setItem(key, 'legacy');
    localStorage.setItem('gullbur_ui_prefs', JSON.stringify({ theme: 'light' }));
    initTheme();
    for (const key of LEGACY_THEME_KEYS) expect(localStorage.getItem(key)).toBeNull();
    expect(localStorage.getItem('gullbur_ui_prefs')).toBeTruthy();
    expect(uiPrefs.theme).toBe('light');
  });

  it('resetThemeStore returns to defaults and clears the stored key', () => {
    setTheme('light');
    setAccent('amber');
    setMotion('reduced');
    resetThemeStore();
    expect(uiPrefs).toMatchObject(DEFAULT_UI_PREFS);
    expect(localStorage.getItem('gullbur_ui_prefs')).toBeNull();
    expect(document.documentElement.dataset.theme).toBe('dark');
  });

  it('tolerates unavailable storage (read defaults, write is a no-op)', () => {
    const throwing = {
      length: 0,
      clear: () => {},
      key: () => null,
      getItem: () => {
        throw new Error('denied');
      },
      setItem: () => {
        throw new Error('quota');
      },
      removeItem: () => {
        throw new Error('denied');
      },
    } as unknown as Storage;
    expect(readStoredPrefs(throwing)).toEqual(DEFAULT_UI_PREFS);
    expect(readStoredPrefs(null)).toEqual(DEFAULT_UI_PREFS);
    expect(() => writeStoredPrefs({ theme: 'light', accent: 'cyan', motion: 'normal' }, throwing)).not.toThrow();
    expect(() => removeLegacyThemeKeys(throwing)).not.toThrow();
  });

  it('ignores invalid setter values', () => {
    setTheme('light');
    setTheme('bogus' as never);
    expect(uiPrefs.theme).toBe('light');
    setAccent('bogus' as never);
    expect(uiPrefs.accent).toBe('indigo');
    setMotion('bogus' as never);
    expect(uiPrefs.motion).toBe('normal');
  });
});

describe('reduced-motion preference', () => {
  it('is true when motion preference is reduced and scales JS motion to zero', () => {
    setMotion('reduced');
    expect(prefersReducedMotion()).toBe(true);
    expect(motionScale()).toBe(0);
  });

  it('scales JS motion up for expressive and leaves normal at one', () => {
    setMotion('expressive');
    expect(prefersReducedMotion()).toBe(false);
    expect(motionScale()).toBe(1.25);
    setMotion('normal');
    expect(motionScale()).toBe(1);
  });

  it('respects the OS prefers-reduced-motion media query', () => {
    vi.stubGlobal('matchMedia', (query: string) => ({
      matches: query.includes('prefers-reduced-motion'),
      media: query,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      onchange: null,
      dispatchEvent: () => false,
    }));
    try {
      expect(prefersReducedMotion()).toBe(true);
      expect(motionScale()).toBe(0);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('tokens.css theme, accent, motion and font contracts', () => {
  it('defines the bundled font faces and family tokens', () => {
    expect(tokensCss).toContain('@font-face');
    expect(tokensCss).toContain('font-display: swap');
    expect(tokensCss).toContain('/fonts/Inter-latin-var.woff2');
    expect(tokensCss).toContain('/fonts/JetBrainsMono-latin-var.woff2');
    expect(tokensCss).toMatch(/--g-font-sans:\s*"Inter"/);
    expect(tokensCss).toMatch(/--g-font-mono:\s*"JetBrains Mono"/);
  });

  it('defines a light palette and light accent overrides for all five accents', () => {
    expect(tokensCss).toContain('[data-theme="light"]');
    expect(tokensCss).toMatch(/\[data-theme="light"\][\s\S]*?--g-canvas:\s*#F6F7F9/);
    for (const accent of ACCENT_PRESETS) {
      expect(tokensCss).toContain(`[data-accent="${accent}"]`);
      expect(tokensCss).toContain(`[data-theme="light"][data-accent="${accent}"]`);
    }
  });

  it('collapses motion for prefers-reduced-motion and data-motion="reduced"', () => {
    expect(tokensCss).toContain('@media (prefers-reduced-motion: reduce)');
    expect(tokensCss).toMatch(/\[data-motion="reduced"\][\s\S]*?--g-dur-fast:\s*1ms/);
    expect(tokensCss).toMatch(/@media \(prefers-reduced-motion: reduce\)[\s\S]*?--g-dur-base:\s*1ms/);
  });

  it('declares scrim, z-index scale, control heights and motion tokens', () => {
    for (const token of [
      '--g-scrim:',
      '--g-z-dialog:',
      '--g-z-approval:',
      '--g-z-toast:',
      '--g-control-sm:',
      '--g-control-md:',
      '--g-control-lg:',
      '--g-dur-instant:',
      '--g-dur-base:',
      '--g-dur-celebrate:',
      '--g-ease-out:',
      '--g-ease-in:',
      '--g-ease-std:',
      '--g-ease-spring:',
    ]) {
      expect(tokensCss).toContain(token);
    }
  });
});
