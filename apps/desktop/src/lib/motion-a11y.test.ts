import { describe, it, expect, vi, afterEach } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

/**
 * P3 motion & performance gate.
 *
 * Guards against regressions that the token lint cannot see:
 *   - prefers-reduced-motion + [data-motion="reduced"] collapse every duration
 *   - every animated component has a reduced-motion escape hatch
 *   - keyframes/transitions never animate layout or paint properties
 *   - no permanent will-change outside the gated ambient field
 *   - no raw ms / cubic-bezier literals outside tokens.css + ambient
 *   - JS rAF animations read tokens / honour reduced motion
 */

const root = process.cwd();
const srcDir = resolve(root, 'src');

function walk(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const stat = statSync(full);
    if (stat.isDirectory()) {
      if (entry === 'node_modules' || entry === 'test') continue;
      walk(full, out);
    } else if (/\.(svelte|css|ts)$/.test(entry) && !entry.endsWith('.test.ts')) {
      out.push(full);
    }
  }
  return out;
}

const files = walk(srcDir);

function stripComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, '');
}

function extractBlocks(source: string, marker: string): string[] {
  const blocks: string[] = [];
  let index = source.indexOf(marker);
  while (index >= 0) {
    const open = source.indexOf('{', index);
    if (open < 0) break;
    let depth = 0;
    let end = open;
    for (; end < source.length; end += 1) {
      if (source[end] === '{') depth += 1;
      else if (source[end] === '}') {
        depth -= 1;
        if (depth === 0) break;
      }
    }
    blocks.push(source.slice(open + 1, end));
    index = source.indexOf(marker, end);
  }
  return blocks;
}

const FORBIDDEN_ANIMATED = /\b(width|height|top|left|right|margin|padding|backdrop-filter)\b/;

const tokensCss = readFileSync(resolve(srcDir, 'lib/tokens/tokens.css'), 'utf8');

afterEach(() => {
  document.documentElement.removeAttribute('data-motion');
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('reduced-motion tokens', () => {
  it('collapses every motion duration under [data-motion="reduced"]', () => {
    const block = extractBlocks(tokensCss, '[data-motion="reduced"]')[0] ?? '';
    expect(block).toMatch(/--g-dur-instant:\s*0ms/);
    for (const token of ['fast', 'base', 'slow', 'celebrate', 'tween', 'pulse']) {
      expect(block, `--g-dur-${token}`).toMatch(new RegExp(`--g-dur-${token}:\\s*1ms`));
    }
  });

  it('collapses every motion duration under prefers-reduced-motion: reduce', () => {
    const block = extractBlocks(tokensCss, '@media (prefers-reduced-motion: reduce)')[0] ?? '';
    expect(block).toMatch(/--g-dur-instant:\s*0ms/);
    for (const token of ['fast', 'base', 'slow', 'celebrate', 'tween', 'pulse']) {
      expect(block, `--g-dur-${token}`).toMatch(new RegExp(`--g-dur-${token}:\\s*1ms`));
    }
  });

  it('keeps the tween token defined for normal, expressive and reduced motion', () => {
    expect(tokensCss).toMatch(/:root[\s\S]*?--g-dur-tween:\s*260ms/);
    expect(tokensCss).toMatch(/\[data-motion="expressive"\][\s\S]*?--g-dur-tween:\s*320ms/);
  });
});

describe('animated components honour reduced motion', () => {
  it('every component or stylesheet with @keyframes has a reduced-motion guard', () => {
    const offenders: string[] = [];
    for (const file of files) {
      if (!/\.(svelte|css)$/.test(file)) continue;
      const source = stripComments(readFileSync(file, 'utf8'));
      if (!source.includes('@keyframes')) continue;
      const guarded =
        source.includes('prefers-reduced-motion') ||
        source.includes('data-motion') ||
        source.includes('motionMs') ||
        source.includes('fieldShouldRun') ||
        source.includes('prefersReducedMotion');
      if (!guarded) offenders.push(relative(root, file));
    }
    expect(offenders).toEqual([]);
  });

  it('ambient Field disables the loop when reduced motion is requested', () => {
    const field = readFileSync(resolve(srcDir, 'lib/ambient/Field.svelte'), 'utf8');
    const model = readFileSync(resolve(srcDir, 'lib/ambient/field.ts'), 'utf8');
    expect(field).toContain("matchMedia('(prefers-reduced-motion: reduce)')");
    expect(field).toContain('fieldShouldRun');
    expect(model).toMatch(/reducedMotion/);
    expect(field).toContain("style:animation={running ? 'field-drift 32s linear infinite' : 'none'}");
  });

  it('NumberTween reads the tween token and has no raw duration constant', () => {
    const source = readFileSync(resolve(srcDir, 'lib/wallet/NumberTween.svelte'), 'utf8');
    expect(source).toContain("motionMs('--g-dur-tween')");
    expect(source).toContain('prefersReducedMotion()');
    expect(source).not.toMatch(/TWEEN_DURATION|260/);
  });

  it('onboarding step fly transition is driven by motionMs()', () => {
    const source = readFileSync(resolve(srcDir, 'lib/onboarding/OnboardingShell.svelte'), 'utf8');
    expect(source).toContain("motionMs('--g-dur-base')");
    expect(source).toContain("in:fly={{ x:");
  });
});

describe('composited motion + performance budgets', () => {
  it('no @keyframes animate width/height/top/left/right/margin/padding/backdrop-filter', () => {
    const offenders: string[] = [];
    for (const file of files) {
      if (!/\.(svelte|css)$/.test(file)) continue;
      const source = stripComments(readFileSync(file, 'utf8'));
      for (const block of extractBlocks(source, '@keyframes')) {
        for (const match of block.matchAll(/([a-z-]+)\s*:/g)) {
          const prop = match[1];
          if (FORBIDDEN_ANIMATED.test(prop)) {
            offenders.push(`${relative(root, file)}: keyframes animate ${prop}`);
          }
        }
      }
    }
    expect(offenders).toEqual([]);
  });

  it('no transition declaration animates layout or backdrop-filter', () => {
    const offenders: string[] = [];
    for (const file of files) {
      if (!/\.(svelte|css)$/.test(file)) continue;
      const source = stripComments(readFileSync(file, 'utf8'));
      for (const match of source.matchAll(/transition\s*:\s*([^;]+);/g)) {
        const declaration = match[1];
        for (const prop of declaration.matchAll(/\b([a-z][a-z-]*)\b/g)) {
          if (FORBIDDEN_ANIMATED.test(prop[1])) {
            offenders.push(`${relative(root, file)}: transition ${declaration.trim()}`);
            break;
          }
        }
      }
    }
    expect(offenders).toEqual([]);
  });

  it('will-change is only used reactively by the ambient field', () => {
    const offenders: string[] = [];
    for (const file of files) {
      const source = readFileSync(file, 'utf8');
      if (!source.includes('will-change')) continue;
      if (relative(root, file) === 'src/lib/ambient/Field.svelte') continue;
      offenders.push(relative(root, file));
    }
    expect(offenders).toEqual([]);
    const field = readFileSync(resolve(srcDir, 'lib/ambient/Field.svelte'), 'utf8');
    expect(field).toContain("style:will-change={running ? 'transform, opacity' : 'auto'}");
    expect(field).not.toContain('will-change: transform, opacity;');
  });

  it('no raw ms/cubic-bezier motion literals outside tokens.css and ambient', () => {
    const offenders: string[] = [];
    for (const file of files) {
      if (!/\.(svelte|css)$/.test(file)) continue;
      const rel = relative(root, file);
      if (rel === 'src/lib/tokens/tokens.css' || rel.startsWith('src/lib/ambient/')) continue;
      const source = stripComments(readFileSync(file, 'utf8'));
      const motionDecl = /(?:animation|transition)(?:-[a-z]+)?\s*:[^;]*\b\d+(?:\.\d+)?m?s\b/gi;
      if (motionDecl.test(source) || /cubic-bezier\s*\(/i.test(source)) {
        offenders.push(rel);
      }
    }
    expect(offenders).toEqual([]);
  });
});

describe('JS motion helpers', () => {
  it('wallet motionMs returns 0 under reduced motion and reads the token otherwise', async () => {
    const { motionMs, staggerDelayMs } = await import('./wallet/motion');
    const original = Object.getOwnPropertyDescriptor(window, 'matchMedia');
    Object.defineProperty(window, 'matchMedia', {
      configurable: true,
      writable: true,
      value: vi.fn(() => ({ matches: true, media: '(prefers-reduced-motion: reduce)' })),
    });
    try {
      expect(motionMs('--g-dur-tween')).toBe(0);
      expect(staggerDelayMs(3)).toBe(0);
    } finally {
      if (original) Object.defineProperty(window, 'matchMedia', original);
      else Reflect.deleteProperty(window, 'matchMedia');
    }
    document.documentElement.setAttribute('data-motion', 'reduced');
    expect(motionMs('--g-dur-tween')).toBe(0);
  });

  it('theme motionScale collapses to 0 for reduced and expands for expressive', async () => {
    const theme = await import('./theme.svelte');
    theme.resetThemeStore();
    theme.setMotion('normal');
    expect(theme.motionScale()).toBe(1);
    theme.setMotion('expressive');
    expect(theme.motionScale()).toBe(1.25);
    theme.setMotion('reduced');
    expect(theme.motionScale()).toBe(0);
    theme.resetThemeStore();
  });

  it('onboarding motionMs collapses under data-motion="reduced"', async () => {
    const { motionMs } = await import('./onboarding/motion');
    document.documentElement.setAttribute('data-motion', 'reduced');
    expect(motionMs('--g-dur-base')).toBe(0);
  });
});
