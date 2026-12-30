import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { declaredTokens, scanUndefinedTokens } from '../../../scripts/lint-tokens.mjs';

const root = process.cwd();
const cssPath = resolve(root, 'src/lib/tokens/tokens.css');
const css = readFileSync(cssPath, 'utf8');
const declared = declaredTokens(css);

describe('R4 undefined-token lint helpers', () => {
  it('collects every --g-* declaration from tokens.css, including theme and accent blocks', () => {
    for (const name of [
      'canvas',
      'font-mono',
      'font-sans',
      'scrim',
      'z-dialog',
      'z-toast',
      'control-md',
      'dur-fast',
      'ease-out',
      'ease-spring',
      'accent-pressed',
      'accent-text',
      'surface-hover',
      'critical-subtle',
      'warn-subtle',
      'verified-subtle',
    ]) {
      expect(declared.has(name)).toBe(true);
    }
    // 59 original tokens remain declared.
    expect(declared.size).toBeGreaterThanOrEqual(59);
  });

  it('flags references to undefined tokens with the right line number', () => {
    const text = ['const a = "var(--g-accent)";', 'const b = "var(--g-does-not-exist)";', 'var(--g-font-mono)'].join('\n');
    const hits = scanUndefinedTokens(text, new Set(['accent', 'font-mono']));
    expect(hits).toEqual([{ line: 2, name: 'does-not-exist' }]);
  });

  it('accepts var() references with fallbacks when the token is declared', () => {
    expect(scanUndefinedTokens('color: var(--g-font-mono, monospace);', new Set(['font-mono']))).toEqual([]);
  });

  it('ignores references inside block comments', () => {
    const text = '/* var(--g-commented-out) */\ncolor: var(--g-accent);';
    expect(scanUndefinedTokens(text, new Set(['accent']))).toEqual([]);
  });

  it('finds zero undefined tokens inside tokens.css itself', () => {
    expect(scanUndefinedTokens(css, declared)).toEqual([]);
  });

  it('finds zero undefined tokens in every file under src/lib/ui', () => {
    const dir = resolve(root, 'src/lib/ui');
    const files = readdirSync(dir).filter(
      (f) => /\.(svelte|ts|css)$/.test(f) && !f.endsWith('.test.ts') && statSync(join(dir, f)).isFile(),
    );
    expect(files.length).toBeGreaterThan(15);
    const offenders = [];
    for (const file of files) {
      const hits = scanUndefinedTokens(readFileSync(join(dir, file), 'utf8'), declared);
      for (const hit of hits) offenders.push(`${file}:${hit.line} var(--g-${hit.name})`);
    }
    expect(offenders).toEqual([]);
  });
});
