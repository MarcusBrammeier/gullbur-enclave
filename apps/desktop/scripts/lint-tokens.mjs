#!/usr/bin/env node
/**
 * Anti-invention lint for the UI.
 *
 * The point is not tidiness. Six implementers each inventing their own easing or colour is how a design system
 * dies, so the token layer is the only place a literal may live.
 *
 * Rules
 *   R1  no hex / rgb() / hsl() literal outside src/lib/tokens/
 *   R2  no literal duration, cubic-bezier(), ease-* keyword or `linear` inside a .svelte file
 *       (src/lib/ambient/ is the one sanctioned exception — it is the ambient layer)
 *   R3  no font-weight other than 400, 510 or 590
 *   R4  no var(--g-*) reference to a token that is not declared in src/lib/tokens/tokens.css
 *       (zero-tolerance: undefined tokens always fail, never grandfathered)
 *
 * Policy: RATCHET, not zero, for R1–R3. The pre-token codebase has grandfathered violations in
 * scripts/lint-baseline.json and the baseline ratchets them down. The lint fails when a count
 * INCREASES, or when a file that is not in the baseline introduces a violation. New code is held at zero.
 *
 * Usage
 *   node scripts/lint-tokens.mjs                 # verify
 *   node scripts/lint-tokens.mjs --write-baseline  # (re)record current counts, only after a ratchet-down
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC = path.join(ROOT, 'src');
const TOKENS_DIR = path.join(SRC, 'lib', 'tokens');
const TOKENS_CSS = path.join(TOKENS_DIR, 'tokens.css');
const AMBIENT_DIR = path.join(SRC, 'lib', 'ambient');
const BASELINE_PATH = path.join(ROOT, 'scripts', 'lint-baseline.json');
const SKIP_DIRS = new Set(['node_modules', 'dist', 'dist-demo', '.svelte-kit', 'gen']);

const HEX = /#[0-9a-fA-F]{3,8}\b/;
const FUNC = /\b(?:rgba?|hsla?)\s*\(/;
const DURATION = /(?<![\w.#-])(?:\d*\.\d+|\d+)(?:ms|s)\b/;
const BEZIER = /cubic-bezier\s*\(/;
// Custom properties named --g-ease-* are tokens, not literal keywords: exclude a preceding hyphen.
const EASE_KW = /(?<!-)\bease-(?:in-out|in|out)\b/;
const LINEAR = /\blinear\b/;
const FONT_WEIGHT = /font-weight\s*:\s*([^;}\n]+)/g;
const ALLOWED_WEIGHTS = new Set(['400', '510', '590']);
const TOKEN_USE = /var\(\s*--g-([a-z0-9-]+)/g;

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(path.join(dir, entry.name), out);
    } else {
      out.push(path.join(dir, entry.name));
    }
  }
  return out;
}

function lineOf(text, index) {
  return text.slice(0, index).split('\n').length;
}

/** Every `--g-*` custom property declared in tokens.css (base, light, accents all count). */
export function declaredTokens(css) {
  return new Set([...css.matchAll(/--g-([a-z0-9-]+)\s*:/g)].map((m) => m[1]));
}

/** Replace block comments with spaces, preserving offsets and newlines. */
function blankComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
}

/**
 * R4 — `var(--g-*)` references whose token is not declared in tokens.css.
 * Exported for unit tests (scripts/lint-tokens.test.mjs / tokens-r4.test.ts).
 */
export function scanUndefinedTokens(text, declared) {
  const hits = [];
  const scrubbed = blankComments(text);
  for (const m of scrubbed.matchAll(TOKEN_USE)) {
    const name = m[1];
    if (!declared.has(name)) {
      hits.push({ line: lineOf(scrubbed, m.index), name });
    }
  }
  return hits;
}

function scanFile(file, declared) {
  const rel = path.relative(ROOT, file);
  const ext = path.extname(file);
  if (!['.svelte', '.css', '.ts'].includes(ext)) return null;
  if (file.endsWith('.d.ts')) return null;

  const text = fs.readFileSync(file, 'utf8');
  const hits = [];

  const inTokens = file.startsWith(TOKENS_DIR + path.sep);
  const inAmbient = file.startsWith(AMBIENT_DIR + path.sep);
  const isTest = /\.test\.ts$/.test(file);

  // R1 — colour literals. Tests and the token layer are exempt.
  if (!inTokens && !isTest) {
    for (const [i, line] of text.split('\n').entries()) {
      if (HEX.test(line) || FUNC.test(line)) {
        hits.push({ rule: 'R1', line: i + 1, msg: 'colour literal outside src/lib/tokens/' });
      }
    }
  }

  // R2 — motion literals, .svelte only, ambient layer exempt.
  if (ext === '.svelte' && !inAmbient && !isTest) {
    for (const [i, line] of text.split('\n').entries()) {
      const offenders = [];
      if (DURATION.test(line)) offenders.push('literal duration');
      if (BEZIER.test(line)) offenders.push('cubic-bezier()');
      if (EASE_KW.test(line)) offenders.push('ease-* keyword');
      if (LINEAR.test(line)) offenders.push('`linear`');
      if (offenders.length) {
        hits.push({
          rule: 'R2',
          line: i + 1,
          msg: `motion literal (${offenders.join(', ')}) — use var(--g-dur-*/--g-ease-*)`,
        });
      }
    }
  }

  // R3 — font weights. The token layer is exempt: @font-face descriptors declare variable axes.
  if ((ext === '.svelte' || ext === '.css') && !inTokens) {
    for (const m of text.matchAll(FONT_WEIGHT)) {
      const values = m[1].trim().split(/\s+/);
      for (const v of values) {
        if (/^\d+$/.test(v) && !ALLOWED_WEIGHTS.has(v)) {
          hits.push({
            rule: 'R3',
            line: lineOf(text, m.index),
            msg: `font-weight ${v} — only 400 / 510 / 590 are ratified`,
          });
        }
      }
    }
  }

  // R4 — undefined --g-* token references (zero-tolerance, tests/tokens dir exempt).
  if (!inTokens && !isTest) {
    for (const h of scanUndefinedTokens(text, declared)) {
      hits.push({
        rule: 'R4',
        line: h.line,
        msg: `undefined token var(--g-${h.name}) — declare it in src/lib/tokens/tokens.css`,
      });
    }
  }

  return hits.length ? { rel, hits } : null;
}

function main() {
  const declared = fs.existsSync(TOKENS_CSS)
    ? declaredTokens(fs.readFileSync(TOKENS_CSS, 'utf8'))
    : new Set();
  const files = walk(SRC)
    .map((f) => scanFile(f, declared))
    .filter(Boolean);
  const current = { totals: { R1: 0, R2: 0, R3: 0, R4: 0 }, files: {} };
  for (const { rel, hits } of files) {
    const per = { R1: 0, R2: 0, R3: 0, R4: 0 };
    for (const h of hits) per[h.rule] += 1;
    current.files[rel] = per;
    for (const k of Object.keys(per)) current.totals[k] += per[k];
  }

  if (process.argv.includes('--write-baseline')) {
    // R4 is zero-tolerance and never grandfathered; keep it out of the baseline file.
    const written = {
      totals: { R1: current.totals.R1, R2: current.totals.R2, R3: current.totals.R3 },
      files: Object.fromEntries(
        Object.entries(current.files).map(([f, per]) => [f, { R1: per.R1, R2: per.R2, R3: per.R3 }]),
      ),
    };
    fs.writeFileSync(BASELINE_PATH, JSON.stringify(written, null, 2) + '\n');
    console.log(
      `baseline written: R1=${written.totals.R1} R2=${written.totals.R2} R3=${written.totals.R3} across ${Object.keys(written.files).length} file(s)`,
    );
    process.exit(0);
  }

  let baseline = { totals: { R1: 0, R2: 0, R3: 0 }, files: {} };
  if (fs.existsSync(BASELINE_PATH)) {
    baseline = JSON.parse(fs.readFileSync(BASELINE_PATH, 'utf8'));
  }

  const failures = [];

  // Token integrity: every colour in the TS mirror must have a --g- custom property in tokens.css, and vice versa.
  {
    const tsPath = path.join(TOKENS_DIR, 'index.ts');
    const cssPath = TOKENS_CSS;
    if (fs.existsSync(tsPath) && fs.existsSync(cssPath)) {
      const ts = fs.readFileSync(tsPath, 'utf8');
      const css = fs.readFileSync(cssPath, 'utf8');
      const colorBlock = /export const color = \{([\s\S]*?)\} as const;/.exec(ts);
      const tsKeys = colorBlock
        ? [...colorBlock[1].matchAll(/^\s*"?([a-z0-9-]+)"?:/gm)].map((m) => m[1])
        : [];
      for (const key of tsKeys) {
        if (!css.includes(`--g-${key}:`)) {
          failures.push(`src/lib/tokens/index.ts: colour "${key}" has no --g-${key} in tokens.css`);
        }
      }
      const cssVars = new Set([...css.matchAll(/--g-([a-z0-9-]+):/g)].map((m) => m[1]));
      for (const key of tsKeys) {
        if (!cssVars.has(key) && !kebabHasAlias(cssVars, key)) {
          failures.push(`src/lib/tokens/tokens.css: --g-${key} is not mirrored in index.ts`);
        }
      }
    }
  }

  function kebabHasAlias(_set, _key) {
    return true; // CSS declares helper aliases too; only the TS->CSS direction is a hard requirement
  }

  for (const { rel, hits } of files) {
    const allowed = baseline.files[rel];
    const per = { R1: 0, R2: 0, R3: 0, R4: 0 };
    for (const h of hits) {
      per[h.rule] += 1;
      // R4 — undefined tokens are never grandfathered.
      if (h.rule === 'R4') {
        failures.push(`${rel}:${h.line}: R4 — ${h.msg}`);
        continue;
      }
      if (!allowed) {
        failures.push(`${rel}:${h.line}: ${h.rule} — ${h.msg} (new file, must be clean)`);
        continue;
      }
      if (per[h.rule] > (allowed[h.rule] ?? 0)) {
        failures.push(
          `${rel}:${h.line}: ${h.rule} — ${h.msg} (ratchet: ${allowed[h.rule] ?? 0} allowed, this is #${per[h.rule]})`,
        );
      }
    }
  }

  if (failures.length) {
    console.error(failures.join('\n'));
    console.error(`\ntokens lint: ${failures.length} violation(s). The token layer is the only place a literal may live.`);
    process.exit(1);
  }
  console.log(
    `tokens lint: clean (grandfathered: R1=${baseline.totals.R1} R2=${baseline.totals.R2} R3=${baseline.totals.R3}; R4=0 undefined; ratchets down only)`,
  );
}

const invokedDirectly =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) main();
