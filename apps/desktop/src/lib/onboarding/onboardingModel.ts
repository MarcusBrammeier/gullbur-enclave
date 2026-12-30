/**
 * Pure onboarding helpers — no DOM, no runes, no colour decisions.
 *
 * The seed screen owns no clipboard path at all; the vault store owns key
 * material. Everything here is deterministic given its arguments so the
 * onboarding route can be tested without the IPC backend.
 */
import { BIP39_ENGLISH, isWord } from './wordlist';

export type PasswordStrength = 'Weak' | 'Fair' | 'Strong';

/**
 * Text-only entropy heuristic: length plus character classes. The meter renders
 * this label as text (design: Weak/Fair/Strong, no colour bar).
 *
 * - Strong: 16+ characters and 3+ classes (lower/upper/digit/symbol)
 * - Fair:   12+ characters and 2+ classes
 * - Weak:   everything else (including empty)
 */
export function passwordStrength(pw: string): PasswordStrength {
  let classes = 0;
  if (/[a-z]/.test(pw)) classes += 1;
  if (/[A-Z]/.test(pw)) classes += 1;
  if (/[0-9]/.test(pw)) classes += 1;
  if (/[^A-Za-z0-9]/.test(pw)) classes += 1;
  if (pw.length >= 16 && classes >= 3) return 'Strong';
  if (pw.length >= 12 && classes >= 2) return 'Fair';
  return 'Weak';
}

export interface RestoreInvalidWord {
  /** Zero-based position in the phrase; the UI shows index + 1. */
  index: number;
  word: string;
}

export interface RestoreValidation {
  words: string[];
  invalid: RestoreInvalidWord[];
  countOk: boolean;
}

/**
 * Split a recovery phrase on whitespace, lowercase it, and flag words that are
 * not in the BIP-39 English list. A restore phrase must be 12 or 24 words.
 */
export function validateRestoreWords(input: string): RestoreValidation {
  const words = input.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const invalid: RestoreInvalidWord[] = [];
  words.forEach((word, index) => {
    if (!isWord(word)) invalid.push({ index, word });
  });
  return { words, invalid, countOk: words.length === 12 || words.length === 24 };
}

export interface VerifyChallenge {
  /** Zero-based index into the 24-word seed phrase. */
  index: number;
  answer: string;
  choices: string[];
}

function randomInt(rng: () => number, maxExclusive: number): number {
  const raw = rng();
  const clamped = Number.isFinite(raw) ? Math.min(Math.max(raw, 0), 1 - Number.EPSILON) : 0;
  return Math.floor(clamped * maxExclusive);
}

function shuffle<T>(items: T[], rng: () => number): T[] {
  for (let i = items.length - 1; i > 0; i -= 1) {
    const j = randomInt(rng, i + 1);
    [items[i], items[j]] = [items[j], items[i]];
  }
  return items;
}

/**
 * Pick `count` distinct positions from the seed phrase (default 3). Each
 * challenge offers four shuffled choices: the true word plus three decoys drawn
 * from the BIP-39 list. Deterministic when a seeded rng is supplied.
 */
export function pickVerifyChallenges(
  words: string[],
  count = 3,
  rng: () => number = Math.random,
): VerifyChallenge[] {
  const total = Math.max(0, words.length);
  const wanted = Math.min(Math.max(0, count), total);
  const pool = Array.from({ length: total }, (_, i) => i);
  const chosen: number[] = [];
  for (let i = 0; i < wanted; i += 1) {
    const j = i + randomInt(rng, pool.length - i);
    [pool[i], pool[j]] = [pool[j], pool[i]];
    chosen.push(pool[i]);
  }

  return chosen.map((index) => {
    const answer = words[index];
    const choices: string[] = [answer];

    // Draw decoys from the full wordlist; the guard keeps a degenerate rng
    // (constant 0) from looping forever, and the fallback scan fills the rest.
    let guard = 0;
    while (choices.length < 4 && guard < 200) {
      guard += 1;
      const candidate = BIP39_ENGLISH[randomInt(rng, BIP39_ENGLISH.length)];
      if (!choices.includes(candidate)) choices.push(candidate);
    }
    if (choices.length < 4) {
      for (const candidate of BIP39_ENGLISH) {
        if (!choices.includes(candidate)) choices.push(candidate);
        if (choices.length === 4) break;
      }
    }

    return { index, answer, choices: shuffle(choices, rng) };
  });
}

export const CAPABILITIES_SEEN_KEY = 'gullbur:capabilities-seen';

/** Record that the mandatory capabilities step was completed (best-effort). */
export function markCapabilitiesSeen(): void {
  if (typeof localStorage === 'undefined') return;
  try {
    localStorage.setItem(CAPABILITIES_SEEN_KEY, '1');
  } catch {
    // Storage unavailable (private mode / opaque origin) — the in-memory flow
    // still enforces the step; the flag is only a convenience marker.
  }
}

/** Read the capabilities-seen marker; false when storage is unavailable. */
export function capabilitiesSeen(): boolean {
  if (typeof localStorage === 'undefined') return false;
  try {
    return localStorage.getItem(CAPABILITIES_SEEN_KEY) === '1';
  } catch {
    return false;
  }
}

// The rehearsal phrase lives in its own module so the demo build can alias it
// to an empty stub (no seed-shaped fixture in dist-demo); re-exported here for
// the normal build and the onboarding tests.
export { REHEARSAL_SEED_PHRASE, REHEARSAL_WORDS } from './rehearsal';
