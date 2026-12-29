import { describe, it, expect, beforeEach, afterEach } from 'vitest';

import { BIP39_ENGLISH, isWord } from './wordlist';
import {
  CAPABILITIES_SEEN_KEY,
  capabilitiesSeen,
  markCapabilitiesSeen,
  passwordStrength,
  pickVerifyChallenges,
  REHEARSAL_SEED_PHRASE,
  REHEARSAL_WORDS,
  validateRestoreWords,
} from './onboardingModel';

function seededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 4294967296;
  };
}

describe('BIP-39 English wordlist', () => {
  it('has exactly 2048 unique lowercase words', () => {
    expect(BIP39_ENGLISH).toHaveLength(2048);
    expect(new Set(BIP39_ENGLISH).size).toBe(2048);
    for (const word of BIP39_ENGLISH) {
      expect(word).toMatch(/^[a-z]+$/);
    }
  });

  it('contains known BIP-39 words and rejects non-words', () => {
    expect(isWord('abandon')).toBe(true);
    expect(isWord('zoo')).toBe(true);
    expect(isWord('legal')).toBe(true);
    expect(isWord('notaword')).toBe(false);
    expect(isWord('')).toBe(false);
    expect(isWord('Abandon')).toBe(false);
  });
});

describe('validateRestoreWords', () => {
  const twelve = REHEARSAL_WORDS.slice(0, 12);

  it('accepts a 12-word phrase and a 24-word phrase', () => {
    const twelveResult = validateRestoreWords(twelve.join(' '));
    expect(twelveResult.invalid).toEqual([]);
    expect(twelveResult.countOk).toBe(true);
    expect(twelveResult.words).toEqual(twelve);

    const twentyFour = validateRestoreWords(REHEARSAL_SEED_PHRASE);
    expect(twentyFour.invalid).toEqual([]);
    expect(twentyFour.countOk).toBe(true);
    expect(twentyFour.words).toHaveLength(24);
  });

  it('flags an invalid word with its zero-based index and keeps the count', () => {
    const words = [...twelve];
    words[5] = 'notaword';
    const result = validateRestoreWords(words.join(' '));
    expect(result.countOk).toBe(true);
    expect(result.invalid).toEqual([{ index: 5, word: 'notaword' }]);
  });

  it('flags a wrong word count', () => {
    expect(validateRestoreWords(twelve.slice(0, 11).join(' '))).toMatchObject({
      invalid: [],
      countOk: false,
    });
    expect(validateRestoreWords('').countOk).toBe(false);
    expect(validateRestoreWords([...twelve, 'legal'].join(' ')).countOk).toBe(false);
  });

  it('tolerates uppercase and irregular whitespace', () => {
    const messy = `  ${twelve
      .map((word, i) => (i % 2 === 0 ? word.toUpperCase() : word))
      .join('\n\t  ')}  `;
    const result = validateRestoreWords(messy);
    expect(result.words).toEqual(twelve);
    expect(result.invalid).toEqual([]);
    expect(result.countOk).toBe(true);
  });
});

describe('passwordStrength', () => {
  it('returns Weak / Fair / Strong labels for the expected examples', () => {
    expect(passwordStrength('')).toBe('Weak');
    expect(passwordStrength('short')).toBe('Weak');
    expect(passwordStrength('longerpass1')).toBe('Weak');
    expect(passwordStrength('LongEnough123')).toBe('Fair');
    expect(passwordStrength('VeryLongPassw0rd!!')).toBe('Strong');
  });

  it('returns text only — no colour names or class tokens leak from the helper', () => {
    const labels = [
      passwordStrength('x'),
      passwordStrength('LongEnough123'),
      passwordStrength('VeryLongPassw0rd!!'),
    ];
    expect(new Set(labels)).toEqual(new Set(['Weak', 'Fair', 'Strong']));
    for (const label of labels) {
      expect(label).toMatch(/^(Weak|Fair|Strong)$/);
      expect(label).not.toMatch(/critical|warn|success|#[0-9a-f]{3,6}|rgb/i);
    }
  });
});

describe('pickVerifyChallenges', () => {
  it('picks 3 distinct indices with 4 choices each including the answer', () => {
    const challenges = pickVerifyChallenges(REHEARSAL_WORDS);
    expect(challenges).toHaveLength(3);
    expect(new Set(challenges.map((c) => c.index)).size).toBe(3);
    for (const challenge of challenges) {
      expect(challenge.answer).toBe(REHEARSAL_WORDS[challenge.index]);
      expect(challenge.choices).toHaveLength(4);
      expect(new Set(challenge.choices).size).toBe(4);
      expect(challenge.choices).toContain(challenge.answer);
      for (const word of challenge.choices) expect(isWord(word)).toBe(true);
    }
  });

  it('is deterministic for an injected rng', () => {
    const first = pickVerifyChallenges(REHEARSAL_WORDS, 3, seededRng(42));
    const second = pickVerifyChallenges(REHEARSAL_WORDS, 3, seededRng(42));
    expect(second).toEqual(first);

    const other = pickVerifyChallenges(REHEARSAL_WORDS, 3, seededRng(7));
    expect(other).not.toEqual(first);
  });

  it('never picks more challenges than words and handles a constant rng', () => {
    expect(pickVerifyChallenges(['alpha'], 3, () => 0)).toHaveLength(1);
    const degenerate = pickVerifyChallenges(REHEARSAL_WORDS, 3, () => 0);
    expect(degenerate).toHaveLength(3);
    for (const challenge of degenerate) {
      expect(challenge.choices).toHaveLength(4);
      expect(new Set(challenge.choices).size).toBe(4);
    }
  });
});

describe('capabilities-seen marker', () => {
  beforeEach(() => localStorage.clear());
  afterEach(() => localStorage.clear());

  it('defaults to false and is set by markCapabilitiesSeen', () => {
    expect(capabilitiesSeen()).toBe(false);
    markCapabilitiesSeen();
    expect(localStorage.getItem(CAPABILITIES_SEEN_KEY)).toBe('1');
    expect(capabilitiesSeen()).toBe(true);
  });
});
