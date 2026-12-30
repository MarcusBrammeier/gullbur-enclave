/**
 * Command palette item model + fuzzy-ish filtering (P0c).
 *
 * Filtering is deliberately simple and dependency-free: exact/prefix/substring
 * matches rank above ordered-subsequence matches ("rfr" → "Refresh balances"),
 * and ties keep the catalog order so the list is stable while typing.
 */
import type { IconName } from '../ui/icons';

export interface PaletteEntry {
  id: string;
  label: string;
  group: 'Navigate' | 'Actions';
  keywords?: string;
  icon?: IconName;
  run: () => void | Promise<void>;
}

/**
 * Score `text` against `query` (both lowercased internally).
 * Returns null when the query is not an ordered subsequence of the text.
 */
export function fuzzyScore(query: string, text: string): number | null {
  const q = query.trim().toLowerCase();
  const t = text.toLowerCase();
  if (!q) return 0;
  if (!t) return null;

  if (t === q) return 200;
  if (t.startsWith(q)) return 150 - Math.min(50, t.length - q.length);

  const substringAt = t.indexOf(q);
  if (substringAt >= 0) return 100 - Math.min(50, substringAt);

  let qi = 0;
  let score = 0;
  let previous = -2;
  for (let i = 0; i < t.length && qi < q.length; i += 1) {
    if (t[i] !== q[qi]) continue;
    score += i === previous + 1 ? 3 : 1;
    previous = i;
    qi += 1;
  }
  if (qi < q.length) return null;
  return Math.max(1, score);
}

/** Keyword matches use plain substring ranking to avoid subsequence noise. */
function keywordScore(query: string, keywords: string): number | null {
  const q = query.trim().toLowerCase();
  const k = keywords.toLowerCase();
  if (!q || !k) return null;
  const at = k.indexOf(q);
  if (at < 0) return null;
  return 80 - Math.min(40, at);
}

/** Filter entries by best match across label + keywords, highest score first. */
export function filterPaletteItems(entries: readonly PaletteEntry[], query: string): PaletteEntry[] {
  const q = query.trim();
  if (!q) return [...entries];
  const scored: { entry: PaletteEntry; score: number; index: number }[] = [];
  entries.forEach((entry, index) => {
    const labelScore = fuzzyScore(q, entry.label);
    const keywordsScore = entry.keywords ? keywordScore(q, entry.keywords) : null;
    const best = Math.max(labelScore ?? -1, keywordsScore ?? -1);
    if (best >= 0) scored.push({ entry, score: best, index });
  });
  scored.sort((a, b) => (b.score !== a.score ? b.score - a.score : a.index - b.index));
  return scored.map((item) => item.entry);
}
