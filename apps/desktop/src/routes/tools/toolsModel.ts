/**
 * Tools route tab model (`/tools#<tab>`). Pure helpers so hash routing and tab
 * labels stay testable without a router.
 */

export const TOOL_TABS = [
  {
    id: 'x402',
    label: 'x402 Pay',
    summary: 'Approval-gated HTTP 402 micropayments on Base Sepolia or Base.',
  },
  {
    id: 'contract',
    label: 'Contract Call',
    summary: 'Read-only EVM eth_call with 32-byte word-chunked hex output.',
  },
  {
    id: 'rbf',
    label: 'Raw RBF / Broadcast',
    summary: 'Replace an unconfirmed BTC/LTC transaction or return raw replacement hex.',
  },
] as const;

export type ToolTabId = (typeof TOOL_TABS)[number]['id'];

export const DEFAULT_TOOL_TAB: ToolTabId = 'x402';

/** Legacy `/tools#speed-up` deep links resolve to the RBF tab. */
const HASH_ALIASES: Record<string, ToolTabId> = {
  'speed-up': 'rbf',
  speedup: 'rbf',
  'contract-call': 'contract',
  pay: 'x402',
};

export function isToolTabId(value: string): value is ToolTabId {
  return TOOL_TABS.some((tab) => tab.id === value);
}

/** Normalise `location.hash` (`#contract`, `contract`, `#speed-up`) to a tab id. */
export function toolTabFromHash(hash: string): ToolTabId {
  const raw = hash.replace(/^#/, '').trim().toLowerCase();
  if (!raw) return DEFAULT_TOOL_TAB;
  if (isToolTabId(raw)) return raw;
  return HASH_ALIASES[raw] ?? DEFAULT_TOOL_TAB;
}

export function toolTabLabel(id: ToolTabId): string {
  return TOOL_TABS.find((tab) => tab.id === id)?.label ?? id;
}
