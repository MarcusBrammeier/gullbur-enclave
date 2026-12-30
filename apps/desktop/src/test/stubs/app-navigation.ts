import { vi } from 'vitest';

// Vitest stub for SvelteKit's `$app/navigation` — there is no router under
// jsdom, so navigation calls are recorded and resolve as no-ops.
export const goto = vi.fn(async (_url: string, _options?: unknown) => {});
export const invalidate = vi.fn(async () => {});
export const invalidateAll = vi.fn(async () => {});

type AfterNavigateCallback = (navigation: {
  to?: { url: URL } | null;
  from?: { url: URL } | null;
  type?: string;
}) => void | Promise<void>;

const afterNavigateCallbacks = new Set<AfterNavigateCallback>();

export function afterNavigate(callback: AfterNavigateCallback): void {
  afterNavigateCallbacks.add(callback);
}

/** Test helper: simulate an afterNavigate lifecycle callback for a route change. */
export async function __triggerAfterNavigate(url: string, type = 'goto'): Promise<void> {
  const target = new URL(url, 'http://localhost');
  const navigation = { to: { url: target }, from: null, type };
  for (const callback of [...afterNavigateCallbacks]) {
    await callback(navigation);
  }
}

/** Test helper: clear callbacks registered by previously mounted layouts. */
export function __resetAfterNavigate(): void {
  afterNavigateCallbacks.clear();
}
