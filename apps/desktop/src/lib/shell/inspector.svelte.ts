import type { TrustFact } from '../trust/types';

/**
 * Shell inspector state shared by the layout and any route that opens evidence.
 * The layout binds AppShell to this object, so a route only calls openEvidence(fact).
 */
export const inspector = $state<{ open: boolean; fact: TrustFact | null }>({
  open: false,
  fact: null,
});

export function openEvidence(fact: TrustFact): void {
  inspector.fact = fact;
  inspector.open = true;
}

export function closeEvidence(): void {
  inspector.open = false;
}
