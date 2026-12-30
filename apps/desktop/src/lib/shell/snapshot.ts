import { trustFixtures } from '../trust/fixtures';
import type { TrustFact } from '../trust/types';

/** One chip in the shell's trust region: a fact plus the chain it speaks for. */
export interface TrustSnapshotItem {
  chain: string;
  fact: TrustFact;
}

/**
 * Placeholder snapshot until the engine publishes a real TrustSnapshot to the
 * UI: the four fixture states, rendered inside the shell on every route.
 */
export const defaultTrustSnapshot: TrustSnapshotItem[] = [
  { chain: 'BTC', fact: trustFixtures.verified },
  { chain: 'BTC', fact: trustFixtures.unverified },
  { chain: 'BTC', fact: trustFixtures.failed },
  { chain: 'XMR', fact: trustFixtures.read_only },
];
