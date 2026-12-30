/**
 * Demo-build trust fact. Every chip in the demo bundle renders this fact:
 * unverified, not checked, labelled "Demo".
 *
 * Kept in a .ts module so no .svelte file outside src/lib/trust needs to
 * mention trust states.
 */
import { unverified, type TrustFact } from '../trust/types';

export function demoTrustFact(): TrustFact {
  return unverified('lock', 'Demo', 'not_checked');
}
