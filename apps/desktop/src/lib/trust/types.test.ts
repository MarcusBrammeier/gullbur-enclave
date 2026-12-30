import { describe, expect, it } from 'vitest';
import { TRUST_FACT_IDS } from './types';
import type { TrustEvidence, VerifiedFact } from './types';

describe('trust types mirror', () => {
  it('lists exactly the eight engine fact ids in order', () => {
    expect([...TRUST_FACT_IDS]).toEqual([
      'lock',
      'signing',
      'provenance',
      'network',
      'backup',
      'broadcast',
      'binary',
      'fee',
    ]);
    expect(TRUST_FACT_IDS).toHaveLength(8);
  });

  it('has a unique fact id for every entry', () => {
    expect(new Set(TRUST_FACT_IDS).size).toBe(TRUST_FACT_IDS.length);
  });

  it('requires evidence on a verified fact', () => {
    const evidence: TrustEvidence = {
      source: 'engine',
      checked_at: 1_700_000_000_000,
      raw: { txid: 'abc' },
      meaning: 'The node accepted the transaction and returned this txid.',
      action: 'Nothing to do.',
    };
    const verified: VerifiedFact<'broadcast'> = {
      id: 'broadcast',
      label: 'Broadcast',
      state: 'verified',
      summary: 'Broadcast confirmed by the node',
      evidence,
    };
    expect(verified.evidence).toBe(evidence);

    // @ts-expect-error a verified fact without evidence is a type error (evidence is required)
    const withoutEvidence: VerifiedFact = {
      id: 'signing',
      label: 'Signing key',
      state: 'verified',
      summary: 'Signing key verified',
    };
    expect(withoutEvidence.state).toBe('verified');
  });
});
