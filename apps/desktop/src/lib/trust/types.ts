/**
 * Mirror of crates/vault-trust/src/lib.rs. The Rust registry is authoritative; a Rust test asserts these two
 * lists are equal, so drift fails `cargo test` rather than shipping.
 *
 * Rule: `verified` cannot be constructed in the UI. Only `unverified` and `readOnly` have local constructors.
 */

export type TrustState = 'verified' | 'unverified' | 'failed' | 'read_only';

/**
 * What the chip is attached to. The chip's aria-label must name the subject the
 * user is looking at: a Send action, a chain's broadcast capability, or a
 * specific matrix cell ("BTC Signing").
 */
export type TrustChipContext = 'send' | 'broadcast' | 'capability';

export type UnverifiedReason =
  | 'not_checked'
  | 'backend_unavailable'
  | 'pending'
  | 'feature_absent';

export const TRUST_FACT_IDS = ["lock", "signing", "provenance", "network", "backup", "broadcast", "binary", "fee"] as const;

export type TrustFactId = (typeof TRUST_FACT_IDS)[number];

export interface TrustEvidence {
  /** The engine is the only legal producer. */
  readonly source: 'engine';
  /** Epoch ms, always > 0. */
  readonly checked_at: number;
  /** Verbatim values the evidence drawer shows. */
  readonly raw: Readonly<Record<string, string>>;
  /** One sentence: what this means. */
  readonly meaning: string;
  /** One sentence: what the user can do. */
  readonly action: string;
}

interface Base<Id extends string> {
  readonly id: Id;
  readonly label: string;
}

export interface VerifiedFact<Id extends string = TrustFactId> extends Base<Id> {
  readonly state: 'verified';
  readonly summary: string;
  readonly evidence: TrustEvidence;
}

export interface UnverifiedFact<Id extends string = TrustFactId> extends Base<Id> {
  readonly state: 'unverified';
  readonly reason: UnverifiedReason;
  /** Chip text: "Not verified". Never "OK". */
  readonly summary: 'Not verified';
}

export interface FailedFact<Id extends string = TrustFactId> extends Base<Id> {
  readonly state: 'failed';
  readonly reason: string;
  readonly evidence: TrustEvidence;
}

export interface ReadOnlyFact<Id extends string = TrustFactId> extends Base<Id> {
  readonly state: 'read_only';
  readonly why: string;
  /** Chip text: "Receive only". A scope statement, never an error. */
  readonly summary: 'Receive only';
}

export type TrustFact<Id extends string = TrustFactId> =
  | VerifiedFact<Id>
  | UnverifiedFact<Id>
  | FailedFact<Id>
  | ReadOnlyFact<Id>;

export function unverified(id: TrustFactId, label: string, reason: UnverifiedReason = 'not_checked'): UnverifiedFact {
  return { id, label, state: 'unverified', reason, summary: 'Not verified' };
}

export function readOnly(id: string, label: string, why: string): ReadOnlyFact<string> {
  return { id, label, state: 'read_only', why, summary: 'Receive only' };
}

/** Grayscale-distinct shapes: filled / bare / inverted+bar / outlined. */
export function chipShape(state: TrustState): 'filled' | 'bare' | 'inverted' | 'outlined' {
  switch (state) {
    case 'verified':
      return 'filled';
    case 'unverified':
      return 'bare';
    case 'failed':
      return 'inverted';
    case 'read_only':
      return 'outlined';
  }
}
