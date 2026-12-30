import type {
  FailedFact,
  ReadOnlyFact,
  TrustFact,
  UnverifiedFact,
  VerifiedFact,
} from './types';

/** 2026-01-01T00:00:00.000Z */
export const CHECKED_AT = 1767225600000;

/** A verified fact as E1b's signing-key emitter will produce it. */
export const btcSendVerified: VerifiedFact<'signing'> = {
  id: 'signing',
  label: 'BTC send',
  state: 'verified',
  summary: 'Address re-derived from the seed matches the displayed address',
  evidence: {
    source: 'engine',
    checked_at: CHECKED_AT,
    raw: {
      address: 'bc1qexample0displayed',
      derived: 'bc1qexample0displayed',
      derivation: "m/84'/0'/0'/0/0",
      build: '1.0.0-beta.1',
    },
    meaning: 'The address on screen is the one your seed produces, checked before any funds move.',
    action: 'Nothing to do. If this ever fails, stop and check the device before sending.',
  },
};

/** A fact with no check behind it: unverified, never an error. */
export const btcSendUnverified: UnverifiedFact<'signing'> = {
  id: 'signing',
  label: 'BTC send',
  state: 'unverified',
  reason: 'not_checked',
  summary: 'Not verified',
};

/** A failed check still carries its evidence. */
export const btcSendFailed: FailedFact<'signing'> = {
  id: 'signing',
  label: 'BTC send',
  state: 'failed',
  reason: 'Derivation mismatch: displayed address does not match the key-derived address',
  evidence: {
    source: 'engine',
    checked_at: CHECKED_AT,
    raw: {
      address: 'bc1qexample0displayed',
      derived: 'bc1qexample0derived',
      derivation: "m/84'/0'/0'/0/0",
      build: '1.0.0-beta.1',
    },
    meaning: 'The address on screen is not the one your seed produces. Sending is disabled.',
    action: 'Do not send to this address. Check the device and report the mismatch.',
  },
};

/** Monero is receive-only in this release: a scope statement, not a failure. */
export const xmrSendReadOnly: ReadOnlyFact<'signing'> = {
  id: 'signing',
  label: 'XMR send',
  state: 'read_only',
  why: 'This wallet can receive and view Monero. Sending is not enabled in this release.',
  summary: 'Receive only',
};

export const trustFixtures: Record<'verified' | 'unverified' | 'failed' | 'read_only', TrustFact> = {
  verified: btcSendVerified,
  unverified: btcSendUnverified,
  failed: btcSendFailed,
  read_only: xmrSendReadOnly,
};
