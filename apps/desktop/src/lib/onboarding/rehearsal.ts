/**
 * Deterministic screenshot/rehearsal fixture: a valid 24-word BIP-39 phrase
 * derived from the fixed public entropy 0x01..0x20. It is not a secret and must
 * never be used to hold funds; it only lets the harness open the seed/verify
 * steps without an IPC backend.
 *
 * Kept in its own module so the demo build can alias it to an empty stub and
 * ship no seed-shaped fixture.
 */
export const REHEARSAL_SEED_PHRASE =
  'absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain scrub monitor lady beyond';

export const REHEARSAL_WORDS: readonly string[] = REHEARSAL_SEED_PHRASE.split(' ');
