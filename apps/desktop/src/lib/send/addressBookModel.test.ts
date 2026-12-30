import { describe, it, expect } from 'vitest';
import {
  POISONING_CONFIRM_LABEL,
  POISONING_TITLE,
  addressBookEntriesFor,
  findSimilarKnownAddress,
  knownAddressesFor,
  looksLikeRecipientAddress,
  poisoningWarningText,
  type KnownAddress,
} from './sendModel';
import type { AddressBookEntry } from '../types';

const OWN = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
// Shares payload first-4 (`ar0s`) and last-4 (`5mdq`) with OWN after `bc1`.
const LOOKALIKE = 'bc1qar0spoisonpoisonpoisonpoisonpoison5mdq';
const DIFFERENT = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
const EVM_OWN = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const EVM_LOOKALIKE = '0xd8dA00000000000000000000000000000000A96045';

const BOOK: AddressBookEntry[] = [
  { id: 'a1', network: 'bitcoin', address: 'bc1qbookaddress0000000000000000000000000000', name: 'Alice', created_at: 1 },
  { id: 'b2', network: 'ethereum', address: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F', name: 'Bob', created_at: 1 },
];

describe('address book helpers', () => {
  it('filters address-book entries by selected network', () => {
    expect(addressBookEntriesFor(BOOK, 'bitcoin').map((entry) => entry.name)).toEqual(['Alice']);
    expect(addressBookEntriesFor(BOOK, 'ethereum').map((entry) => entry.name)).toEqual(['Bob']);
    expect(addressBookEntriesFor(BOOK, 'monero')).toEqual([]);
    expect(addressBookEntriesFor(BOOK, '')).toEqual([]);
  });

  it('builds known addresses from address book + own accounts on that network (+ optional history)', () => {
    const accounts = [
      { id: 'btc-0', network: 'bitcoin', address: OWN, label: 'Cold storage' },
      { id: 'evm-0', network: 'ethereum', address: EVM_OWN, label: null },
    ];
    const known = knownAddressesFor('bitcoin', BOOK, accounts, ['bc1qhistory000000000000000000000000000000']);
    expect(known.map((entry) => entry.source)).toEqual(['address_book', 'account', 'history']);
    expect(known[0]).toMatchObject({ address: BOOK[0].address, label: 'Alice' });
    expect(known[1]).toMatchObject({ address: OWN, label: 'Cold storage' });
    expect(known[2]).toMatchObject({ label: 'Recent recipient', source: 'history' });
    // Other networks are excluded entirely.
    expect(known.some((entry) => entry.address === EVM_OWN)).toBe(false);
    expect(knownAddressesFor('', BOOK, accounts)).toEqual([]);
  });

  it('flags a look-alike that shares first-4 and last-4 payload characters with a known address', () => {
    const known: KnownAddress[] = [
      { address: OWN, label: 'Cold storage', source: 'account' },
      { address: EVM_OWN, label: 'Own EVM', source: 'account' },
    ];
    const match = findSimilarKnownAddress(LOOKALIKE, known);
    expect(match).toEqual({ address: OWN, label: 'Cold storage', source: 'account' });

    const evmMatch = findSimilarKnownAddress(EVM_LOOKALIKE, known);
    expect(evmMatch?.address).toBe(EVM_OWN);
  });

  it('does not warn on an identical address (case-insensitive) or a clearly different address', () => {
    const known: KnownAddress[] = [
      { address: OWN, label: 'Cold storage', source: 'account' },
      { address: EVM_OWN, label: 'Own EVM', source: 'account' },
    ];
    expect(findSimilarKnownAddress(OWN, known)).toBeNull();
    expect(findSimilarKnownAddress(`  ${OWN.toUpperCase()}  `, known)).toBeNull();
    expect(findSimilarKnownAddress(DIFFERENT, known)).toBeNull();
    // Same first 4 but different last 4 → no warning.
    expect(findSimilarKnownAddress('bc1qaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1111', known)).toBeNull();
    // Same last 4 but different first 4 → no warning.
    expect(findSimilarKnownAddress('bc1zaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa5mdq', known)).toBeNull();
    // Shares only the chain-wide `bc1q` prefix + suffix: payload prefix differs → no warning.
    expect(findSimilarKnownAddress('bc1qzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz5mdq', known)).toBeNull();
    // Too short to compare safely.
    expect(findSimilarKnownAddress('bc1q5mdq', known)).toBeNull();
  });

  it('does not warn when the candidate is itself a known saved address', () => {
    const known: KnownAddress[] = [
      { address: LOOKALIKE, label: 'Alice', source: 'address_book' },
      { address: OWN, label: 'Cold storage', source: 'account' },
    ];
    expect(findSimilarKnownAddress(LOOKALIKE, known)).toBeNull();
  });

  it('names the look-alike address in the warning copy', () => {
    const text = poisoningWarningText({ address: OWN, label: 'Cold storage', source: 'account' });
    expect(text).toContain(OWN);
    expect(text).toContain('Cold storage');
    expect(text).toContain('first 4 and last 4');
    expect(POISONING_TITLE).toContain('poisoning');
    expect(POISONING_CONFIRM_LABEL).toContain('verified');
  });

  it('gates the save affordance on a plausible recipient address', () => {
    expect(looksLikeRecipientAddress('')).toBe(false);
    expect(looksLikeRecipientAddress('   ')).toBe(false);
    expect(looksLikeRecipientAddress('bc1q')).toBe(false);
    expect(looksLikeRecipientAddress('bc1q with space')).toBe(false);
    expect(looksLikeRecipientAddress(OWN)).toBe(true);
    expect(looksLikeRecipientAddress(`  ${OWN}  `)).toBe(true);
  });
});
