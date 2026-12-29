/**
 * Bitcoin P2WSH multisig UI model helpers (pure, testable).
 *
 * Mirrors the vault multisig contract:
 *   vault.create_multisig        { network, m, pubkeys[], label? }
 *   vault.build_multisig_spend   { network, multisig_address, to, amount, fee }
 *   vault.sign_multisig_psbt     { network, psbt_hex, account_index? }
 *   vault.finalize_multisig_psbt { network, psbt_hex }
 *   vault.broadcast_transaction  { network, tx_hex }
 *
 * `m` and the public keys are validated before any IPC call so the user gets
 * an immediate, specific error instead of a backend rejection.
 */
import type { Account, MultisigSpec } from '$lib/types';

/** Bitcoin networks that support P2WSH multisig, in display order. */
export const MULTISIG_NETWORKS = [
  { id: 'bitcoin', label: 'Bitcoin' },
  { id: 'bitcoin-testnet', label: 'Bitcoin Testnet' },
  { id: 'bitcoin-signet', label: 'Bitcoin Signet' },
  { id: 'bitcoin-regtest', label: 'Bitcoin Regtest' },
] as const;

export type MultisigNetwork = (typeof MULTISIG_NETWORKS)[number]['id'];

/** OP_N / backend limit on the number of multisig public keys. */
export const MULTISIG_MAX_KEYS = 16;

/** Shown with the signing/finalizing forms so the cosigner flow is explicit. */
export const MULTISIG_COSIGNER_NOTE =
  'Sign on each cosigner device with the same PSBT, then finalize.';

const U64_MAX = 18446744073709551615n;

export type FormCheck<T> =
  | { ok: true; request: T }
  | { ok: false; error: string };

export function isMultisigNetwork(value: string): value is MultisigNetwork {
  return MULTISIG_NETWORKS.some((entry) => entry.id === value);
}

export function multisigNetworkLabel(network: string): string {
  return MULTISIG_NETWORKS.find((entry) => entry.id === network)?.label ?? network;
}

export function mOfN(m: number, n: number): string {
  return `${m}-of-${n}`;
}

/** Accounts returned by vault.status that carry multisig metadata. */
export function multisigAccounts(accounts: readonly Account[]): Account[] {
  return accounts.filter((account) => Boolean(account.multisig));
}

export function shortenAddress(address: string, head = 10, tail = 6): string {
  if (address.length <= head + tail + 1) return address;
  return `${address.slice(0, head)}…${address.slice(-tail)}`;
}

// ── Wire ↔ display multisig spec ───────────────────────────────────────────
//
// `vault.create_multisig` returns the plugin's `wallet_plugin::MultisigSpec`,
// whose `pubkeys` (Vec<Vec<u8>>) and `witness_script` (Vec<u8>) serde
// serialises as arrays of byte numbers. The stored `account.multisig` uses
// lowercase hex strings. These helpers convert the wire form for display and
// stay strict about byte values so a malformed frame fails loudly.

export interface MultisigDisplaySpec {
  m: number;
  n: number;
  /** Compressed public keys in canonical BIP-67 order, lowercase hex */
  pubkeys: string[];
  /** Serialized witness script, lowercase hex */
  witness_script: string;
  address: string;
  network: string;
}

type WireSpecLike = {
  m: number;
  n: number;
  pubkeys: ReadonlyArray<string | ReadonlyArray<number>>;
  witness_script: string | ReadonlyArray<number>;
  address: string;
  network: string;
};

/** Encode raw bytes as lowercase hex, rejecting non-byte values. */
export function bytesToHex(bytes: ReadonlyArray<number>, field = 'bytes'): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    const value = bytes[i];
    if (!Number.isInteger(value) || value < 0 || value > 255) {
      throw new Error(`${field} contains an invalid byte at index ${i}.`);
    }
    out += value.toString(16).padStart(2, '0');
  }
  return out;
}

/** Decode an even-length hex string (no 0x) into raw bytes. */
export function hexToBytes(hex: string): number[] {
  const text = String(hex ?? '').trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]*$/.test(text) || text.length % 2 !== 0) {
    throw new Error('Hex must have an even number of hex characters.');
  }
  const bytes: number[] = [];
  for (let i = 0; i < text.length; i += 2) bytes.push(parseInt(text.slice(i, i + 2), 16));
  return bytes;
}

/**
 * Convert a create-multisig wire `spec` (byte arrays) to display hex strings.
 * Tolerates an already-hex shape so demo fixtures stay renderable.
 */
export function multisigSpecHex(
  spec: WireSpecLike | MultisigSpec | null | undefined,
): MultisigDisplaySpec | null {
  if (!spec) return null;
  const pubkeys = Array.isArray(spec.pubkeys)
    ? spec.pubkeys.map((key) =>
        typeof key === 'string' ? key.toLowerCase() : bytesToHex(key, 'pubkey'),
      )
    : [];
  const witness =
    typeof spec.witness_script === 'string'
      ? spec.witness_script.toLowerCase()
      : bytesToHex(spec.witness_script ?? [], 'witness_script');
  return {
    m: spec.m,
    n: spec.n,
    pubkeys,
    witness_script: witness,
    address: spec.address,
    network: spec.network,
  };
}

/** Render an integer satoshi string as a BTC decimal preview (no floats). */
export function satsToBtc(sats: string): string {
  const text = String(sats ?? '').trim();
  if (!/^\d+$/.test(text)) return '0';
  const value = BigInt(text);
  const whole = value / 100_000_000n;
  const frac = (value % 100_000_000n).toString().padStart(8, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole.toString();
}

// ── Public keys ────────────────────────────────────────────────────────────

export type PubkeyParse =
  | { ok: true; pubkeys: string[] }
  | { ok: false; error: string };

/**
 * Parse the pubkeys textarea: one 33-byte compressed SEC1 key per line as 66
 * hex characters starting with 02 or 03. Blank lines are ignored, keys are
 * normalized to lowercase, and duplicates are rejected.
 */
export function parsePubkeyLines(text: string): PubkeyParse {
  const lines = String(text ?? '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  if (lines.length === 0) {
    return { ok: false, error: 'Add at least one compressed public key (one per line).' };
  }
  if (lines.length > MULTISIG_MAX_KEYS) {
    return {
      ok: false,
      error: `A multisig supports at most ${MULTISIG_MAX_KEYS} public keys.`,
    };
  }

  const pubkeys: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    if (!/^[0-9a-fA-F]+$/.test(raw)) {
      return { ok: false, error: `Public key ${i + 1} is not valid hex.` };
    }
    if (raw.length !== 66) {
      return {
        ok: false,
        error: `Public key ${i + 1} must be a 33-byte compressed key (66 hex characters).`,
      };
    }
    if (!/^0[23]/.test(raw)) {
      return {
        ok: false,
        error: `Public key ${i + 1} must start with 02 or 03 (compressed key).`,
      };
    }
    const key = raw.toLowerCase();
    if (seen.has(key)) {
      return { ok: false, error: `Public key ${i + 1} is a duplicate.` };
    }
    seen.add(key);
    pubkeys.push(key);
  }
  return { ok: true, pubkeys };
}

// ── Create ─────────────────────────────────────────────────────────────────

export interface CreateMultisigRequest {
  network: MultisigNetwork;
  m: number;
  pubkeys: string[];
  label?: string;
}

export function validateCreateMultisigForm(input: {
  network: string;
  m: string | number;
  pubkeys: string;
  label?: string;
}): FormCheck<CreateMultisigRequest> {
  if (!isMultisigNetwork(input.network)) {
    return { ok: false, error: 'Choose a Bitcoin network.' };
  }

  const mText =
    input.m === null || input.m === undefined ? '' : String(input.m).trim();
  if (!mText) {
    return { ok: false, error: 'Enter the number of signatures required (m).' };
  }
  if (!/^\d+$/.test(mText)) {
    return { ok: false, error: 'm must be a whole number.' };
  }
  const m = Number(mText);
  if (m < 1 || m > MULTISIG_MAX_KEYS) {
    return { ok: false, error: `m must be between 1 and ${MULTISIG_MAX_KEYS}.` };
  }

  const parsed = parsePubkeyLines(input.pubkeys);
  if (!parsed.ok) return { ok: false, error: parsed.error };
  if (m > parsed.pubkeys.length) {
    return {
      ok: false,
      error: `m=${m} cannot exceed the ${parsed.pubkeys.length} public keys provided.`,
    };
  }

  const request: CreateMultisigRequest = {
    network: input.network,
    m,
    pubkeys: parsed.pubkeys,
  };
  const label = (input.label ?? '').trim();
  if (label) request.label = label;
  return { ok: true, request };
}

// ── Spend ──────────────────────────────────────────────────────────────────

function capitalize(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function parseSatsField(
  value: string,
  field: string,
): { ok: true; value: string } | { ok: false; error: string } {
  const text = String(value ?? '').trim();
  if (!text) return { ok: false, error: `Enter the ${field} in sats.` };
  if (!/^\d+$/.test(text)) {
    return { ok: false, error: `${capitalize(field)} must be a whole number of satoshis.` };
  }
  const amount = BigInt(text);
  if (amount <= 0n) {
    return { ok: false, error: `${capitalize(field)} must be greater than zero.` };
  }
  if (amount > U64_MAX) {
    return { ok: false, error: `${capitalize(field)} is too large.` };
  }
  return { ok: true, value: amount.toString() };
}

export interface BuildMultisigSpendRequest {
  network: string;
  multisig_address: string;
  to: string;
  amount: string;
  fee: string;
}

export function validateSpendForm(input: {
  account: Account | null | undefined;
  to: string;
  amount: string;
  fee: string;
}): FormCheck<BuildMultisigSpendRequest> {
  const account = input.account;
  if (!account) return { ok: false, error: 'Select a multisig account.' };
  if (!account.multisig) {
    return { ok: false, error: 'The selected account is not a multisig account.' };
  }
  if (!isMultisigNetwork(account.network)) {
    return { ok: false, error: `Unsupported multisig network: ${account.network}.` };
  }

  const to = String(input.to ?? '').trim();
  if (!to) return { ok: false, error: 'Enter the recipient address.' };

  const amount = parseSatsField(input.amount, 'amount');
  if (!amount.ok) return { ok: false, error: amount.error };
  const fee = parseSatsField(input.fee, 'fee');
  if (!fee.ok) return { ok: false, error: fee.error };

  return {
    ok: true,
    request: {
      network: account.network,
      multisig_address: account.address,
      to,
      amount: amount.value,
      fee: fee.value,
    },
  };
}

// ── PSBT sign / finalize / broadcast ───────────────────────────────────────

function validateHexField(
  value: string,
  fieldLabel: string,
): { ok: true; value: string } | { ok: false; error: string } {
  const text = String(value ?? '').trim();
  if (!text) return { ok: false, error: `Enter the ${fieldLabel}.` };
  if (/^0x/i.test(text)) {
    return { ok: false, error: `${capitalize(fieldLabel)} must be hex without a 0x prefix.` };
  }
  if (!/^[0-9a-fA-F]+$/.test(text)) {
    return { ok: false, error: `${capitalize(fieldLabel)} must be hex characters only.` };
  }
  if (text.length % 2 !== 0) {
    return {
      ok: false,
      error: `${capitalize(fieldLabel)} must have an even number of hex characters.`,
    };
  }
  return { ok: true, value: text.toLowerCase() };
}

export interface SignMultisigRequest {
  network: MultisigNetwork;
  psbt_hex: string;
  account_index: number;
}

export function validateSignForm(input: {
  network: string;
  psbtHex: string;
  accountIndex?: string | number;
}): FormCheck<SignMultisigRequest> {
  if (!isMultisigNetwork(input.network)) {
    return { ok: false, error: 'Choose a Bitcoin network.' };
  }
  const psbt = validateHexField(input.psbtHex, 'PSBT hex');
  if (!psbt.ok) return { ok: false, error: psbt.error };

  const indexText =
    input.accountIndex === null || input.accountIndex === undefined
      ? ''
      : String(input.accountIndex).trim();
  let accountIndex = 0;
  if (indexText) {
    if (!/^\d+$/.test(indexText)) {
      return { ok: false, error: 'Account index must be a whole number (0 or greater).' };
    }
    accountIndex = Number(indexText);
    if (!Number.isSafeInteger(accountIndex) || accountIndex > 0xffffffff) {
      return { ok: false, error: 'Account index is too large.' };
    }
  }

  return {
    ok: true,
    request: {
      network: input.network,
      psbt_hex: psbt.value,
      account_index: accountIndex,
    },
  };
}

export interface FinalizeMultisigRequest {
  network: MultisigNetwork;
  psbt_hex: string;
}

export function validateFinalizeForm(input: {
  network: string;
  psbtHex: string;
}): FormCheck<FinalizeMultisigRequest> {
  if (!isMultisigNetwork(input.network)) {
    return { ok: false, error: 'Choose a Bitcoin network.' };
  }
  const psbt = validateHexField(input.psbtHex, 'PSBT hex');
  if (!psbt.ok) return { ok: false, error: psbt.error };
  return {
    ok: true,
    request: { network: input.network, psbt_hex: psbt.value },
  };
}

export interface BroadcastMultisigRequest {
  network: MultisigNetwork;
  tx_hex: string;
}

export function validateBroadcastForm(input: {
  network: string;
  txHex: string;
}): FormCheck<BroadcastMultisigRequest> {
  if (!isMultisigNetwork(input.network)) {
    return { ok: false, error: 'Choose a Bitcoin network.' };
  }
  const tx = validateHexField(input.txHex, 'transaction hex');
  if (!tx.ok) return { ok: false, error: tx.error };
  return {
    ok: true,
    request: { network: input.network, tx_hex: tx.value },
  };
}

export function describeMultisigError(
  error: unknown,
  fallback = 'Multisig request failed.',
): string {
  const message = error instanceof Error ? error.message : String(error ?? '');
  return message.trim() || fallback;
}
