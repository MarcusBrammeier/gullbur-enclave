/**
 * Send flow model (U9).
 *
 * Pure, testable helpers shared by the six-step flow and the confirm window.
 * The confirm window is a separate approval surface bound to the engine's
 * approval request digest: it renders the frozen SendIntent and never reads
 * the live vault store.
 */
import type { Account, AddressBookEntry, FeeEstimate, NetworkSpec } from '../types';
import { decimalsForNetwork, toBaseUnits } from '../utils';
import { chainFamily, sendChipFor, type ChainId } from '../wallet/walletModel';
import type { TrustFact } from '../trust/types';

export type FeeLevel = 'fast' | 'medium' | 'slow';

export const SEND_APPROVAL_METHOD = 'vault.send_transaction';
export const SEND_TOKEN_APPROVAL_METHOD = 'vault.send_token';
export const APPROVAL_TIMEOUT_SECONDS = 120;

export const SEND_STEPS = ['asset', 'recipient', 'amount', 'fee', 'review', 'confirm'] as const;
export type SendStep = (typeof SEND_STEPS)[number];

export const STEP_LABELS: Record<SendStep, string> = {
  asset: 'Asset',
  recipient: 'Recipient',
  amount: 'Amount',
  fee: 'Fee',
  review: 'Review',
  confirm: 'Confirm',
};

export const SEND_CHAIN_ORDER: readonly ChainId[] = ['btc', 'evm', 'ltc', 'xmr'];

export const CHAIN_NETWORK: Record<ChainId, string> = {
  btc: 'bitcoin',
  evm: 'ethereum',
  ltc: 'litecoin',
  xmr: 'monero',
};

export const CHAIN_SYMBOL: Record<ChainId, string> = {
  btc: 'BTC',
  evm: 'ETH',
  ltc: 'LTC',
  xmr: 'XMR',
};

export const CHAIN_NAME: Record<ChainId, string> = {
  btc: 'Bitcoin',
  evm: 'Ethereum',
  ltc: 'Litecoin',
  xmr: 'Monero',
};

/** Exact copy from the design spec. */
export const EXPIRED_TEXT = 'Expired. Nothing was signed.';
export const OFFLINE_BLOCK_TEXT = 'Reconnect to broadcast.';
export const BROADCASTING_TEXT = (seconds: number): string => `Broadcasting… ${Math.max(0, Math.floor(seconds))}s`;

export const INVALID_ADDRESS_TEXT = 'Invalid address for this chain.';
export const EMPTY_ADDRESS_TEXT = 'Enter a recipient address.';
export const INVALID_AMOUNT_TEXT = 'Enter a valid amount.';
export const DUST_TEXT = 'Amount is below the dust threshold.';
export const INSUFFICIENT_TEXT = 'Insufficient funds.';
export const WAITING_TEXT = 'Waiting for the approval prompt…';
export const REJECTED_TEXT = 'Rejected. Nothing was signed.';
export const MISMATCH_TEXT = 'Approval request does not match the reviewed transaction.';
export const MISSING_DIGEST_TEXT = 'This approval has no digest. Nothing can be signed.';
export const WATCH_ONLY_SEND_TEXT = 'Watch-only accounts cannot send.';
/** Mirrors lib/errors.ts hardware copy so the send guard is explicit upfront. */
export const HARDWARE_SEND_TEXT =
  'Ledger L2 account — address imported from hardware; device signing arrives in a future release.';
/** Pre-check copy for the host-level testnet-only gate (decision #4). */
export const TESTNET_ONLY_BLOCK_TEXT =
  'Testnet-only mode is enabled. Turn it off in Settings → Networks to use mainnet.';
export const TOKEN_LOADING_TEXT = 'Loading token details…';
export const NO_FEE_TEXT = 'Fee estimate unavailable.';
export const TOKEN_ERROR_TEXT = 'Could not load token details.';

export interface ApprovalRequest {
  id: string;
  origin: string;
  method: string;
  digest: string;
  description: string;
  summary: Record<string, string>;
  created_at: number;
}

/** The subset the confirm window needs; bound to the engine request's digest. */
export interface ConfirmRequest {
  id: string;
  digest: string;
  created_at: number;
  summary: Record<string, string>;
}

/**
 * Frozen transaction intent. `to` and `amount` are the exact strings the
 * Review step showed; `amountBaseUnits` is the integer string actually handed
 * to vault.send_transaction (and therefore the string the engine's approval
 * summary carries).
 */
export interface SendIntent {
  readonly chain: ChainId;
  readonly network: string;
  readonly from: string;
  readonly to: string;
  readonly amount: string;
  readonly feeLevel: FeeLevel;
  readonly fee: string;
  readonly total: string;
  readonly symbol: string;
  readonly amountBaseUnits: string;
  readonly accountIndex?: number;
  /** `'erc20'` when sending a token; omitted for native coin sends. */
  readonly assetKind?: 'native' | 'erc20';
  /** ERC-20 contract address (never set for native sends). */
  readonly token?: string;
  /** ERC-20 decimals used to build `amountBaseUnits`. */
  readonly tokenDecimals?: number;
  /** Engine approval method this intent binds to (native vs token). */
  readonly approvalMethod?: string;
  /** Unit for the network fee when it differs from the asset symbol (ERC-20). */
  readonly feeSymbol?: string;
}

export interface SendIntentInput {
  chain: ChainId;
  network: string;
  from: string;
  to: string;
  amount: string;
  feeLevel: FeeLevel;
  fee: string;
  total: string;
  symbol: string;
  amountBaseUnits?: string;
  accountIndex?: number;
  assetKind?: 'native' | 'erc20';
  token?: string;
  tokenDecimals?: number;
  approvalMethod?: string;
  feeSymbol?: string;
}

export function decimalsForChain(chain: ChainId): number {
  return decimalsForNetwork(CHAIN_NETWORK[chain]);
}

/** Deep-copy the reviewed values into a frozen intent detached from the store. */
export function freezeIntent(input: SendIntentInput): SendIntent {
  const decimals = input.tokenDecimals ?? decimalsForChain(input.chain);
  const computedBase = input.amountBaseUnits ?? toBaseUnits(input.amount, decimals);
  const intent: SendIntent = {
    chain: input.chain,
    network: input.network,
    from: input.from,
    to: input.to,
    amount: input.amount,
    feeLevel: input.feeLevel,
    fee: input.fee,
    total: input.total,
    symbol: input.symbol,
    amountBaseUnits: computedBase ?? input.amount,
    ...(input.accountIndex !== undefined ? { accountIndex: input.accountIndex } : {}),
    ...(input.assetKind ? { assetKind: input.assetKind } : {}),
    ...(input.token ? { token: input.token } : {}),
    ...(input.tokenDecimals !== undefined ? { tokenDecimals: input.tokenDecimals } : {}),
    ...(input.approvalMethod ? { approvalMethod: input.approvalMethod } : {}),
    ...(input.feeSymbol ? { feeSymbol: input.feeSymbol } : {}),
  };
  return Object.freeze(intent);
}

/** Approval method an intent binds to: token sends use `vault.send_token`. */
export function approvalMethodForIntent(intent: Pick<SendIntent, 'token' | 'approvalMethod'>): string {
  if (intent.approvalMethod) return intent.approvalMethod;
  return intent.token ? SEND_TOKEN_APPROVAL_METHOD : SEND_APPROVAL_METHOD;
}

/**
 * The engine's approval_digest is SHA-256 hex (64 characters). A request whose
 * digest is missing or malformed cannot be bound to a confirm window.
 */
export function digestIsValid(digest: unknown): boolean {
  return typeof digest === 'string' && /^[0-9a-fA-F]{64}$/.test(digest);
}

/** First 8 … last 8 of the engine's approval digest. */
export function digestShort(digest: string): string {
  if (!digest) return '';
  if (digest.length <= 16) return digest;
  return `${digest.slice(0, 8)}…${digest.slice(-8)}`;
}

/** `created_at` is UNIX seconds; the approval window is 120s. */
export function expirySecondsLeft(createdAt: number, nowMs: number): number {
  const deadlineMs = (createdAt + APPROVAL_TIMEOUT_SECONDS) * 1000;
  return Math.max(0, Math.ceil((deadlineMs - nowMs) / 1000));
}

export function formatCountdown(secondsLeft: number): string {
  return `Expires in ${Math.max(0, Math.ceil(secondsLeft))}s`;
}

// ── Decimal helpers (BigInt at dynamic decimals; never floats) ──────────────

const DEFAULT_DECIMALS = 18;

function normalizeDecimals(decimals: number | undefined): number {
  if (typeof decimals !== 'number' || !Number.isFinite(decimals)) return DEFAULT_DECIMALS;
  return Math.max(0, Math.min(36, Math.floor(decimals)));
}

function scaleFor(decimals: number): bigint {
  return 10n ** BigInt(decimals);
}

export function parseDecimal(value: string, decimals: number = DEFAULT_DECIMALS): bigint | null {
  const trimmed = value.trim();
  const places = normalizeDecimals(decimals);
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) return null;
  const [whole, frac = ''] = trimmed.split('.');
  // Reject precision finer than the asset supports (e.g. 7 decimals on a
  // 6-decimal token). Fewer digits are right-padded to the asset scale.
  if (frac.length > places) return null;
  const padded = frac.padEnd(places, '0');
  const factor = scaleFor(places);
  return BigInt(whole || '0') * factor + (padded ? BigInt(padded) : 0n);
}

export function formatDecimal(units: bigint, decimals: number = DEFAULT_DECIMALS): string {
  const places = normalizeDecimals(decimals);
  const negative = units < 0n;
  const abs = negative ? -units : units;
  const factor = scaleFor(places);
  const whole = abs / factor;
  const frac = places === 0 ? '' : (abs % factor).toString().padStart(places, '0').replace(/0+$/, '');
  return `${negative ? '-' : ''}${whole.toString()}${frac ? `.${frac}` : ''}`;
}

export function addDecimals(
  a: string,
  b: string,
  decimals: number = DEFAULT_DECIMALS,
): string {
  const ua = parseDecimal(a, decimals);
  const ub = parseDecimal(b, decimals);
  if (ua === null || ub === null) return '';
  return formatDecimal(ua + ub, decimals);
}

/** Balance − fee, clamped at zero. */
export function maxAmount(
  balance: string,
  fee: string,
  decimals: number = DEFAULT_DECIMALS,
): string {
  const ub = parseDecimal(balance, decimals);
  const uf = parseDecimal(fee || '0', decimals);
  if (ub === null || uf === null) return '';
  const result = ub - uf;
  return result > 0n ? formatDecimal(result, decimals) : '0';
}

export function isInsufficient(
  amount: string,
  fee: string,
  balance: string,
  decimals: number = DEFAULT_DECIMALS,
): boolean {
  const ua = parseDecimal(amount, decimals);
  const uf = parseDecimal(fee || '0', decimals);
  const ub = parseDecimal(balance, decimals);
  if (ua === null || uf === null || ub === null) return false;
  return ua + uf > ub;
}

export function isValidAmount(
  text: string,
  balance: string,
  fee: string,
  decimals: number = DEFAULT_DECIMALS,
): boolean {
  const value = parseDecimal(text, decimals);
  if (value === null || value <= 0n) return false;
  if (parseDecimal(fee || '0', decimals) === null) return false;
  if (balance !== '' && isInsufficient(text, fee || '0', balance, decimals)) return false;
  return true;
}

const DUST_BASE: Record<ChainId, bigint> = {
  btc: 546n,
  evm: 1n,
  ltc: 546n,
  xmr: 1n,
};

export function isDust(amount: string, network: string): boolean {
  const decimals = decimalsForNetwork(network);
  const value = parseDecimal(amount, decimals);
  if (value === null) return false;
  const base = toBaseUnits(amount.trim(), decimals);
  if (base === null) return false;
  const family = chainFamily(network);
  const threshold = family ? DUST_BASE[family] : 1n;
  return BigInt(base) < threshold;
}

/** Normalise a fee estimate's number|string field to a display decimal string. */
export function feeToDecimal(fee: number | string): string {
  if (typeof fee === 'string') return fee.trim();
  if (!Number.isFinite(fee)) return '';
  const fixed = fee.toFixed(18);
  return fixed.includes('.') ? fixed.replace(/0+$/, '').replace(/\.$/, '') : fixed;
}

export function currentFeeString(estimates: readonly FeeEstimate[], level: FeeLevel): string {
  const found = estimates.find((estimate) => estimate.level === level);
  return found ? feeToDecimal(found.fee) : '';
}

// ── Asset step chip states ──────────────────────────────────────────────────

export type SendChipState = 'ready' | 'read_only' | 'failed' | 'unverified';

/**
 * Only a chain whose broadcast fact is the positive state can be selected.
 * Kept here so no `.svelte` file needs to spell the state's name.
 */
export function sendChipState(fact: TrustFact): SendChipState {
  if (fact.state === 'read_only') return 'read_only';
  if (fact.state === 'failed') return 'failed';
  if (fact.state === 'unverified') return 'unverified';
  return 'ready';
}

export function sendSelectable(fact: TrustFact): boolean {
  return sendChipState(fact) === 'ready';
}

export function isChainSelectable(chain: ChainId): boolean {
  return sendSelectable(sendChipFor(chain));
}

export function networkForChain(chain: ChainId, networks: readonly { id: string }[]): string {
  const match = networks.find((network) => chainFamily(network.id) === chain);
  return match?.id ?? CHAIN_NETWORK[chain];
}

export function accountForChain(
  accounts: readonly SendAccount[],
  chain: ChainId,
): SendAccount | null {
  const match = accounts.find(
    (account) =>
      chainFamily(account.network) === chain &&
      typeof account.address === 'string' &&
      account.address.trim() !== '',
  );
  return match ?? null;
}

export function accountBalanceString(account: Pick<Account, 'balance'> | null | undefined): string {
  if (!account) return '0';
  const raw = account.balance as unknown;
  if (raw && typeof raw === 'object') {
    const confirmed = (raw as { confirmed?: unknown }).confirmed;
    if (typeof confirmed === 'string') return confirmed;
    if (typeof confirmed === 'number') return String(confirmed);
  }
  return '0';
}

// ── Approval binding / cross-check ──────────────────────────────────────────

/** True when the engine's summary amount is the reviewed amount in either exact form. */
export function approvalAmountMatches(intent: SendIntent, summaryAmount: string | undefined): boolean {
  if (typeof summaryAmount !== 'string' || summaryAmount === '') return false;
  if (summaryAmount === intent.amount) return true;
  if (intent.amountBaseUnits !== '' && summaryAmount === intent.amountBaseUnits) return true;
  return false;
}

/** Empty string when the pending request is for exactly the frozen intent. */
export function approvalSummaryError(
  intent: SendIntent,
  request: Pick<ConfirmRequest, 'summary'>,
): string {
  const summary = request.summary ?? {};
  if (summary.to !== intent.to) return MISMATCH_TEXT;
  if (!approvalAmountMatches(intent, summary.amount)) return MISMATCH_TEXT;
  if (summary.network !== undefined && summary.network !== intent.network) return MISMATCH_TEXT;
  if (intent.token !== undefined) {
    const summaryToken = typeof summary.token === 'string' ? summary.token : '';
    if (summaryToken.toLowerCase() !== intent.token.toLowerCase()) return MISMATCH_TEXT;
  }
  return '';
}

/**
 * Pick the pending engine request the confirm window should display: a
 * vault.send_transaction request, preferring one whose summary matches the
 * frozen intent. The confirm window itself still cross-checks and refuses on
 * any mismatch.
 */
export function findApprovalForIntent(
  pending: readonly ApprovalRequest[],
  intent: SendIntent,
): ApprovalRequest | null {
  const method = approvalMethodForIntent(intent);
  const sends = pending.filter(
    (request) => request.method === method && digestIsValid(request.digest),
  );
  if (sends.length === 0) return null;
  return sends.find((request) => approvalSummaryError(intent, request) === '') ?? sends[0] ?? null;
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === 'string') return error;
  if (error && typeof error === 'object') {
    const message = (error as { message?: unknown }).message;
    if (typeof message === 'string') return message;
  }
  return String(error ?? 'Unknown error');
}

/** Engine -32003 / data {type:'approval_timeout'} or its transported message. */
export function isApprovalTimeout(error: unknown): boolean {
  if (error && typeof error === 'object') {
    const candidate = error as {
      code?: unknown;
      data?: { type?: unknown } | null;
      type?: unknown;
      message?: unknown;
    };
    if (candidate.code === -32003) return true;
    if (candidate.data && candidate.data.type === 'approval_timeout') return true;
    if (candidate.type === 'approval_timeout') return true;
    if (typeof candidate.message === 'string' && isTimeoutText(candidate.message)) return true;
  }
  if (typeof error === 'string' && isTimeoutText(error)) return true;
  return false;
}

function isTimeoutText(text: string): boolean {
  return /approval_timeout|approval request timed out|approval window/i.test(text);
}

export function errorDetailsText(error: unknown, intent?: SendIntent | null): string {
  const lines = [errorMessage(error)];
  if (intent) {
    lines.push(
      `network: ${intent.network}`,
      ...(intent.token ? [`token: ${intent.token}`] : []),
      `from: ${intent.from}`,
      `to: ${intent.to}`,
      `amount: ${intent.amount} ${intent.symbol}`,
      `fee: ${intent.fee}`,
      `total: ${intent.total}`,
      `fee_level: ${intent.feeLevel}`,
    );
  }
  return lines.join('\n');
}

// ── Network / account resolution helpers ───────────────────────────────────

export type SendAccount = Pick<
  Account,
  'network' | 'address' | 'index' | 'watch_only' | 'hardware' | 'id' | 'label' | 'balance'
>;

/** True only when the NetworkSpec explicitly says `is_testnet: false`. */
export function networkIsMainnet(
  networkId: string,
  networks: readonly Pick<NetworkSpec, 'id' | 'is_testnet'>[],
): boolean {
  const spec = networks.find((network) => network.id === networkId);
  return spec?.is_testnet === false;
}

/** Prefer an account on the exact network; fall back to the chain family. */
export function accountForNetwork(
  accounts: readonly SendAccount[],
  network: string,
  chain: ChainId,
): SendAccount | null {
  const exact = accounts.find(
    (account) =>
      account.network === network &&
      typeof account.address === 'string' &&
      account.address.trim() !== '',
  );
  return exact ?? accountForChain(accounts, chain);
}

// ── Scanned QR payloads (BIP-21 / EIP-681 / monero:) ───────────────────────

export interface ScannedRecipient {
  address: string;
  amount?: string;
  /** ERC-20 contract address when the QR encodes a token transfer. */
  token?: string;
  /** Raw uint256 base-unit amount from an EIP-681 token transfer. */
  tokenAmountRaw?: string;
  /** Network id inferred from the EIP-681 chain id, when recognised. */
  network?: string;
  /** Explicit reason the payload cannot be used (unsupported contract call). */
  unsupported?: string;
}

/** EIP-681 chain ids for the EVM networks the wallet supports. */
const EIP681_NETWORK_BY_CHAIN_ID: Record<string, string> = {
  '1': 'ethereum',
  '137': 'polygon',
  '56': 'bnb',
  '42161': 'arbitrum',
  '10': 'optimism',
  '8453': 'base',
  '11155111': 'sepolia',
  '84532': 'base-sepolia',
};

function positiveAmountText(value: string | null, decimals = 18): string | undefined {
  if (value === null) return undefined;
  const text = value.trim();
  if (!/^\d+(?:\.\d+)?$/.test(text)) return undefined;
  const parsed = parseDecimal(text, decimals);
  if (parsed === null || parsed <= 0n) return undefined;
  return text;
}

function validEvmAddress(value: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(value.trim());
}

/**
 * Extract a recipient address (and optional amount) from a scanned QR payload.
 * Plain addresses pass through; payment URIs keep only the recipient + amount —
 * never a fee, memo or anything that could auto-send. The user still reviews.
 *
 * EIP-681 contract/token targets never become a native send to the contract:
 * `<token>[/transfer]?address=<recipient>&uint256=<raw>` is returned as a
 * token transfer (with the recipient in `address`), and unsupported contract
 * calls return an explicit `unsupported` hint with an empty address.
 */
export function parseScannedRecipient(payload: string): ScannedRecipient {
  const text = payload.trim();
  const match = /^(bitcoin|litecoin|ethereum|monero):([^?]+)(?:\?(.*))?$/i.exec(text);
  if (!match) return { address: text };
  const scheme = match[1].toLowerCase();
  let address = match[2].trim();
  try {
    address = decodeURIComponent(address);
  } catch {
    // keep raw
  }
  const params = new URLSearchParams(match[3] ?? '');
  if (scheme === 'ethereum') {
    let functionName = '';
    const slash = address.indexOf('/');
    if (slash >= 0) {
      functionName = address.slice(slash + 1).trim().toLowerCase();
      address = address.slice(0, slash);
    }
    let chainId = '';
    const at = address.indexOf('@');
    if (at > 0) {
      chainId = address.slice(at + 1).trim();
      address = address.slice(0, at);
    }
    if (address.startsWith('pay-')) address = address.slice(4);
    address = address.trim();

    const tokenLike =
      functionName !== '' || params.has('address') || params.has('uint256');
    if (tokenLike) {
      if (functionName && functionName !== 'transfer') {
        return {
          address: '',
          unsupported: `This QR code requests an unsupported contract call (${functionName}). Send tokens from the Tokens screen instead.`,
        };
      }
      if (!validEvmAddress(address)) {
        return {
          address: '',
          unsupported: 'This token transfer QR code has an invalid token contract address.',
        };
      }
      const recipient = (params.get('address') ?? '').trim();
      if (!validEvmAddress(recipient)) {
        return {
          address: '',
          unsupported: 'This token transfer QR code is missing a valid recipient address.',
        };
      }
      const raw = params.get('uint256')?.trim() ?? '';
      const network = chainId ? EIP681_NETWORK_BY_CHAIN_ID[chainId] : undefined;
      const result: ScannedRecipient = { address: recipient, token: address };
      if (raw && /^\d+$/.test(raw) && BigInt(raw) > 0n) result.tokenAmountRaw = raw;
      if (network) result.network = network;
      return result;
    }

    const value = params.get('value');
    if (value && /^\d+$/.test(value)) {
      const amount = formatDecimal(BigInt(value));
      return amount !== '0' ? { address, amount } : { address };
    }
    return { address };
  }
  if (scheme === 'bitcoin' || scheme === 'litecoin') {
    const amount = positiveAmountText(params.get('amount'));
    return amount ? { address, amount } : { address };
  }
  if (scheme === 'monero') {
    const amount = positiveAmountText(params.get('tx_amount'));
    return amount ? { address, amount } : { address };
  }
  return { address };
}

// ── Address book + address-poisoning guard ──────────────────────────────────

export const POISONING_TITLE = 'Possible address poisoning';
export const POISONING_CONFIRM_LABEL = 'I verified this address is correct';
export const ADDRESS_BOOK_PICKER_LABEL = 'Address book';
export const ADDRESS_BOOK_SAVE_LABEL = 'Save to address book';
export const ADDRESS_BOOK_NAME_REQUIRED_TEXT = 'Enter a name for this address.';

export type KnownAddressSource = 'address_book' | 'account' | 'history';

export interface KnownAddress {
  address: string;
  label: string;
  source: KnownAddressSource;
}

/** Address-book entries for one network, in backend order. */
export function addressBookEntriesFor(
  entries: readonly AddressBookEntry[],
  network: string,
): AddressBookEntry[] {
  if (!network) return [];
  return entries.filter((entry) => entry.network === network);
}

/**
 * Build the set of addresses a recipient can be compared against: saved
 * address-book entries for the selected network, the user's own accounts on
 * that network, and (when already loaded) recent history counterparties.
 */
export function knownAddressesFor(
  network: string,
  book: readonly AddressBookEntry[],
  accounts: readonly Pick<Account, 'address' | 'network' | 'id' | 'label'>[],
  history: readonly string[] = [],
): KnownAddress[] {
  if (!network) return [];
  const known: KnownAddress[] = [];
  for (const entry of book) {
    if (entry.network !== network || !entry.address) continue;
    known.push({ address: entry.address, label: entry.name || 'Address book entry', source: 'address_book' });
  }
  for (const account of accounts) {
    if (account.network !== network || !account.address) continue;
    known.push({
      address: account.address,
      label: account.label?.trim() || 'Your account',
      source: 'account',
    });
  }
  for (const address of history) {
    if (!address || !address.trim()) continue;
    known.push({ address: address.trim(), label: 'Recent recipient', source: 'history' });
  }
  return known;
}

function comparableAddress(address: string): string {
  return address.trim().toLowerCase();
}

/**
 * The address payload used for look-alike comparison: strip chain-wide
 * constant prefixes (EVM `0x`, bech32 HRP + separator like `bc1`/`ltc1`) so
 * the check compares actual payload characters. Comparing raw characters
 * would treat every `bc1q…` address as sharing its first four characters.
 */
function addressPayload(value: string): string {
  if (value.startsWith('0x')) return value.slice(2);
  const bech32 = /^(bcrt|bc|tb|ltc|tltc)1/.exec(value);
  if (bech32) return value.slice(bech32[0].length);
  return value;
}

/**
 * Anti-poisoning check: returns the known address that shares the candidate's
 * first 4 and last 4 payload characters while being a different address. An
 * address identical to a known one (case-insensitive) is legitimate and never
 * warned about; so is one that differs in the first or last 4 payload chars.
 */
export function findSimilarKnownAddress(
  candidate: string,
  known: readonly KnownAddress[],
): KnownAddress | null {
  const value = comparableAddress(candidate);
  if (value.length < 12) return null;
  if (known.some((entry) => comparableAddress(entry.address) === value)) return null;
  const payload = addressPayload(value);
  if (payload.length < 8) return null;
  const prefix = payload.slice(0, 4);
  const suffix = payload.slice(-4);
  for (const entry of known) {
    const other = comparableAddress(entry.address);
    if (other.length < 12 || other === value) continue;
    const otherPayload = addressPayload(other);
    if (otherPayload.length < 8) continue;
    if (otherPayload.slice(0, 4) === prefix && otherPayload.slice(-4) === suffix) return entry;
  }
  return null;
}

/** Human warning copy naming the look-alike known address. */
export function poisoningWarningText(similar: KnownAddress): string {
  const label = similar.label ? `${similar.label} — ` : '';
  return `This address is different from a known address that shares its first 4 and last 4 payload characters: ${label}${similar.address}. Address-poisoning scams use look-alike addresses — double-check every character before sending.`;
}

/** Cheap client-side gate for showing the "Save to address book" affordance. */
export function looksLikeRecipientAddress(value: string): boolean {
  const text = value.trim();
  return text.length >= 8 && !/\s/.test(text);
}

// ── Demo / screenshot sample data ───────────────────────────────────────────

export function sampleFeeEstimates(): FeeEstimate[] {
  return [
    { level: 'slow', fee: '0.000005', estimatedTime: '~60 min' },
    { level: 'medium', fee: '0.00001', estimatedTime: '~30 min' },
    { level: 'fast', fee: '0.00002', estimatedTime: '~10 min' },
  ];
}

export const SAMPLE_DEMO_DIGEST =
  '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';

/** Fake pending request for the screenshot/demo helper only. */
export function sampleApprovalRequest(intent: SendIntent, nowMs: number = Date.now()): ApprovalRequest {
  const method = approvalMethodForIntent(intent);
  return {
    id: 'approval-1',
    origin: 'gullbur://desktop',
    method,
    digest: SAMPLE_DEMO_DIGEST,
    description: intent.token ? 'Approve sending tokens' : 'Approve sending funds',
    summary: {
      network: intent.network,
      to: intent.to,
      amount: intent.amountBaseUnits,
      method,
      ...(intent.token ? { token: intent.token } : {}),
    },
    created_at: Math.floor(nowMs / 1000),
  };
}
