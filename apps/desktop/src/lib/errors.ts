/**
 * Gullbúr Enclave — IPC error → human copy map (P0b).
 *
 * One mapper used everywhere so the same backend failure never produces three
 * different sentences. Copy follows the plan's §5.8 Error Copy Map:
 *
 *   -32001 + data.beta_gate="mainnet_locked"  → mainnet beta lock + /beta-gate action
 *   -32001 (denial)                           → "Rejected. Nothing was signed." (context-aware)
 *   -32002                                    → locked → unlock action; wrong passphrase stays calm
 *   -32003                                    → 120 s approval expiry
 *   -32000 "disable testnet-only"             → testnet-only notice + /settings#networks action
 *   -32000 watch-only / hardware              → verbatim read-only explanation
 *   -32000 / -32602 other                     → clean sentence + raw detail for "Copy details"
 *
 * The transport (`IpcClient`) sometimes drops the numeric code and keeps only
 * the message, so every branch also has a message-based fallback.
 */

export type ErrorCategory =
  | 'beta_gate'
  | 'denied'
  | 'locked'
  | 'invalid_passphrase'
  | 'timeout'
  | 'testnet_only'
  | 'watch_only'
  | 'hardware'
  | 'validation'
  | 'not_found'
  | 'unknown';

export type IpcActionKind = 'beta-gate' | 'unlock' | 'settings-networks';

export interface IpcErrorAction {
  label: string;
  /** Route the UI should navigate to when the action is invoked. */
  href: string;
  kind: IpcActionKind;
}

export interface UserFacingError {
  /** JSON-RPC code when one survived transport, otherwise null. */
  code: number | null;
  category: ErrorCategory;
  title: string;
  /** Primary user-facing sentence (safe to render directly). */
  message: string;
  /** Raw technical detail — put behind a collapsible "Copy details". */
  detail: string;
  action?: IpcErrorAction;
  tone: 'error' | 'warning';
}

/** Context lets denial copy match what was at stake. */
export interface DescribeErrorContext {
  action?: 'send' | 'pay' | 'replace' | 'sign' | 'seed' | 'general';
}

export interface ParsedIpcError {
  code: number | null;
  message: string;
  data: unknown;
}

const MAINNET_BETA_MESSAGE = 'Mainnet is locked in beta. Confirm the beta warning to proceed.';
const LOCKED_MESSAGE = 'Vault is locked — unlock to continue.';
const INCORRECT_PASSPHRASE_MESSAGE = 'Incorrect passphrase. Try again.';
const TIMEOUT_MESSAGE = 'Approval expired after 120 seconds. Nothing was signed.';
const TESTNET_ONLY_MESSAGE =
  'Testnet-only mode is enabled. Turn it off in Settings → Networks to use mainnet.';
const WATCH_ONLY_MESSAGE =
  'Watch-only account — balances and history are live; signing is disabled.';
const HARDWARE_MESSAGE =
  'Ledger L2 account — address imported from hardware; device signing arrives in a future release.';

function nothingClause(context?: DescribeErrorContext): string {
  switch (context?.action) {
    case 'pay':
      return 'Nothing was paid.';
    case 'replace':
      return 'Original transaction unchanged.';
    case 'seed':
      return 'Nothing was revealed.';
    case 'send':
    case 'sign':
    case 'general':
    default:
      return 'Nothing was signed.';
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' ? (value as Record<string, unknown>) : null;
}

function asCode(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) return Number(value.trim());
  return null;
}

/** Extract `{ code, message, data }` from an Error, JSON-RPC envelope, or string. */
export function parseIpcError(error: unknown): ParsedIpcError {
  if (typeof error === 'string') {
    const codeMatch = error.match(/\(?(-32\d{3})\)?/);
    return { code: codeMatch ? Number(codeMatch[1]) : null, message: error, data: null };
  }
  const record = asRecord(error);
  if (!record) return { code: null, message: '', data: null };

  // JSON-RPC response envelope: { error: { code, message, data } }
  const nested = asRecord(record.error);
  if (nested && (typeof nested.message === 'string' || nested.code !== undefined)) {
    return {
      code: asCode(nested.code) ?? inferCodeFromText(asIpcMessage(nested)),
      message: asIpcMessage(nested),
      data: nested.data ?? null,
    };
  }

  const message = asIpcMessage(record);
  return {
    code: asCode(record.code) ?? inferCodeFromText(message),
    message,
    data: record.data ?? null,
  };
}

function asIpcMessage(record: Record<string, unknown>): string {
  if (typeof record.message === 'string') return record.message;
  if (typeof record.error === 'string') return record.error;
  return '';
}

function inferCodeFromText(message: string): number | null {
  const match = message.match(/\b(-32\d{3})\b/);
  return match ? Number(match[1]) : null;
}

/** Raw message string from any thrown value. */
export function errorMessage(error: unknown): string {
  return parseIpcError(error).message;
}

/** True when the thrown value carries (or textually names) a JSON-RPC code. */
export function isIpcErrorCode(error: unknown, code: number): boolean {
  return parseIpcError(error).code === code;
}

function hasBetaGateData(data: unknown): boolean {
  const record = asRecord(data);
  return record?.beta_gate === 'mainnet_locked';
}

/** Tidy a raw backend message into one clean sentence. */
export function cleanDetailMessage(raw: string): string {
  let text = raw.trim().replace(/\s+/g, ' ');
  let previous = '';
  while (text !== previous) {
    previous = text;
    text = text.replace(/^Error:\s*/i, '');
    text = text.replace(/^Invalid params:\s*/i, '');
    text = text.replace(
      /^(?:Build|Broadcast|Balance fetch|Estimate|Fee estimate|Token|History|RPC|Request)\s+failed:\s*/i,
      '',
    );
  }
  if (!text) return '';
  text = text.charAt(0).toUpperCase() + text.slice(1);
  if (!/[.!?…]$/.test(text)) text += '.';
  return text;
}

function betaGate(): UserFacingError {
  return {
    code: -32001,
    category: 'beta_gate',
    title: 'Mainnet locked in beta',
    message: MAINNET_BETA_MESSAGE,
    detail: MAINNET_BETA_MESSAGE,
    action: { label: 'Open beta warning', href: '/beta-gate', kind: 'beta-gate' },
    tone: 'warning',
  };
}

function denied(code: number | null, raw: string, context?: DescribeErrorContext): UserFacingError {
  const clause = nothingClause(context);
  return {
    code,
    category: 'denied',
    title: 'Request rejected',
    message: `Rejected. ${clause}`,
    detail: raw || `User denied: ${clause}`,
    tone: 'warning',
  };
}

function locked(code: number | null, raw: string): UserFacingError {
  return {
    code,
    category: 'locked',
    title: 'Vault locked',
    message: LOCKED_MESSAGE,
    detail: raw || LOCKED_MESSAGE,
    action: { label: 'Unlock', href: '/lock', kind: 'unlock' },
    tone: 'warning',
  };
}

function incorrectPassphrase(code: number | null, raw: string): UserFacingError {
  return {
    code,
    category: 'invalid_passphrase',
    title: 'Unlock failed',
    message: INCORRECT_PASSPHRASE_MESSAGE,
    detail: raw || INCORRECT_PASSPHRASE_MESSAGE,
    tone: 'error',
  };
}

function timedOut(code: number | null, raw: string): UserFacingError {
  return {
    code,
    category: 'timeout',
    title: 'Approval expired',
    message: TIMEOUT_MESSAGE,
    detail: raw || TIMEOUT_MESSAGE,
    tone: 'warning',
  };
}

function testnetOnly(code: number | null, raw: string): UserFacingError {
  return {
    code,
    category: 'testnet_only',
    title: 'Testnet-only mode',
    message: TESTNET_ONLY_MESSAGE,
    detail: raw || TESTNET_ONLY_MESSAGE,
    action: { label: 'Open Networks settings', href: '/settings#networks', kind: 'settings-networks' },
    tone: 'warning',
  };
}

function watchOnly(code: number | null, raw: string): UserFacingError {
  return {
    code,
    category: 'watch_only',
    title: 'Watch-only account',
    message: WATCH_ONLY_MESSAGE,
    detail: raw || WATCH_ONLY_MESSAGE,
    tone: 'warning',
  };
}

function hardwareAccount(code: number | null, raw: string): UserFacingError {
  return {
    code,
    category: 'hardware',
    title: 'Hardware account',
    message: HARDWARE_MESSAGE,
    detail: raw || HARDWARE_MESSAGE,
    tone: 'warning',
  };
}

function validation(code: number | null, raw: string): UserFacingError {
  return {
    code,
    category: 'validation',
    title: 'Check your input',
    message: cleanDetailMessage(raw) || 'Some fields need attention.',
    detail: raw || 'Invalid params',
    tone: 'error',
  };
}

function notFound(code: number | null, raw: string): UserFacingError {
  return {
    code,
    category: 'not_found',
    title: 'Not available',
    message: 'This capability is not available in this build.',
    detail: raw || 'Method not found',
    tone: 'error',
  };
}

/**
 * Map any thrown IPC / Tauri value to structured, user-safe copy.
 * Never throws, even for null/undefined/cyclic-ish inputs.
 */
export function describeIpcError(error: unknown, context?: DescribeErrorContext): UserFacingError {
  const { code, message, data } = parseIpcError(error);
  const raw = message.trim();
  const lower = raw.toLowerCase();

  const textBeta =
    lower.includes('confirm the beta warning') ||
    lower.includes('mainnet is locked') ||
    lower.includes('beta gate') ||
    (lower.includes('mainnet') && lower.includes('beta'));
  if (hasBetaGateData(data) || (code === -32001 && textBeta) || (code === null && textBeta)) {
    const mapped = betaGate();
    mapped.code = code ?? -32001;
    mapped.detail = raw || mapped.message;
    return mapped;
  }

  const textTestnet = /testnet[- ]only/.test(lower);
  if (textTestnet) {
    return testnetOnly(code, raw);
  }

  const textWatchOnly = lower.includes('watch-only') || lower.includes('watch only');
  if (textWatchOnly) {
    return watchOnly(code, raw);
  }

  const textHardware =
    lower.includes('hardware-account') ||
    lower.includes('hardware account') ||
    lower.includes('hardware signing') ||
    lower.includes('device signing is not implemented');
  if (textHardware) {
    return hardwareAccount(code, raw);
  }

  const textTimeout =
    asRecord(data)?.type === 'approval_timeout' ||
    lower.includes('approval request timed out') ||
    lower.includes('approval_timeout') ||
    lower.includes('approval window closed');
  if (code === -32003 || textTimeout) {
    return timedOut(code, raw);
  }

  const textIncorrectPassphrase = lower.includes('incorrect passphrase');
  if (textIncorrectPassphrase) {
    return incorrectPassphrase(code, raw);
  }

  const textLocked =
    lower.includes('authentication required') ||
    lower.includes('capability token required') ||
    lower.includes('vault is locked') ||
    lower.includes('session locked') ||
    lower.includes('unlock to continue') ||
    lower.includes('not permitted by the authorization table');
  if (code === -32002 || textLocked) {
    return locked(code, raw);
  }

  const textDenied =
    lower.includes('user denied') ||
    lower.includes('approval denied') ||
    lower.includes('request denied') ||
    lower.includes('payment denied') ||
    lower.includes('rejected by user');
  if (code === -32001 || textDenied) {
    return denied(code, raw, context);
  }

  if (code === -32601) return notFound(code, raw);
  if (code === -32602) return validation(code, raw);

  // Remaining -32000 / unstructured failures: clean primary sentence + raw detail.
  const cleaned = cleanDetailMessage(raw);
  if (cleaned) {
    return {
      code,
      category: 'unknown',
      title: 'Request failed',
      message: cleaned,
      detail: raw,
      tone: 'error',
    };
  }
  return {
    code,
    category: 'unknown',
    title: 'Something went wrong',
    message: `Something went wrong. ${nothingClause(context)}`,
    detail: 'Unknown error',
    tone: 'error',
  };
}

/** Convenience: just the primary sentence. */
export function describeIpcErrorMessage(error: unknown, context?: DescribeErrorContext): string {
  return describeIpcError(error, context).message;
}
