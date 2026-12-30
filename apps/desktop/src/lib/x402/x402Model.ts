/**
 * x402 payment UI model helpers (pure, testable).
 *
 * Mirrors the vault.x402_pay contract: url + optional GET/POST body + network
 * preference ('base-sepolia' | 'base'). The vault always asks for approval
 * before signing the payment authorization.
 */

/** Network preferences accepted by vault.x402_pay, in display order. */
export const X402_NETWORKS = ['base-sepolia', 'base'] as const;
export type X402Network = (typeof X402_NETWORKS)[number];

/** HTTP methods supported by the x402 payment handler. */
export const X402_METHODS = ['GET', 'POST'] as const;
export type X402Method = (typeof X402_METHODS)[number];

/** Shown before the form so the user knows the payment is approval-gated. */
export const X402_APPROVAL_NOTE =
  'You will be asked to approve the payment in the approval prompt before anything is signed. Nothing is paid until you approve.';

export const X402_BODY_PREVIEW_LIMIT = 400;

export function isX402Network(value: string): value is X402Network {
  return (X402_NETWORKS as readonly string[]).includes(value);
}

export function x402NetworkLabel(network: string): string {
  switch (network) {
    case 'base-sepolia':
      return 'Base Sepolia';
    case 'base':
      return 'Base';
    default:
      return network;
  }
}

/** Label for the payment network echoed back in the x402 challenge (CAIP-2). */
export function x402PaymentNetworkLabel(network: string): string {
  switch (network) {
    case 'eip155:84532':
    case 'base-sepolia':
      return 'Base Sepolia (eip155:84532)';
    case 'eip155:8453':
    case 'base':
      return 'Base (eip155:8453)';
    default:
      return network;
  }
}

/** Accept only absolute http(s) URLs with a host. */
export function isValidX402Url(value: string): boolean {
  const text = value.trim();
  if (!text) return false;
  try {
    const url = new URL(text);
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname.length > 0;
  } catch {
    return false;
  }
}

export interface X402PayRequest {
  url: string;
  method: X402Method;
  body?: string;
  network: X402Network;
}

export interface X402HeaderRow {
  key: string;
  value: string;
}

export type X402HeadersValidation =
  | { ok: true; headers: Record<string, string> }
  | { ok: false; error: string };

const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/**
 * Validate the optional key-value header editor. Fully blank rows are
 * ignored; duplicates are rejected case-insensitively (HTTP header names are
 * case-insensitive).
 */
export function parseX402Headers(rows: readonly X402HeaderRow[]): X402HeadersValidation {
  const headers: Record<string, string> = {};
  const seen = new Set<string>();
  for (const row of rows) {
    const key = row.key.trim();
    const value = row.value.trim();
    if (!key && !value) continue;
    if (!key) return { ok: false, error: 'Enter a header name.' };
    if (!HEADER_NAME.test(key)) return { ok: false, error: `Invalid header name: ${key}` };
    const canonical = key.toLowerCase();
    if (seen.has(canonical)) return { ok: false, error: `Duplicate header name: ${key}` };
    seen.add(canonical);
    headers[key] = value;
  }
  return { ok: true, headers };
}

export type X402FormValidation =
  | { ok: true; request: X402PayRequest }
  | { ok: false; error: string };

/**
 * Validate the card form and produce the vault.x402_pay request payload.
 * `body` is only carried for POST and only when non-empty.
 */
export function validateX402Form(input: {
  url: string;
  method: string;
  body: string;
  network: string;
}): X402FormValidation {
  const url = input.url.trim();
  if (!url) return { ok: false, error: 'Enter the resource URL to pay.' };
  if (!isValidX402Url(url)) return { ok: false, error: 'Enter a valid http(s) URL.' };

  const method = input.method.trim().toUpperCase();
  if (method !== 'GET' && method !== 'POST') {
    return { ok: false, error: 'Method must be GET or POST.' };
  }

  if (!isX402Network(input.network)) {
    return { ok: false, error: 'Choose base-sepolia or base.' };
  }

  const request: X402PayRequest = { url, method, network: input.network };
  if (method === 'POST') {
    const body = input.body.trim();
    if (body) request.body = body;
  }
  return { ok: true, request };
}

/** Response body preview: trimmed, bounded, with an explicit empty marker. */
export function x402BodyPreview(
  body: string | null | undefined,
  limit = X402_BODY_PREVIEW_LIMIT,
): string {
  const text = (body ?? '').trim();
  if (!text) return '(empty response body)';
  if (text.length <= limit) return text;
  return `${text.slice(0, limit)}…`;
}

/**
 * Turn an x402 IPC error into card copy. Denial (-32001 from the approval
 * prompt) and approval timeouts are called out explicitly so the user knows
 * nothing was paid.
 */
export function describeX402Error(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error ?? '');
  const text = message.trim() || 'Payment request failed.';
  if (/user denied|denied/i.test(text)) {
    return `Payment denied: ${text}. Nothing was paid.`;
  }
  if (/approval|timed out|cancelled|canceled/i.test(text)) {
    return `Payment not approved: ${text}. Nothing was paid.`;
  }
  return text;
}
