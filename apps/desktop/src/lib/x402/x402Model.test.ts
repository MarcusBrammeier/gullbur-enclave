import { describe, it, expect } from 'vitest';
import {
  X402_APPROVAL_NOTE,
  X402_BODY_PREVIEW_LIMIT,
  X402_NETWORKS,
  describeX402Error,
  isValidX402Url,
  parseX402Headers,
  validateX402Form,
  x402BodyPreview,
  x402NetworkLabel,
  x402PaymentNetworkLabel,
} from './x402Model';

describe('x402Model validation', () => {
  it('exposes base-sepolia and base and names them for the select', () => {
    expect([...X402_NETWORKS]).toEqual(['base-sepolia', 'base']);
    expect(x402NetworkLabel('base-sepolia')).toBe('Base Sepolia');
    expect(x402NetworkLabel('base')).toBe('Base');
    expect(X402_APPROVAL_NOTE).toContain(
      'You will be asked to approve the payment in the approval prompt',
    );
  });

  it('accepts http(s) URLs only', () => {
    expect(isValidX402Url('https://example.com/paid')).toBe(true);
    expect(isValidX402Url(' http://127.0.0.1:8080/x ')).toBe(true);
    expect(isValidX402Url('ftp://example.com/paid')).toBe(false);
    expect(isValidX402Url('file:///etc/passwd')).toBe(false);
    expect(isValidX402Url('not a url')).toBe(false);
    expect(isValidX402Url('')).toBe(false);
  });

  it('builds a GET request and trims the URL', () => {
    const result = validateX402Form({
      url: ' https://example.com/paid ',
      method: 'GET',
      body: 'ignored for GET',
      network: 'base-sepolia',
    });
    expect(result).toEqual({
      ok: true,
      request: { url: 'https://example.com/paid', method: 'GET', network: 'base-sepolia' },
    });
  });

  it('carries a non-empty body only for POST', () => {
    const withBody = validateX402Form({
      url: 'https://example.com/paid',
      method: 'POST',
      body: ' {"a":1} ',
      network: 'base',
    });
    expect(withBody).toEqual({
      ok: true,
      request: {
        url: 'https://example.com/paid',
        method: 'POST',
        body: '{"a":1}',
        network: 'base',
      },
    });

    const blank = validateX402Form({
      url: 'https://example.com/paid',
      method: 'POST',
      body: '   ',
      network: 'base-sepolia',
    });
    expect(blank).toEqual({
      ok: true,
      request: { url: 'https://example.com/paid', method: 'POST', network: 'base-sepolia' },
    });
  });

  it('rejects empty/invalid URLs, unknown methods and networks', () => {
    const base = { url: 'https://example.com/paid', method: 'GET', body: '', network: 'base' };
    expect(validateX402Form({ ...base, url: '' })).toEqual({
      ok: false,
      error: 'Enter the resource URL to pay.',
    });
    expect(validateX402Form({ ...base, url: 'ftp://example.com' })).toEqual({
      ok: false,
      error: 'Enter a valid http(s) URL.',
    });
    expect(validateX402Form({ ...base, method: 'DELETE' })).toEqual({
      ok: false,
      error: 'Method must be GET or POST.',
    });
    expect(validateX402Form({ ...base, network: 'ethereum' })).toEqual({
      ok: false,
      error: 'Choose base-sepolia or base.',
    });
  });
});

describe('x402Model headers', () => {
  it('parses rows, trims whitespace and skips fully blank rows', () => {
    expect(
      parseX402Headers([
        { key: ' Authorization ', value: ' Bearer abc ' },
        { key: 'X-Trace', value: '1' },
        { key: '', value: '' },
        { key: '   ', value: '   ' },
      ]),
    ).toEqual({
      ok: true,
      headers: { Authorization: 'Bearer abc', 'X-Trace': '1' },
    });
    expect(parseX402Headers([])).toEqual({ ok: true, headers: {} });
  });

  it('rejects a missing name, invalid name and case-insensitive duplicates', () => {
    expect(parseX402Headers([{ key: '', value: 'x' }])).toEqual({
      ok: false,
      error: 'Enter a header name.',
    });
    expect(parseX402Headers([{ key: 'Bad Header', value: 'x' }])).toEqual({
      ok: false,
      error: 'Invalid header name: Bad Header',
    });
    expect(
      parseX402Headers([
        { key: 'X-Token', value: 'a' },
        { key: 'x-token', value: 'b' },
      ]),
    ).toEqual({
      ok: false,
      error: 'Duplicate header name: x-token',
    });
  });
});

describe('x402Model display + error helpers', () => {
  it('previews the body with an empty marker and truncation', () => {
    expect(x402BodyPreview('')).toBe('(empty response body)');
    expect(x402BodyPreview('  \n ')).toBe('(empty response body)');
    expect(x402BodyPreview('{"ok":true}')).toBe('{"ok":true}');
    const long = 'x'.repeat(X402_BODY_PREVIEW_LIMIT + 50);
    const preview = x402BodyPreview(long);
    expect(preview).toHaveLength(X402_BODY_PREVIEW_LIMIT + 1);
    expect(preview.endsWith('…')).toBe(true);
  });

  it('maps CAIP-2 payment networks to readable labels', () => {
    expect(x402PaymentNetworkLabel('eip155:84532')).toBe('Base Sepolia (eip155:84532)');
    expect(x402PaymentNetworkLabel('eip155:8453')).toBe('Base (eip155:8453)');
    expect(x402PaymentNetworkLabel('eip155:1')).toBe('eip155:1');
  });

  it('calls out denied and timed-out approvals as unpaid', () => {
    expect(describeX402Error(new Error('User denied: Looks like a scam'))).toBe(
      'Payment denied: User denied: Looks like a scam. Nothing was paid.',
    );
    expect(describeX402Error(new Error('Approval timed out'))).toBe(
      'Payment not approved: Approval timed out. Nothing was paid.',
    );
    expect(describeX402Error(new Error('402 challenge has no acceptable requirement'))).toBe(
      '402 challenge has no acceptable requirement',
    );
    expect(describeX402Error('')).toBe('Payment request failed.');
  });
});
