import { describe, it, expect } from 'vitest';
import {
  cleanDetailMessage,
  describeIpcError,
  describeIpcErrorMessage,
  errorMessage,
  isIpcErrorCode,
  parseIpcError,
} from './errors';

describe('parseIpcError', () => {
  it('extracts code, message and data from a JSON-RPC error object', () => {
    const parsed = parseIpcError({
      code: -32001,
      message: 'User denied: nope',
      data: { beta_gate: 'mainnet_locked' },
    });
    expect(parsed).toEqual({
      code: -32001,
      message: 'User denied: nope',
      data: { beta_gate: 'mainnet_locked' },
    });
  });

  it('extracts a nested JSON-RPC envelope error', () => {
    const parsed = parseIpcError({
      jsonrpc: '2.0',
      id: 1,
      error: { code: -32002, message: 'Authentication required: biometric_unlocked' },
    });
    expect(parsed.code).toBe(-32002);
    expect(parsed.message).toContain('Authentication required');
  });

  it('handles plain Error, string, numeric-string codes and null', () => {
    expect(parseIpcError(new Error('boom'))).toMatchObject({ code: null, message: 'boom' });
    expect(parseIpcError('Approval request timed out (-32003)')).toMatchObject({
      code: -32003,
      message: 'Approval request timed out (-32003)',
    });
    expect(parseIpcError({ code: '-32602', message: 'amount must be greater than zero' }).code).toBe(-32602);
    expect(parseIpcError(null)).toEqual({ code: null, message: '', data: null });
    expect(parseIpcError(undefined)).toEqual({ code: null, message: '', data: null });
  });

  it('exposes errorMessage and isIpcErrorCode helpers', () => {
    const err = { code: -32003, message: 'Approval request timed out' };
    expect(errorMessage(err)).toBe('Approval request timed out');
    expect(isIpcErrorCode(err, -32003)).toBe(true);
    expect(isIpcErrorCode(err, -32001)).toBe(false);
  });
});

describe('describeIpcError — beta gate', () => {
  it('maps -32001 with data.beta_gate=mainnet_locked to the beta warning copy', () => {
    const result = describeIpcError({
      code: -32001,
      message: 'Gullbúr Enclave is beta software… To use mainnet, confirm the beta warning.',
      data: { beta_gate: 'mainnet_locked' },
    });
    expect(result.category).toBe('beta_gate');
    expect(result.message).toBe('Mainnet is locked in beta. Confirm the beta warning to proceed.');
    expect(result.action).toEqual({
      label: 'Open beta warning',
      href: '/beta-gate',
      kind: 'beta-gate',
    });
    expect(result.tone).toBe('warning');
    expect(result.code).toBe(-32001);
  });

  it('detects the beta lock from message text when the code/data was dropped', () => {
    const result = describeIpcError(new Error('To use mainnet, confirm the beta warning (vault.set_beta_gate)'));
    expect(result.category).toBe('beta_gate');
    expect(result.action?.href).toBe('/beta-gate');
  });
});

describe('describeIpcError — denials', () => {
  it('maps -32001 denials to "Rejected. Nothing was signed."', () => {
    const result = describeIpcError({ code: -32001, message: 'User denied: nope' });
    expect(result.category).toBe('denied');
    expect(result.message).toBe('Rejected. Nothing was signed.');
    expect(result.tone).toBe('warning');
    expect(result.detail).toBe('User denied: nope');
  });

  it('uses action-specific denial copy for payments', () => {
    const result = describeIpcError({ code: -32001, message: 'User denied' }, { action: 'pay' });
    expect(result.message).toBe('Rejected. Nothing was paid.');
  });

  it('uses action-specific denial copy for transaction replacement', () => {
    const result = describeIpcError({ code: -32001, message: 'User denied' }, { action: 'replace' });
    expect(result.message).toBe('Rejected. Original transaction unchanged.');
  });

  it('uses action-specific denial copy for seed reveal', () => {
    const result = describeIpcError({ code: -32001, message: 'User denied' }, { action: 'seed' });
    expect(result.message).toBe('Rejected. Nothing was revealed.');
  });

  it('detects denials from plain Error messages without a code', () => {
    const result = describeIpcError(new Error('User denied: cancelled by user'), { action: 'send' });
    expect(result.category).toBe('denied');
    expect(result.message).toBe('Rejected. Nothing was signed.');
  });
});

describe('describeIpcError — locked vault and passphrase', () => {
  it('maps -32002 to locked copy with an unlock action', () => {
    const result = describeIpcError({ code: -32002, message: 'Capability token required: biometric_unlocked' });
    expect(result.category).toBe('locked');
    expect(result.message).toBe('Vault is locked — unlock to continue.');
    expect(result.action).toEqual({ label: 'Unlock', href: '/lock', kind: 'unlock' });
  });

  it('keeps wrong-passphrase copy calm and action-free even with code -32002', () => {
    const result = describeIpcError({ code: -32002, message: 'Incorrect passphrase' });
    expect(result.category).toBe('invalid_passphrase');
    expect(result.message).toBe('Incorrect passphrase. Try again.');
    expect(result.action).toBeUndefined();
    expect(result.tone).toBe('error');
  });

  it('falls back to locked copy from message text', () => {
    const result = describeIpcError('Authentication required: password_unlocked');
    expect(result.category).toBe('locked');
    expect(result.action?.href).toBe('/lock');
  });
});

describe('describeIpcError — approval timeout', () => {
  it('maps -32003 to the 120 second expiry copy', () => {
    const result = describeIpcError({ code: -32003, message: 'Approval request timed out' });
    expect(result.category).toBe('timeout');
    expect(result.message).toBe('Approval expired after 120 seconds. Nothing was signed.');
    expect(result.action).toBeUndefined();
  });

  it('detects approval_timeout data/message without a code', () => {
    expect(describeIpcError({ message: 'Approval request timed out' }).category).toBe('timeout');
    expect(describeIpcError({ data: { type: 'approval_timeout' }, message: 'cancelled' }).category).toBe('timeout');
  });
});

describe('describeIpcError — guards and read-only accounts', () => {
  it('maps the testnet-only -32000 error with a Settings action', () => {
    const result = describeIpcError({
      code: -32000,
      message: "network 'ethereum' is mainnet; disable testnet-only mode to use it",
    });
    expect(result.category).toBe('testnet_only');
    expect(result.message).toBe(
      'Testnet-only mode is enabled. Turn it off in Settings → Networks to use mainnet.',
    );
    expect(result.action).toEqual({
      label: 'Open Networks settings',
      href: '/settings#networks',
      kind: 'settings-networks',
    });
  });

  it('maps watch-only accounts to the read-only explanation', () => {
    const result = describeIpcError({ code: -32000, message: 'watch-only account cannot send' });
    expect(result.category).toBe('watch_only');
    expect(result.message).toBe('Watch-only account — balances and history are live; signing is disabled.');
    expect(result.tone).toBe('warning');
  });

  it('maps hardware accounts to the honest L2 explanation', () => {
    const result = describeIpcError({
      code: -32000,
      message: 'hardware-account signing is not implemented yet',
    });
    expect(result.category).toBe('hardware');
    expect(result.message).toContain('Ledger L2 account');
    expect(result.message).toContain('device signing arrives in a future release');
  });
});

describe('describeIpcError — validation and generic failures', () => {
  it('cleans -32602 param errors into one primary sentence and keeps raw detail', () => {
    const result = describeIpcError({
      code: -32602,
      message: 'Invalid params: amount must be greater than zero',
    });
    expect(result.category).toBe('validation');
    expect(result.message).toBe('Amount must be greater than zero.');
    expect(result.detail).toBe('Invalid params: amount must be greater than zero');
    expect(result.tone).toBe('error');
  });

  it('cleans prefixed -32000 handler failures', () => {
    const result = describeIpcError({ code: -32000, message: 'Build failed: insufficient funds for fee' });
    expect(result.category).toBe('unknown');
    expect(result.message).toBe('Insufficient funds for fee.');
    expect(result.detail).toBe('Build failed: insufficient funds for fee');
    expect(result.title).toBe('Request failed');
  });

  it('maps -32601 to a not-available message', () => {
    const result = describeIpcError({ code: -32601, message: 'Method not found' });
    expect(result.category).toBe('not_found');
    expect(result.message).toBe('This capability is not available in this build.');
  });

  it('keeps empty input safe and context-aware', () => {
    const result = describeIpcError(null, { action: 'pay' });
    expect(result.category).toBe('unknown');
    expect(result.message).toBe('Something went wrong. Nothing was paid.');
    expect(result.detail).toBe('Unknown error');
  });

  it('never throws on odd values and describeIpcErrorMessage returns the copy', () => {
    expect(() => describeIpcError(42)).not.toThrow();
    expect(() => describeIpcError({ message: { nested: true } })).not.toThrow();
    expect(describeIpcErrorMessage({ code: -32003, message: 'Approval request timed out' })).toBe(
      'Approval expired after 120 seconds. Nothing was signed.',
    );
  });
});

describe('cleanDetailMessage', () => {
  it('strips error prefixes, capitalizes and adds terminal punctuation', () => {
    expect(cleanDetailMessage('Error:  Balance fetch failed:  rpc unreachable ')).toBe('Rpc unreachable.');
    expect(cleanDetailMessage('already ends with a period.')).toBe('Already ends with a period.');
    expect(cleanDetailMessage('')).toBe('');
  });
});
