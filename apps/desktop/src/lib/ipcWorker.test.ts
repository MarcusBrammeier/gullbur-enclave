import { describe, it, expect, vi } from 'vitest';
import {
  PLAINTEXT_REFUSED_CODE,
  PLAINTEXT_REFUSED_MESSAGE,
  handleServerFrame,
  type ServerFrameState,
} from './ipcWorker';

const decrypt = vi.fn((_key: string, payload: string) => {
  const inner = JSON.parse(payload) as Record<string, unknown>;
  return JSON.stringify(inner);
});

describe('ipcWorker — fail closed on plaintext responses', () => {
  it('establishes the session key from the session_key frame', () => {
    const state: ServerFrameState = { sessionKey: null };
    const result = handleServerFrame(
      JSON.stringify({ type: 'session_key', key: 'ab'.repeat(32) }),
      state,
      decrypt,
    );
    expect(state.sessionKey).toBe('ab'.repeat(32));
    expect(result.messages).toEqual([{ type: 'key_ready' }]);
    expect(result.close).toBeUndefined();
  });

  it('refuses a plaintext JSON-RPC response once encryption is expected', () => {
    const state: ServerFrameState = { sessionKey: 'ab'.repeat(32) };
    const result = handleServerFrame(
      JSON.stringify({ jsonrpc: '2.0', id: 7, result: { mnemonic: 'leaked words' } }),
      state,
      decrypt,
    );
    expect(result.close).toBe(true);
    expect(result.messages[0]).toEqual({
      type: 'response',
      id: 7,
      error: { code: PLAINTEXT_REFUSED_CODE, message: PLAINTEXT_REFUSED_MESSAGE },
    });
    expect(result.messages[1]).toMatchObject({ type: 'status', state: 'error' });
    // No plaintext payload is forwarded to the main window.
    expect(JSON.stringify(result.messages)).not.toContain('leaked words');
  });

  it('refuses a plaintext response even before the session key', () => {
    const state: ServerFrameState = { sessionKey: null };
    const result = handleServerFrame(
      JSON.stringify({ id: 1, result: { ok: true } }),
      state,
      decrypt,
    );
    expect(result.close).toBe(true);
    expect(result.messages[0]).toMatchObject({
      type: 'response',
      id: 1,
      error: { code: PLAINTEXT_REFUSED_CODE },
    });
  });

  it('decrypts an encrypted response and surfaces auth_required on -32002', () => {
    const state: ServerFrameState = { sessionKey: 'ab'.repeat(32) };
    decrypt.mockImplementationOnce(() =>
      JSON.stringify({ id: 3, error: { code: -32002, message: 'Authentication required' } }),
    );
    const result = handleServerFrame(
      JSON.stringify({ __encrypted__: true, __payload__: { ciphertext: 'x' } }),
      state,
      decrypt,
    );
    expect(result.close).toBeUndefined();
    expect(result.messages[0]).toMatchObject({
      type: 'response',
      id: 3,
      error: { code: -32002 },
    });
    expect(result.messages[1]).toEqual({ type: 'auth_required' });
  });

  it('closes fail-closed when decryption fails or an encrypted frame arrives before the key', () => {
    const withKey: ServerFrameState = { sessionKey: 'ab'.repeat(32) };
    const failed = handleServerFrame(
      JSON.stringify({ __encrypted__: true, __payload__: {} }),
      withKey,
      () => {
        throw new Error('bad tag');
      },
    );
    expect(failed.close).toBe(true);
    expect(failed.messages).toEqual([
      { type: 'status', state: 'error', error: 'Failed to decrypt IPC response' },
    ]);
    expect(JSON.stringify(failed.messages)).not.toContain('bad tag');

    const noKey = handleServerFrame(
      JSON.stringify({ __encrypted__: true, __payload__: {} }),
      { sessionKey: null },
      decrypt,
    );
    expect(noKey.close).toBe(true);
    expect(noKey.messages[0]).toMatchObject({ type: 'status', state: 'error' });
  });

  it('ignores non-JSON frames', () => {
    expect(handleServerFrame('not-json', { sessionKey: null }, decrypt)).toEqual({
      messages: [],
    });
  });
});
