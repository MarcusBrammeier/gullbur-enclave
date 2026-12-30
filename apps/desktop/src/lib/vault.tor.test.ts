import { describe, it, expect, beforeEach, vi } from 'vitest';
import { MockIpcClient } from './MockIpcClient';

// Drive the real vault store against the dev-only MockIpcClient (IS_DEMO path).
(window as unknown as { __DEMO__?: boolean }).__DEMO__ = true;
const store = await import('./vault.svelte');

beforeEach(() => {
  vi.restoreAllMocks();
  store.disconnect();
  store.vault.torEnabled = false;
  localStorage.clear();
});

describe('vault store — Tor proxy wrappers', () => {
  it('getTorStatus returns the honest default status', async () => {
    await store.connect();
    const status = await store.getTorStatus();
    expect(status).toEqual({
      enabled: false,
      wired: true,
      proxy: null,
      daemon_running: false,
    });
  });

  it('setTorEnabled round-trips enabled/proxy and mirrors vault.torEnabled', async () => {
    await store.connect();
    const on = await store.setTorEnabled(true);
    expect(on).toMatchObject({
      enabled: true,
      wired: true,
      proxy: 'socks5h://127.0.0.1:9050',
      daemon_running: false,
    });
    expect(store.vault.torEnabled).toBe(true);
    expect((await store.getTorStatus()).proxy).toBe('socks5h://127.0.0.1:9050');

    const off = await store.setTorEnabled(false);
    expect(off.enabled).toBe(false);
    expect(off.proxy).toBeNull();
    expect(store.vault.torEnabled).toBe(false);
  });

  it('setTorEnabled sends the capability token when unlocked', async () => {
    await store.connect();
    store.setCapability('cap-token-123');
    const spy = vi.spyOn(MockIpcClient.prototype, 'call');
    try {
      await store.setTorEnabled(true);
      const call = spy.mock.calls.find(([method]) => method === 'vault.set_tor_enabled');
      expect(call).toBeDefined();
      expect(call?.[1]).toEqual({ enabled: true, __capability: 'cap-token-123' });
    } finally {
      spy.mockRestore();
    }
  });

  it('setTorEnabled surfaces -32002 errors on vault.error and rethrows', async () => {
    await store.connect();
    const spy = vi
      .spyOn(MockIpcClient.prototype, 'call')
      .mockRejectedValue(
        Object.assign(new Error('Authentication required'), { code: -32002 }),
      );
    try {
      await expect(store.setTorEnabled(true)).rejects.toThrow('Authentication required');
      expect(store.vault.error).toContain('Authentication required');
      expect(store.vault.torEnabled).toBe(false);
    } finally {
      spy.mockRestore();
    }
  });

  it('rejects when disconnected', async () => {
    await expect(store.getTorStatus()).rejects.toThrow('Not connected to vault');
    await expect(store.setTorEnabled(true)).rejects.toThrow('Not connected to vault');
  });
});
