import { describe, it, expect, beforeEach, vi } from 'vitest';

const listenMock = vi.hoisted(() => vi.fn());
vi.mock('@tauri-apps/api/event', () => ({ listen: listenMock }));

// Drive the real vault store against the dev-only MockIpcClient (IS_DEMO path).
(window as unknown as { __DEMO__?: boolean }).__DEMO__ = true;
const store = await import('./vault.svelte');

beforeEach(() => {
  listenMock.mockReset();
  store.disconnect();
  localStorage.clear();
});

describe('vault store — security-lock event listener', () => {
  it('clears the capability and locks UI auth state on a security-lock event', async () => {
    let handler: ((event: { payload?: unknown }) => void) | null = null;
    const unlisten = vi.fn();
    listenMock.mockImplementation(async (event: string, cb: (e: { payload?: unknown }) => void) => {
      expect(event).toBe('security-lock');
      handler = cb;
      return unlisten;
    });

    store.setCapability('cap-token');
    store.vault.authStatus = 'password_unlocked';

    const off = await store.installSecurityLockListener();
    expect(listenMock).toHaveBeenCalledTimes(1);
    expect(handler).not.toBeNull();

    handler?.({ payload: { reason: 'user' } });

    expect(store.vault.capability).toBeNull();
    expect(store.vault.authStatus).toBe('unauthenticated');

    off();
    expect(unlisten).toHaveBeenCalledTimes(1);
  });

  it('is a quiet no-op when the event API cannot be imported', async () => {
    listenMock.mockRejectedValueOnce(new Error('no tauri event runtime'));
    const off = await store.installSecurityLockListener();
    expect(typeof off).toBe('function');
    off();
  });
});

describe('vault store — legacy storage key migration', () => {
  it('migrates foss_wallet theme/accent keys to gullbur keys once', () => {
    localStorage.setItem('foss_wallet_theme', 'light');
    localStorage.setItem('foss_wallet_accent', 'violet');

    store.migrateLegacyUiKeys();

    expect(localStorage.getItem(store.THEME_STORAGE_KEY)).toBe('light');
    expect(localStorage.getItem(store.ACCENT_STORAGE_KEY)).toBe('violet');
    expect(localStorage.getItem('foss_wallet_theme')).toBeNull();
    expect(localStorage.getItem('foss_wallet_accent')).toBeNull();
  });

  it('getAccentTheme falls back to and migrates the legacy accent key', () => {
    localStorage.setItem('foss_wallet_accent', 'amber');
    expect(store.getAccentTheme()).toBe('amber');
    expect(localStorage.getItem(store.ACCENT_STORAGE_KEY)).toBe('amber');
    expect(localStorage.getItem('foss_wallet_accent')).toBeNull();
  });
});
