import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick, createRawSnippet } from 'svelte';
import {
  goto,
  __resetAfterNavigate,
  __triggerAfterNavigate,
} from '$app/navigation';

const mocks = vi.hoisted(() => ({
  connect: vi.fn(),
  refreshBalances: vi.fn(),
  getBetaGate: vi.fn(),
  setBetaGate: vi.fn(),
  clearCapability: vi.fn(),
  installSecurityLockListener: vi.fn(),
}));

vi.mock('$lib/vault.svelte', async () => {
  const { mockVault } = await import('../test/mockVault.svelte.ts');
  return {
    vault: mockVault,
    connect: mocks.connect,
    refreshBalances: mocks.refreshBalances,
    getBetaGate: mocks.getBetaGate,
    setBetaGate: mocks.setBetaGate,
    clearCapability: mocks.clearCapability,
    installSecurityLockListener: mocks.installSecurityLockListener,
  };
});

import Layout from './+layout.svelte';
import { mockVault, resetMockVault } from '../test/mockVault.svelte.ts';
import { betaDialog, resetBetaGateState } from '$lib/beta/betaGate.svelte';
import { clearToasts, currentToast, dismissToast } from '$lib/toasts.svelte';
import { palette, resetPalette } from '$lib/shell/palette.svelte';
import { approvalWatch } from '$lib/approval/approvalWatch.svelte';
import { resetEscapeStack } from '$lib/shortcuts';

const gotoMock = vi.mocked(goto);

function childSnippet(marker: string, body = '') {
  return createRawSnippet(() => ({
    render: () => `<section>${body || `<p data-testid="${marker}">${marker}</p>`}</section>`,
  }));
}

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 14; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  resetMockVault();
  resetBetaGateState();
  clearToasts();
  resetPalette();
  resetEscapeStack();
  approvalWatch.reset();
  __resetAfterNavigate();
  gotoMock.mockClear();
  localStorage.clear();
  window.history.replaceState({}, '', '/');
  delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;

  mocks.connect.mockReset();
  mocks.connect.mockResolvedValue(undefined);
  mocks.refreshBalances.mockReset();
  mocks.refreshBalances.mockResolvedValue(undefined);
  mocks.getBetaGate.mockReset();
  mocks.getBetaGate.mockResolvedValue({ mainnet_acknowledged: false, notice: 'beta notice' });
  mocks.setBetaGate.mockReset();
  mocks.setBetaGate.mockResolvedValue({ mainnet_acknowledged: true, notice: 'beta notice' });
  mocks.clearCapability.mockReset();
  mocks.installSecurityLockListener.mockReset();
  mocks.installSecurityLockListener.mockResolvedValue(() => {});
});

afterEach(() => {
  cleanup();
  approvalWatch.reset();
  resetBetaGateState();
  clearToasts();
  resetPalette();
  resetEscapeStack();
  __resetAfterNavigate();
  window.history.replaceState({}, '', '/');
  delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
});

describe('layout boot — cold start and connecting state', () => {
  it('shows a neutral connecting screen while vault.status resolves, then the shell', async () => {
    mockVault.connected = false;
    mockVault.initialized = false;
    mockVault.authStatus = 'unauthenticated';
    let finish: (() => void) | null = null;
    mocks.connect.mockImplementation(
      () =>
        new Promise<void>((resolve) => {
          finish = () => {
            mockVault.connected = true;
            mockVault.initialized = true;
            mockVault.authStatus = 'biometric_unlocked';
            resolve();
          };
        }),
    );

    const { getByTestId, queryByTestId } = render(Layout, {
      props: { children: childSnippet('cold-route') },
    });

    // Never the old offline + empty-rows lie while status is in flight.
    expect(getByTestId('boot-connecting')).toBeInTheDocument();
    expect(queryByTestId('rail')).toBeNull();
    expect(queryByTestId('topbar')).toBeNull();
    expect(queryByTestId('cold-route')).toBeNull();
    expect(mocks.connect).toHaveBeenCalledTimes(1);

    await act(async () => {
      finish?.();
    });
    await flush();

    expect(queryByTestId('boot-connecting')).toBeNull();
    expect(getByTestId('cold-route')).toBeInTheDocument();
    expect(getByTestId('rail')).toBeInTheDocument();
    expect(getByTestId('topbar')).toBeInTheDocument();
  });

  it('shows a recoverable error screen when connect rejects and recovers on Retry', async () => {
    mockVault.connected = false;
    mockVault.initialized = false;
    mocks.connect.mockRejectedValueOnce(new Error('IPC offline'));
    mocks.connect.mockImplementationOnce(async () => {
      mockVault.connected = true;
      mockVault.initialized = true;
      mockVault.authStatus = 'biometric_unlocked';
    });

    const { getByTestId, getByRole, queryByTestId } = render(Layout, {
      props: { children: childSnippet('retry-route') },
    });
    await flush();

    expect(getByTestId('boot-error')).toBeInTheDocument();
    expect(getByTestId('boot-error').textContent).toContain('IPC offline');
    expect(queryByTestId('rail')).toBeNull();

    await fireEvent.click(getByRole('button', { name: 'Retry' }));
    await flush();

    expect(queryByTestId('boot-error')).toBeNull();
    expect(getByTestId('retry-route')).toBeInTheDocument();
  });
});

describe('layout route guard', () => {
  it('redirects an unauthenticated session to /lock preserving ?next=', async () => {
    mockVault.connected = true;
    mockVault.initialized = true;
    mockVault.authStatus = 'unauthenticated';
    window.history.replaceState({}, '', '/receive?chain=btc');

    render(Layout, { props: { children: childSnippet('locked-route') } });
    await flush();

    expect(gotoMock).toHaveBeenCalledWith('/lock?next=%2Freceive%3Fchain%3Dbtc');
  });

  it('redirects a fresh install (uninitialized vault) to /onboarding', async () => {
    mockVault.connected = true;
    mockVault.initialized = false;
    mockVault.authStatus = 'unauthenticated';

    render(Layout, { props: { children: childSnippet('fresh-route') } });
    await flush();

    expect(gotoMock).toHaveBeenCalledWith('/onboarding');
  });

  it('sends an uninitialized visit to /lock back to /onboarding', async () => {
    mockVault.connected = true;
    mockVault.initialized = false;
    window.history.replaceState({}, '', '/lock');

    render(Layout, { props: { children: childSnippet('fresh-lock') } });
    await flush();

    expect(gotoMock).toHaveBeenCalledWith('/onboarding');
  });

  it('leaves the user on /lock and /onboarding when locked', async () => {
    mockVault.connected = true;
    mockVault.initialized = true;
    mockVault.authStatus = 'unauthenticated';

    window.history.replaceState({}, '', '/lock');
    const lock = render(Layout, { props: { children: childSnippet('lock-probe') } });
    await flush();
    expect(gotoMock).not.toHaveBeenCalled();
    lock.unmount();

    window.history.replaceState({}, '', '/onboarding');
    const onboarding = render(Layout, { props: { children: childSnippet('onboarding-probe') } });
    await flush();
    expect(gotoMock).not.toHaveBeenCalled();
    onboarding.unmount();
  });

  it('does not redirect an unlocked session on a shell route', async () => {
    mockVault.connected = true;
    mockVault.initialized = true;
    mockVault.authStatus = 'password_unlocked';

    const { getByTestId } = render(Layout, { props: { children: childSnippet('home-route') } });
    await flush();

    expect(gotoMock).not.toHaveBeenCalled();
    expect(getByTestId('home-route')).toBeInTheDocument();
  });

  it('redirects an unlocked visit to /lock to the ?next= target (or home)', async () => {
    mockVault.connected = true;
    mockVault.initialized = true;
    mockVault.authStatus = 'password_unlocked';
    window.history.replaceState({}, '', '/lock?next=%2Fsend');

    render(Layout, { props: { children: childSnippet('lock-unlocked') } });
    await flush();

    expect(gotoMock).toHaveBeenCalledWith('/send');
  });

  it('rejects an off-site next value and falls back to home', async () => {
    mockVault.connected = true;
    mockVault.initialized = true;
    mockVault.authStatus = 'password_unlocked';
    window.history.replaceState({}, '', '/lock?next=%2F%2Fevil.example');

    render(Layout, { props: { children: childSnippet('lock-evil') } });
    await flush();

    expect(gotoMock).toHaveBeenCalledWith('/');
  });
});

describe('layout shell-less auth routes', () => {
  it.each([
    ['/lock', 'unauthenticated'],
    ['/onboarding', 'biometric_unlocked'],
    ['/beta-gate', 'password_unlocked'],
  ] as const)('renders %s without rail or topbar, keeping ToastHost mounted', async (route, authStatus) => {
    mockVault.connected = true;
    mockVault.initialized = true;
    mockVault.authStatus = authStatus;
    window.history.replaceState({}, '', route);

    const { getByTestId, queryByTestId, unmount } = render(Layout, {
      props: { children: childSnippet('route-probe') },
    });
    await flush();

    expect(getByTestId('route-probe')).toBeInTheDocument();
    expect(queryByTestId('app-shell')?.getAttribute('data-shellless')).toBe('true');
    expect(queryByTestId('rail')).toBeNull();
    expect(queryByTestId('topbar')).toBeNull();
    expect(document.querySelector('[data-toast-root]')).not.toBeNull();
    unmount();
  });
});

describe('layout global error capture and toasts', () => {
  it('renders an error pushed through vault.error in the mounted ToastHost', async () => {
    render(Layout, { props: { children: childSnippet('toast-route') } });
    await flush();

    await act(async () => {
      mockVault.error = 'Vault exploded';
    });
    await flush();

    const toast = document.querySelector('[role="alert"]');
    expect(toast).not.toBeNull();
    expect(toast?.textContent).toContain('Vault exploded');
    expect(currentToast()?.message).toBe('Vault exploded');
  });

  it('captures window error events as error toasts', async () => {
    render(Layout, { props: { children: childSnippet('error-route') } });
    await flush();

    window.dispatchEvent(new ErrorEvent('error', { message: 'Render blew up' }));
    await flush();

    expect(currentToast()?.message).toBe('Render blew up');
    expect(currentToast()?.level).toBe('error');
  });

  it('captures unhandled promise rejections as error toasts', async () => {
    render(Layout, { props: { children: childSnippet('rejection-route') } });
    await flush();

    const event = new Event('unhandledrejection');
    Object.defineProperty(event, 'reason', { value: new Error('Async blew up') });
    window.dispatchEvent(event);
    await flush();

    expect(currentToast()?.message).toBe('Async blew up');
  });

  it('treats a -32002 auth failure as a lost session: clear capability, toast and redirect to /lock?next=', async () => {
    mockVault.authStatus = 'biometric_unlocked';
    mockVault.connected = true;
    mockVault.initialized = true;
    window.history.replaceState({}, '', '/send');

    render(Layout, { props: { children: childSnippet('auth-drop-route') } });
    await flush();

    await act(async () => {
      mockVault.error = 'Authentication required: biometric_unlocked';
    });
    await flush();

    expect(mocks.clearCapability).toHaveBeenCalled();
    expect(mockVault.authStatus).toBe('unauthenticated');
    expect(gotoMock).toHaveBeenCalledWith('/lock?next=%2Fsend');

    // First toast is the raw error; the session-locked notice is queued next.
    expect(currentToast()?.message).toBe('Authentication required: biometric_unlocked');
    await act(async () => {
      dismissToast();
    });
    await tick();
    expect(currentToast()?.message).toBe('Session locked — unlock to continue');
  });

  it('does not treat a wrong passphrase on /lock as a session drop', async () => {
    mockVault.connected = true;
    mockVault.initialized = true;
    mockVault.authStatus = 'unauthenticated';
    window.history.replaceState({}, '', '/lock');

    render(Layout, { props: { children: childSnippet('lock-error-route') } });
    await flush();

    await act(async () => {
      mockVault.error = 'Incorrect passphrase';
    });
    await flush();

    expect(mocks.clearCapability).not.toHaveBeenCalled();
    expect(gotoMock).not.toHaveBeenCalled();
    expect(currentToast()?.message).toBe('Incorrect passphrase');
  });
});

describe('layout navigation lifecycle', () => {
  it('updates the active nav from afterNavigate, resets scroll and focuses the route h1', async () => {
    window.history.replaceState({}, '', '/');
    const { getByTestId } = render(Layout, {
      props: {
        children: childSnippet(
          'route-body',
          '<h1>Probe heading</h1><p data-testid="route-body">probe</p>',
        ),
      },
    });
    await flush();

    const main = getByTestId('shell-content');
    const rail = getByTestId('rail');
    expect(within(rail).getByRole('link', { name: 'Home' }).getAttribute('aria-current')).toBe(
      'page',
    );
    main.scrollTop = 120;

    await act(async () => {
      await __triggerAfterNavigate('/send');
    });
    await flush();

    expect(within(rail).getByRole('link', { name: 'Send' }).getAttribute('aria-current')).toBe(
      'page',
    );
    expect(within(rail).getByRole('link', { name: 'Home' }).getAttribute('aria-current')).toBeNull();
    expect(main.scrollTop).toBe(0);
    expect(document.activeElement?.tagName).toBe('H1');
    expect(document.activeElement?.textContent).toBe('Probe heading');
  });

  it('keeps focus on the passphrase field when navigating to /lock', async () => {
    mockVault.authStatus = 'unauthenticated';
    mockVault.connected = true;
    mockVault.initialized = true;
    window.history.replaceState({}, '', '/lock');
    const { getByTestId } = render(Layout, {
      props: {
        children: childSnippet('lock-focus', '<h1>Lock</h1><input data-testid="pw" />'),
      },
    });
    await flush();

    const input = getByTestId('pw');
    input.focus();
    expect(document.activeElement).toBe(input);

    await act(async () => {
      await __triggerAfterNavigate('/lock?next=%2Fsend');
    });
    await flush();

    expect(document.activeElement).toBe(input);
    expect(document.querySelector('[data-testid="rail"]')).toBeNull();
  });
});

describe('layout shortcuts and overlays', () => {
  it('opens the command palette with Ctrl+K on shell routes and closes it with Escape', async () => {
    const { getByTestId, queryByTestId } = render(Layout, {
      props: { children: childSnippet('shortcut-route') },
    });
    await flush();
    expect(palette.open).toBe(false);

    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await flush();
    expect(palette.open).toBe(true);
    expect(getByTestId('palette-input')).toBeInTheDocument();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await flush();
    expect(palette.open).toBe(false);
    expect(queryByTestId('palette-input')).toBeNull();
  });

  it('does not open the palette with Ctrl+K on shell-less routes', async () => {
    mockVault.authStatus = 'unauthenticated';
    window.history.replaceState({}, '', '/lock');
    render(Layout, { props: { children: childSnippet('bare-route') } });
    await flush();

    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await flush();
    expect(palette.open).toBe(false);
  });

  it('mounts the global BetaWarningDialog driven by betaDialog state', async () => {
    betaDialog.open = true;
    betaDialog.network = 'bitcoin';
    const { getByTestId } = render(Layout, { props: { children: childSnippet('beta-route') } });
    await flush();
    expect(getByTestId('beta-warning-dialog')).toBeInTheDocument();
    expect(getByTestId('beta-warning-network').textContent).toContain('bitcoin');
  });

  it('subscribes to the native security-lock event and unsubscribes on unmount', async () => {
    const unlisten = vi.fn();
    mocks.installSecurityLockListener.mockResolvedValue(unlisten);
    const { unmount } = render(Layout, { props: { children: childSnippet('lock-route') } });
    await flush();

    expect(mocks.installSecurityLockListener).toHaveBeenCalledTimes(1);
    expect(unlisten).not.toHaveBeenCalled();

    unmount();
    expect(unlisten).toHaveBeenCalledTimes(1);
  });

  it('does not mount the approval poller while the vault is locked', async () => {
    mockVault.connected = true;
    mockVault.initialized = true;
    mockVault.authStatus = 'unauthenticated';
    window.history.replaceState({}, '', '/lock');
    render(Layout, { props: { children: childSnippet('locked-approval-route') } });
    await flush();
    // ApprovalHost starts the poller only when unlocked; the route guard landed on /lock.
    expect(approvalWatch.started).toBe(false);
  });
});
