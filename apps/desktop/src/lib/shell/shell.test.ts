import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, fireEvent, cleanup, within, act } from '@testing-library/svelte';
import { tick, createRawSnippet } from 'svelte';
import { goto } from '$app/navigation';

import AppShell from './AppShell.svelte';
import {
  layoutModeForWidth,
  RAIL_WIDTH_DESKTOP,
  RAIL_WIDTH_COMPACT,
  INSPECTOR_PANEL_WIDTH,
  INSPECTOR_DRAWER_WIDTH,
  TAB_BAR_HEIGHT,
} from './layout';
import { defaultTrustSnapshot } from './snapshot';
import { vault } from '$lib/vault.svelte';
import { resetBetaGateState } from '../beta/betaGate.svelte';
import { approvalWatch, claim } from '../approval/approvalWatch.svelte';
import { resetEscapeStack } from '../shortcuts';
import { palette, resetPalette } from './palette.svelte';

afterEach(cleanup);

const gotoMock = vi.mocked(goto);

const RAIL_LABELS = [
  'Home',
  'Activity',
  'Send',
  'Receive',
  'Tokens',
  'Multisig',
  'Tools',
  'Capabilities',
  'Settings',
];
const RAIL_HREFS = [
  '/',
  '/activity',
  '/send',
  '/receive',
  '/tokens',
  '/multisig',
  '/tools',
  '/capabilities',
  '/settings',
];

function childSnippet(marker: string, body = '') {
  return createRawSnippet(() => ({
    render: () => `<div data-testid="${marker}">${body || marker}</div>`,
  }));
}

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 8; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  resetBetaGateState();
  resetPalette();
  resetEscapeStack();
  approvalWatch.reset();
  gotoMock.mockClear();
  delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  vault.connected = true;
  vault.initialized = true;
  vault.authStatus = 'password_unlocked';
  vault.capability = null;
  vault.error = null;
  vault.networks = [
    {
      id: 'bitcoin',
      name: 'Bitcoin',
      symbol: 'BTC',
      decimals: 8,
      is_testnet: false,
    },
    {
      id: 'bitcoin-testnet',
      name: 'Bitcoin Testnet',
      symbol: 'tBTC',
      decimals: 8,
      is_testnet: true,
    },
  ];
  vault.selectedNetwork = 'bitcoin';
  vault.testnetOnly = true;
});

afterEach(() => {
  approvalWatch.reset();
  resetPalette();
  resetEscapeStack();
  resetBetaGateState();
  vault.testnetOnly = true;
  vault.connected = false;
});

describe('layoutModeForWidth', () => {
  it.each([
    [1440, 'desktop'],
    [1200, 'desktop'],
    [1199, 'compact'],
    [1024, 'compact'],
    [960, 'compact'],
    [959, 'tablet'],
    [600, 'tablet'],
    [599, 'phone'],
    [390, 'phone'],
  ] as const)('%i -> %s', (width, mode) => {
    expect(layoutModeForWidth(width)).toBe(mode);
  });
});

describe('AppShell v2 at 1440 (desktop)', () => {
  it('renders the 232px rail with all nine destinations and the lock button', () => {
    const { getByTestId, queryByTestId } = render(AppShell, { props: { viewportWidth: 1440 } });

    expect(RAIL_WIDTH_DESKTOP).toBe(232);
    const shell = getByTestId('app-shell');
    expect(shell.getAttribute('data-mode')).toBe('desktop');

    const rail = getByTestId('rail');
    expect(rail.classList.contains('rail-desktop')).toBe(true);
    expect(rail.getAttribute('data-rail-width')).toBe('232');
    expect(shell.getAttribute('style') ?? '').toContain('--rail-width: 232px');

    for (const label of RAIL_LABELS) {
      expect(within(rail).getByText(label)).toBeInTheDocument();
    }
    const links = within(rail).getAllByRole('link');
    expect(links.map((link) => link.getAttribute('href'))).toEqual(RAIL_HREFS);

    expect(within(rail).getByTestId('lock-button')).toBeInTheDocument();
    expect(queryByTestId('trust-region')).toBeNull();
  });

  it('renders the topbar with a live Trust pill derived from matrix + connection state', async () => {
    const connected = render(AppShell, { props: { viewportWidth: 1440 } });
    const pill = connected.getByTestId('trust-pill');
    expect(pill.textContent).toContain('24/24 Verified');
    expect(pill.getAttribute('data-state')).toBe('verified');
    expect(pill.getAttribute('href')).toBe('/capabilities');
    connected.unmount();

    vault.connected = false;
    const offline = render(AppShell, { props: { viewportWidth: 1440 } });
    const offlinePill = offline.getByTestId('trust-pill');
    expect(offlinePill.textContent).toContain('Not verified');
    expect(offlinePill.getAttribute('data-state')).toBe('unverified');
    await flush();
  });

  it('reflects testnet_only and beta-gate state in the network badge', async () => {
    const { getByTestId } = render(AppShell, { props: { viewportWidth: 1440 } });
    let badge = getByTestId('network-badge');
    expect(badge.textContent).toContain('Testnet Only');
    expect(badge.getAttribute('data-state')).toBe('testnet-only');
    expect(badge.getAttribute('href')).toBe('/settings#networks');

    await act(async () => {
      vault.testnetOnly = false;
    });
    await tick();
    badge = getByTestId('network-badge');
    expect(badge.textContent).toContain('Mainnet Locked');
    expect(badge.getAttribute('data-state')).toBe('mainnet-locked');

    await act(async () => {
      vault.selectedNetwork = 'bitcoin-testnet';
    });
    await tick();
    badge = getByTestId('network-badge');
    expect(badge.textContent).toContain('Testnet');
    expect(badge.getAttribute('data-state')).toBe('testnet');
  });

  it('shows Mainnet Enabled once the beta gate is acknowledged on a mainnet network', async () => {
    vault.testnetOnly = false;
    const mod = await import('../beta/betaGate.svelte');
    mod.betaGate.mainnet_acknowledged = true;
    const { getByTestId } = render(AppShell, { props: { viewportWidth: 1440 } });
    const badge = getByTestId('network-badge');
    expect(badge.textContent).toContain('Mainnet Enabled');
    expect(badge.getAttribute('data-state')).toBe('mainnet-enabled');
  });

  it('connection dot reflects vault.connected', async () => {
    const { getByTestId } = render(AppShell, { props: { viewportWidth: 1440 } });
    let dot = getByTestId('connection-dot');
    expect(dot.getAttribute('data-state')).toBe('online');
    expect(dot.getAttribute('aria-label')).toBe('Connected to vault');

    await act(async () => {
      vault.connected = false;
    });
    await tick();
    dot = getByTestId('connection-dot');
    expect(dot.getAttribute('data-state')).toBe('offline');
    expect(dot.getAttribute('aria-label')).toBe('Not connected to vault');
  });

  it('shows the pending approval badge from the shared approval watch state and hides claimed ids', async () => {
    approvalWatch.pending.push({
      id: 'approval-1',
      origin: 'mcp://agent',
      method: 'vault.sign_transaction',
      digest: 'a'.repeat(64),
      description: 'Sign',
      summary: {},
      created_at: Math.floor(Date.now() / 1000),
    });
    const { getByTestId, queryByTestId } = render(AppShell, { props: { viewportWidth: 1440 } });
    const badge = getByTestId('approval-badge');
    expect(badge.textContent).toContain('1 pending');
    expect(badge.getAttribute('aria-label')).toBe('1 pending approval');

    await act(async () => {
      claim('approval-1');
    });
    await tick();
    expect(queryByTestId('approval-badge')).toBeNull();
  });

  it('palette trigger button opens the command palette state', async () => {
    const { getByTestId } = render(AppShell, { props: { viewportWidth: 1440 } });
    expect(palette.open).toBe(false);
    await fireEvent.click(getByTestId('palette-trigger'));
    expect(palette.open).toBe(true);
  });

  it('marks the active route with aria-current="page"', async () => {
    const { getByTestId } = render(AppShell, { props: { viewportWidth: 1440, active: '/send' } });
    const rail = getByTestId('rail');
    const send = within(rail).getByRole('link', { name: 'Send' });
    expect(send.getAttribute('aria-current')).toBe('page');
    expect(send.classList.contains('active')).toBe(true);
    expect(within(rail).getByRole('link', { name: 'Home' }).getAttribute('aria-current')).toBeNull();
    expect(within(rail).getByRole('link', { name: 'Capabilities' }).getAttribute('aria-current')).toBeNull();
  });

  it('provides a skip link and a focusable main landmark', () => {
    const { getByTestId, getByText } = render(AppShell, { props: { viewportWidth: 1440 } });
    const skip = getByText('Skip to content');
    expect(skip.getAttribute('href')).toBe('#main-content');
    const main = getByTestId('shell-content');
    expect(main.id).toBe('main-content');
    expect(main.getAttribute('tabindex')).toBe('-1');
  });

  it('Lock button clears the capability and routes to /lock', async () => {
    vault.capability = 'cap-token';
    const { getByTestId } = render(AppShell, { props: { viewportWidth: 1440 } });
    await fireEvent.click(getByTestId('lock-button'));
    await flush();
    expect(gotoMock).toHaveBeenCalledWith('/lock');
    expect(vault.capability).toBeNull();
    expect(vault.authStatus).toBe('unauthenticated');
  });

  it('renders the 360px push inspector only when open and closes it with Escape', async () => {
    const closed = render(AppShell, { props: { viewportWidth: 1440, inspectorOpen: false } });
    expect(closed.queryByTestId('inspector-panel')).toBeNull();
    closed.unmount();

    expect(INSPECTOR_PANEL_WIDTH).toBe(360);
    const open = render(AppShell, {
      props: {
        viewportWidth: 1440,
        inspectorOpen: true,
        selectedFact: defaultTrustSnapshot[0].fact,
      },
    });
    await flush();
    const panel = open.getByTestId('inspector-panel');
    expect(panel.classList.contains('inspector-push')).toBe(true);
    expect(panel.getAttribute('data-inspector-kind')).toBe('push');
    expect(panel.getAttribute('data-inspector-width')).toBe('360');
    expect(panel.querySelector('[aria-label="Trust evidence"]')).not.toBeNull();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await flush();
    expect(open.queryByTestId('inspector-panel')).toBeNull();
  });
});

describe('AppShell v2 at 1024 (compact)', () => {
  it('renders the 72px icon-only rail and the 400px drawer over a scrim when open', async () => {
    expect(RAIL_WIDTH_COMPACT).toBe(72);
    expect(INSPECTOR_DRAWER_WIDTH).toBe(400);

    const { getByTestId, queryByTestId } = render(AppShell, {
      props: {
        viewportWidth: 1024,
        inspectorOpen: true,
        selectedFact: defaultTrustSnapshot[0].fact,
      },
    });
    await flush();
    expect(getByTestId('app-shell').getAttribute('data-mode')).toBe('compact');

    const rail = getByTestId('rail');
    expect(rail.classList.contains('rail-compact')).toBe(true);
    expect(rail.getAttribute('data-rail-width')).toBe('72');
    expect(getByTestId('app-shell').getAttribute('style') ?? '').toContain('--rail-width: 72px');
    expect(within(rail).queryByText('Home')).toBeNull();
    for (const label of RAIL_LABELS) {
      expect(within(rail).getByRole('link', { name: label })).toBeInTheDocument();
    }

    expect(queryByTestId('inspector-panel')).toBeNull();
    const drawer = getByTestId('inspector-drawer');
    expect(drawer.classList.contains('inspector-drawer')).toBe(true);
    expect(drawer.getAttribute('data-inspector-kind')).toBe('drawer');
    expect(drawer.getAttribute('data-inspector-width')).toBe('400');
    expect(getByTestId('drawer-scrim')).toBeInTheDocument();
  });

  it('renders no drawer when the inspector is closed', () => {
    const { queryByTestId } = render(AppShell, {
      props: { viewportWidth: 1024, inspectorOpen: false },
    });
    expect(queryByTestId('inspector-drawer')).toBeNull();
    expect(queryByTestId('drawer-scrim')).toBeNull();
  });

  it('keeps the 72px rail and the 400px drawer on tablet (600-959)', async () => {
    const { getByTestId, queryByTestId } = render(AppShell, {
      props: { viewportWidth: 768, inspectorOpen: true },
    });
    await flush();
    expect(getByTestId('app-shell').getAttribute('data-mode')).toBe('tablet');
    expect(getByTestId('rail').getAttribute('data-rail-width')).toBe('72');
    expect(queryByTestId('inspector-panel')).toBeNull();
    expect(getByTestId('inspector-drawer').getAttribute('data-inspector-width')).toBe('400');
  });
});

describe('AppShell v2 at 390 (phone)', () => {
  it('renders the 64px bottom tab bar with four destinations and no rail', () => {
    expect(TAB_BAR_HEIGHT).toBe(64);
    const { getByTestId, queryByTestId } = render(AppShell, {
      props: { viewportWidth: 390, active: '/send' },
    });

    expect(getByTestId('app-shell').getAttribute('data-mode')).toBe('phone');
    expect(queryByTestId('rail')).toBeNull();

    const bar = getByTestId('tab-bar');
    expect(bar.getAttribute('data-tab-bar-height')).toBe('64');
    const tabs = within(bar).getAllByRole('link');
    expect(tabs).toHaveLength(4);
    expect(tabs.map((tab) => tab.textContent?.trim())).toEqual(['Home', 'Send', 'Receive', 'Trust']);
    expect(tabs.map((tab) => tab.getAttribute('href'))).toEqual([
      '/',
      '/send',
      '/receive',
      '/capabilities',
    ]);
    expect(tabs[1].getAttribute('aria-current')).toBe('page');
    expect(tabs[0].getAttribute('aria-current')).toBeNull();
  });

  it('renders the open inspector as a bottom sheet, not a push panel or drawer', async () => {
    const { getByTestId, queryByTestId } = render(AppShell, {
      props: {
        viewportWidth: 390,
        inspectorOpen: true,
        selectedFact: defaultTrustSnapshot[0].fact,
      },
    });
    await flush();
    expect(getByTestId('inspector-sheet')).toBeInTheDocument();
    expect(queryByTestId('inspector-panel')).toBeNull();
    expect(queryByTestId('inspector-drawer')).toBeNull();

    const sheet = document.querySelector('dialog.sheet');
    expect(sheet).not.toBeNull();
    expect(sheet?.hasAttribute('open')).toBe(true);
    expect(sheet?.querySelector('[aria-label="Trust evidence"]')).not.toBeNull();
  });
});

describe('AppShell shell-less mode', () => {
  it.each(['/lock', '/onboarding', '/beta-gate'])(
    'renders no rail or topbar for %s while keeping children and the main landmark',
    (route) => {
      const { getByTestId, queryByTestId, container } = render(AppShell, {
        props: { viewportWidth: 1440, shellLess: true, active: route },
      });
      void container;
      expect(getByTestId('app-shell').getAttribute('data-shellless')).toBe('true');
      expect(queryByTestId('rail')).toBeNull();
      expect(queryByTestId('topbar')).toBeNull();
      expect(queryByTestId('tab-bar')).toBeNull();
      expect(getByTestId('shell-content')).toBeInTheDocument();
    },
  );

  it('keeps route children rendered through the shell at every viewport width', () => {
    for (const [width, marker] of [
      [1440, 'child-desktop'],
      [1024, 'child-compact'],
      [390, 'child-phone'],
    ] as const) {
      const { getByTestId, unmount } = render(AppShell, {
        props: { viewportWidth: width, children: childSnippet(marker) },
      });
      expect(getByTestId(marker)).toBeInTheDocument();
      unmount();
    }
  });
});
