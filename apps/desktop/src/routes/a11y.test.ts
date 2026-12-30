import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick, createRawSnippet } from 'svelte';
import { __resetAfterNavigate } from '$app/navigation';
import { __resetPageState, __setPageState } from '$app/state';

/**
 * P3 accessibility gate — lightweight DOM assertions across every route.
 *
 * No vitest-axe / axe-core dependency: `auditDom` (src/test/a11y.ts) checks
 * single-h1, labelled form controls, named buttons/links, duplicate ids,
 * tablist/radiogroup ARIA and roving tabindex. Shell-level checks cover the
 * skip link, aria-current nav, Dialog focus trap/restore/Escape and the beta
 * warning modal.
 */

const mocks = vi.hoisted(() => ({ unused: true }));
void mocks;

vi.mock('$lib/vault.svelte', async () => {
  const { mockVault } = await import('../test/mockVault.svelte.ts');
  const noop = async () => {};
  const unavailable = async () => {
    throw new Error('not available in this test');
  };
  return {
    vault: mockVault,
    connect: async () => {
      mockVault.connected = true;
    },
    refreshBalances: noop,
    refreshNetworkBalance: noop,
    refreshAccounts: noop,
    getTransactionHistory: async () => [],
    setAccountLabel: async (accountId: string, label: string) => ({ account_id: accountId, label }),
    refreshLabels: async () => ({}),
    listLabels: async () => ({}),
    addressBookList: async () => [],
    refreshAddressBook: async () => [],
    addressBookAdd: unavailable,
    addressBookRemove: unavailable,
    tokenBalance: async () => '42000000',
    tokenMetadata: async () => ({
      name: 'USD Coin',
      symbol: 'USDC',
      decimals: 6,
      address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    }),
    clearStagedMnemonic: noop,
    generateMnemonic: async () =>
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art',
    initialize: async () => null,
    initializeFromStaged: async () => null,
    getBetaGate: async () => ({ mainnet_acknowledged: false, notice: 'Beta notice text' }),
    setBetaGate: async () => ({ mainnet_acknowledged: true, notice: 'Beta notice text' }),
    getFiatSettings: async () => ({ enabled: false, currency: 'usd' }),
    setFiatEnabled: async (enabled: boolean) => ({ enabled, currency: 'usd' }),
    getFiatPrices: async () => ({
      enabled: false,
      currency: 'usd',
      fetched_at: 0,
      source: '',
      stale: true,
      prices: {},
    }),
    exportSeed: async () => ({ mnemonic: '', seed_hex: '' }),
    ledgerStatus: async () => ({ available: false, kind: 'ledger' }),
    ledgerImportEvmAccount: unavailable,
    listPlugins: async () => ({ plugins: [], disabled_external: [] }),
    setPluginEnabled: async () => ({ effective: 'next_start' }),
    addWatchOnlyAccount: unavailable,
    createAccount: unavailable,
    createMultisig: unavailable,
    buildMultisigSpend: unavailable,
    signMultisigPsbt: unavailable,
    finalizeMultisigPsbt: unavailable,
    broadcastTransaction: unavailable,
    sendToken: unavailable,
    sendTransaction: unavailable,
    estimateFee: async () => [],
    validateAddress: async () => true,
    ethCall: async () => '0x',
    x402Pay: unavailable,
    replaceTransaction: unavailable,
    clearCapability: () => {},
    setCapability: () => {},
    installSecurityLockListener: async () => () => {},
  };
});

import { mockVault, resetMockVault } from '../test/mockVault.svelte.ts';
import { auditDom, accessibleName } from '../test/a11y';
import { resetBetaGateState, betaDialog, betaGate, BETA_NOTICE } from '$lib/beta/betaGate.svelte';
import { resetEscapeStack } from '$lib/shortcuts';
import { resetPalette } from '$lib/shell/palette.svelte';
import { inspector } from '$lib/shell/inspector.svelte';
import { clearToasts } from '$lib/toasts.svelte';
import { CAPABILITIES_SEEN_KEY } from '$lib/onboarding/onboardingModel';
import { resetTokenStore } from '$lib/tokens/tokenStore.svelte';
import { resetThemeStore } from '$lib/theme.svelte';

import Layout from './+layout.svelte';
import HomePage from './+page.svelte';
import LockPage from './lock/+page.svelte';
import OnboardingPage from './onboarding/+page.svelte';
import SendPage from './send/+page.svelte';
import ReceivePage from './receive/+page.svelte';
import ActivityPage from './activity/+page.svelte';
import TokensPage from './tokens/+page.svelte';
import MultisigPage from './multisig/+page.svelte';
import SettingsPage from './settings/+page.svelte';
import ToolsPage from './tools/+page.svelte';
import CapabilitiesPage from './capabilities/+page.svelte';
import BetaGatePage from './beta-gate/+page.svelte';
import ErrorPage from './+error.svelte';
import Dialog from '$lib/ui/Dialog.svelte';
import BetaWarningDialog from '$lib/beta/BetaWarningDialog.svelte';

// Account detail reads ?id= at module evaluation, so set the URL before import.
window.history.replaceState({}, '', '/account?id=ethereum-0');
const { default: AccountPage } = await import('./account/+page.svelte');
window.history.replaceState({}, '', '/');

const NETWORKS = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true, is_testnet: true },
  { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: false },
  { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', unit: 'LTC', decimals: 8, active: true, is_testnet: true },
  { id: 'monero', name: 'Monero', symbol: 'XMR', unit: 'XMR', decimals: 12, active: true, is_testnet: true },
];

const ACCOUNTS = [
  {
    id: 'bitcoin-0',
    network: 'bitcoin',
    address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
    index: 0,
    path: "m/84'/0'/0'/0/0",
    label: null,
    balance: { confirmed: '0.345', unconfirmed: '0', unit: 'BTC' },
  },
  {
    id: 'ethereum-0',
    network: 'ethereum',
    address: '0x1111111111111111111111111111111111111111',
    index: 0,
    path: "m/44'/60'/0'/0/0",
    label: null,
    balance: { confirmed: '1.25', unconfirmed: '0', unit: 'ETH' },
  },
  {
    id: 'litecoin-0',
    network: 'litecoin',
    address: 'ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p',
    index: 0,
    balance: { confirmed: '42.1', unconfirmed: '0', unit: 'LTC' },
  },
  {
    id: 'monero-0',
    network: 'monero',
    address: '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A',
    index: 0,
    balance: { confirmed: '8.52', unconfirmed: '0', unit: 'XMR' },
  },
];

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 12; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

async function expectAudit(root: HTMLElement): Promise<void> {
  const issues = auditDom(root);
  if (issues.length > 0) console.error('a11y issues:', issues);
  expect(issues).toEqual([]);
}

async function renderPage(component: Parameters<typeof render>[0], url = '/'): Promise<HTMLElement> {
  window.history.replaceState({}, '', url);
  const utils = render(component);
  await flush();
  return utils.container;
}

function childSnippet(markup: string) {
  return createRawSnippet(() => ({ render: () => markup }));
}

function resetShellState(): void {
  resetEscapeStack();
  resetPalette();
  inspector.open = false;
  inspector.fact = null;
  clearToasts();
}

beforeEach(() => {
  resetMockVault();
  resetBetaGateState();
  resetShellState();
  resetTokenStore();
  resetThemeStore();
  __resetAfterNavigate();
  __resetPageState();
  localStorage.clear();
  localStorage.setItem(CAPABILITIES_SEEN_KEY, '1');
  window.history.replaceState({}, '', '/');
  document.documentElement.removeAttribute('data-motion');
  document.documentElement.removeAttribute('data-theme');
  document.documentElement.removeAttribute('data-accent');

  mockVault.connected = true;
  mockVault.initialized = true;
  mockVault.authStatus = 'biometric_unlocked';
  mockVault.networks = NETWORKS;
  mockVault.accounts = ACCOUNTS;
  mockVault.testnetOnly = true;
  mockVault.error = null;
  mockVault.torEnabled = false;
  mockVault.selectedNetwork = 'bitcoin';
});

afterEach(() => {
  cleanup();
  resetBetaGateState();
  resetShellState();
  resetTokenStore();
  resetThemeStore();
  __resetAfterNavigate();
  __resetPageState();
  window.history.replaceState({}, '', '/');
  localStorage.clear();
  document.body.innerHTML = '';
});

describe('shell accessibility — skip link, aria-current, dialog primitive', () => {
  it('exposes a working skip-to-content link and aria-current on the active nav item', async () => {
    window.history.replaceState({}, '', '/send');
    const { container, getByTestId } = render(Layout, {
      props: { children: childSnippet('<div><h1>Send</h1><p>route content</p></div>') },
    });
    await flush();

    const skip = within(container).getByRole('link', { name: 'Skip to content' });
    expect(skip).toHaveAttribute('href', '#main-content');
    const main = getByTestId('shell-content');
    expect(main.id).toBe('main-content');
    expect(main).toHaveAttribute('tabindex', '-1');

    skip.focus();
    await fireEvent.click(skip);
    expect(document.activeElement).toBe(main);

    const rail = getByTestId('rail');
    expect(within(rail).getByRole('link', { name: 'Send' })).toHaveAttribute('aria-current', 'page');
    expect(within(rail).getByRole('link', { name: 'Home' })).not.toHaveAttribute('aria-current');
    await expectAudit(container);
  });

  it('keeps the skip link on full-bleed shell-less routes', async () => {
    mockVault.authStatus = 'unauthenticated';
    window.history.replaceState({}, '', '/lock');
    const { container, getByTestId } = render(Layout, {
      props: { children: childSnippet('<h1>Unlock Gullbúr</h1>') },
    });
    await flush();

    expect(within(container).getByRole('link', { name: 'Skip to content' })).toHaveAttribute(
      'href',
      '#main-content',
    );
    expect(getByTestId('shell-content').id).toBe('main-content');
    expect(container.querySelectorAll('h1')).toHaveLength(1);
    await expectAudit(container);
  });

  it('traps Tab in Dialog, closes on Escape and restores focus to the opener', async () => {
    const opener = document.createElement('button');
    opener.textContent = 'Open dialog';
    document.body.appendChild(opener);
    opener.focus();
    const onclose = vi.fn();

    const raw = (markup: string) => createRawSnippet(() => ({ render: () => markup }));
    const { getByRole, queryByRole } = render(Dialog, {
      props: {
        open: true,
        title: 'Confirm action',
        description: 'Review before continuing',
        onclose,
        footer: raw(
          '<div><button type="button">Cancel</button><button type="button">Sign</button></div>',
        ),
      },
    });
    await flush();

    const dialog = getByRole('dialog');
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    expect(dialog.getAttribute('aria-labelledby')).toBeTruthy();
    expect(document.getElementById(dialog.getAttribute('aria-labelledby')!)?.textContent).toBe(
      'Confirm action',
    );
    expect(dialog.contains(document.activeElement)).toBe(true);

    const sign = within(dialog).getByRole('button', { name: 'Sign' });
    const close = within(dialog).getByRole('button', { name: 'Close dialog' });
    sign.focus();
    await fireEvent.keyDown(sign, { key: 'Tab' });
    expect(document.activeElement).toBe(close);
    close.focus();
    await fireEvent.keyDown(close, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(sign);

    await fireEvent.keyDown(dialog, { key: 'Escape' });
    await flush();
    expect(onclose).toHaveBeenCalledTimes(1);
    expect(queryByRole('dialog')).toBeNull();
    expect(document.activeElement).toBe(opener);
    opener.remove();
  });

  it('renders the beta warning on the shared Dialog with focus trap and Escape cancel', async () => {
    betaGate.loaded = true;
    betaGate.notice = BETA_NOTICE;
    const opener = document.createElement('button');
    opener.textContent = 'Start mainnet action';
    document.body.appendChild(opener);
    opener.focus();

    betaDialog.open = true;
    betaDialog.network = 'bitcoin';
    const { getByRole, getByTestId, queryByRole } = render(BetaWarningDialog);
    await flush();

    const dialog = getByRole('dialog');
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    expect(dialog.contains(getByTestId('beta-warning-dialog'))).toBe(true);
    expect(dialog.contains(document.activeElement)).toBe(true);
    expect(getByRole('checkbox', { name: 'Do not warn me again' })).toBeInTheDocument();

    await fireEvent.keyDown(dialog, { key: 'Escape' });
    await flush();
    expect(betaDialog.open).toBe(false);
    expect(queryByRole('dialog')).toBeNull();
    expect(document.activeElement).toBe(opener);
    opener.remove();
  });
});

describe('route accessibility — single h1, labelled controls, named buttons', () => {
  it('/ (Home) passes the audit', async () => {
    await expectAudit(await renderPage(HomePage, '/'));
  });

  it('/lock passes the audit', async () => {
    mockVault.authStatus = 'unauthenticated';
    await expectAudit(await renderPage(LockPage, '/lock'));
  });

  it('/onboarding welcome passes the audit', async () => {
    await expectAudit(await renderPage(OnboardingPage, '/onboarding'));
  });

  it('/send asset step passes the audit', async () => {
    await expectAudit(await renderPage(SendPage, '/send'));
  });

  it('/receive passes the audit and exposes pressed chain buttons in a named group', async () => {
    const container = await renderPage(ReceivePage, '/receive?chain=btc');
    await expectAudit(container);
    const group = within(container).getByRole('group', { name: 'Chain' });
    const pressed = within(group).getAllByRole('button').filter((b) => b.getAttribute('aria-pressed') === 'true');
    expect(pressed).toHaveLength(1);
  });

  it('/activity passes the audit', async () => {
    await expectAudit(await renderPage(ActivityPage, '/activity'));
  });

  it('/tokens passes the audit', async () => {
    await expectAudit(await renderPage(TokensPage, '/tokens'));
  });

  it('/multisig passes the audit with an accessible radiogroup and labelled region', async () => {
    const container = await renderPage(MultisigPage, '/multisig');
    await expectAudit(container);
    const group = within(container).getByRole('radiogroup', { name: 'Multisig sections' });
    expect(group).toBeInTheDocument();
    const panel = within(container).getByRole('region', { name: 'Create multisig' });
    expect(panel).toBeInTheDocument();
  });

  it.each([
    ['general'],
    ['networks'],
    ['security'],
    ['hardware'],
    ['plugins'],
    ['agent'],
    ['addressbook'],
    ['diagnostics'],
  ])('/settings#%s passes the audit', async (panel) => {
    mockVault.torEnabled = false;
    await expectAudit(await renderPage(SettingsPage, `/settings#${panel}`));
  });

  it.each([['x402'], ['contract'], ['rbf']])('/tools#%s passes the audit', async (tab) => {
    await expectAudit(await renderPage(ToolsPage, `/tools#${tab}`));
  });

  it('/capabilities passes the audit', async () => {
    await expectAudit(await renderPage(CapabilitiesPage, '/capabilities'));
  });

  it('/beta-gate passes the audit', async () => {
    await expectAudit(await renderPage(BetaGatePage, '/beta-gate'));
  });

  it('/account passes the audit for a resolved account', async () => {
    const container = await renderPage(AccountPage, '/account?id=ethereum-0');
    expect(container.querySelector('h1')?.textContent).toBe('Account #0');
    await expectAudit(container);
  });

  it('/account loading state still announces a page heading', async () => {
    mockVault.connected = false;
    mockVault.accounts = [];
    const container = await renderPage(AccountPage, '/account?id=ethereum-0');
    expect(container.querySelectorAll('h1')).toHaveLength(1);
    expect(container.querySelector('h1')?.textContent).toBe('Account');
  });

  it('/+error passes the audit', async () => {
    __setPageState({ status: 404, error: null, url: '/missing' });
    await expectAudit(await renderPage(ErrorPage, '/missing'));
  });
});

describe('keyboard operability — tabs and radiogroups', () => {
  it('Segmented radiogroup supports roving arrows and updates the panel', async () => {
    const { getAllByRole, getByTestId } = render(MultisigPage);
    await flush();
    const radios = getAllByRole('radio');
    expect(radios).toHaveLength(5);
    radios[0].focus();
    await fireEvent.keyDown(radios[0], { key: 'ArrowRight' });
    await tick();
    expect(radios[1]).toHaveAttribute('aria-checked', 'true');
    expect(radios[1]).toHaveAttribute('tabindex', '0');
    expect(radios[0]).toHaveAttribute('tabindex', '-1');
    expect(getByTestId('multisig-panel-accounts')).toBeInTheDocument();

    await fireEvent.keyDown(radios[1], { key: 'End' });
    await tick();
    expect(radios[4]).toHaveAttribute('aria-checked', 'true');
    expect(getByTestId('multisig-panel-finalize')).toBeInTheDocument();
    await expectAudit(document.body);
  });

  it('Tools tablist supports ArrowRight / Home and keeps one tab stop', async () => {
    window.history.replaceState({}, '', '/tools');
    const { getAllByRole, getByTestId } = render(ToolsPage);
    await flush();
    const tabs = getAllByRole('tab');
    expect(tabs).toHaveLength(3);
    tabs[0].focus();
    await fireEvent.keyDown(tabs[0], { key: 'ArrowRight' });
    await tick();
    expect(getByTestId('tools-panel-contract')).toBeInTheDocument();
    expect(document.activeElement).toBe(tabs[1]);
    expect(tabs[1]).toHaveAttribute('aria-selected', 'true');
    expect(tabs.filter((tab) => tab.getAttribute('tabindex') === '0')).toHaveLength(1);

    await fireEvent.keyDown(tabs[1], { key: 'Home' });
    await tick();
    expect(getByTestId('tools-panel-x402')).toBeInTheDocument();
    await expectAudit(document.body);
  });

  it('Account tablist supports ArrowRight and renders the linked tabpanel', async () => {
    window.history.replaceState({}, '', '/account?id=ethereum-0');
    const { getByRole } = render(AccountPage);
    await flush();
    const overview = getByRole('tab', { name: 'Overview' });
    overview.focus();
    await fireEvent.keyDown(overview, { key: 'ArrowRight' });
    await tick();
    const tokens = getByRole('tab', { name: 'Tokens' });
    expect(tokens).toHaveAttribute('aria-selected', 'true');
    expect(getByRole('tabpanel')).toHaveAttribute('aria-labelledby', tokens.id);
    await expectAudit(document.body);
  });
});

describe('accessible name helper', () => {
  it('resolves label[for], wrapping labels, aria-label and button text', () => {
    const input = document.createElement('input');
    input.id = 'x';
    const label = document.createElement('label');
    label.setAttribute('for', 'x');
    label.textContent = 'Amount';
    const aria = document.createElement('button');
    aria.setAttribute('aria-label', 'Close dialog');
    const text = document.createElement('a');
    text.setAttribute('href', '/send');
    text.textContent = 'Send';
    const wrap = document.createElement('label');
    wrap.textContent = 'Wrapped';
    const wrapped = document.createElement('input');
    wrap.appendChild(wrapped);
    document.body.append(label, input, aria, text, wrap);
    expect(accessibleName(input)).toBe('Amount');
    expect(accessibleName(aria)).toBe('Close dialog');
    expect(accessibleName(text)).toBe('Send');
    expect(accessibleName(wrapped)).toBe('Wrapped');
  });
});
