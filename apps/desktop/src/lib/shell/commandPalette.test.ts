import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
  refreshBalances: vi.fn(async () => {}),
  clearCapability: vi.fn(),
  vaultState: {
    authStatus: 'password_unlocked',
    capability: null as string | null,
    error: null as string | null,
    connected: true,
    initialized: true,
  },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.vaultState,
  refreshBalances: mocks.refreshBalances,
  clearCapability: mocks.clearCapability,
}));

import CommandPalette from './CommandPalette.svelte';
import Dialog from '$lib/ui/Dialog.svelte';
import { closePalette, openPalette, palette, resetPalette } from './palette.svelte';
import { fuzzyScore, filterPaletteItems, type PaletteEntry } from './commandPalette';
import { clearToasts } from '$lib/toasts.svelte';
import { resetThemeStore, uiPrefs } from '$lib/theme.svelte';
import { resetEscapeStack } from '$lib/shortcuts';

const gotoMock = vi.mocked(goto);

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 12; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

async function openRendered() {
  openPalette();
  const utils = render(CommandPalette);
  await flush();
  return utils;
}

beforeEach(() => {
  resetPalette();
  resetThemeStore();
  clearToasts();
  resetEscapeStack();
  gotoMock.mockClear();
  mocks.refreshBalances.mockClear();
  mocks.clearCapability.mockClear();
  mocks.vaultState.authStatus = 'password_unlocked';
  mocks.vaultState.capability = null;
});

afterEach(() => {
  cleanup();
  resetPalette();
  resetThemeStore();
  clearToasts();
  resetEscapeStack();
});

describe('command palette filtering model', () => {
  const entries: PaletteEntry[] = [
    { id: 'a', label: 'Send', group: 'Navigate', keywords: 'transfer pay', run: () => {} },
    { id: 'b', label: 'Settings', group: 'Navigate', keywords: 'networks security', run: () => {} },
    { id: 'c', label: 'Refresh balances', group: 'Actions', keywords: 'reload sync', run: () => {} },
  ];

  it('scores exact, prefix, substring and ordered-subsequence matches', () => {
    expect(fuzzyScore('send', 'Send')).toBeGreaterThan(fuzzyScore('sen', 'Send') ?? 0);
    expect(fuzzyScore('send', 'Send')).not.toBeNull();
    expect(fuzzyScore('rfr', 'Refresh balances')).not.toBeNull();
    expect(fuzzyScore('zzz', 'Refresh balances')).toBeNull();
  });

  it('filters by label and keywords and returns everything for an empty query', () => {
    expect(filterPaletteItems(entries, '')).toEqual(entries);
    expect(filterPaletteItems(entries, 'transfer').map((entry) => entry.id)).toEqual(['a']);
    expect(filterPaletteItems(entries, 'sync').map((entry) => entry.id)).toEqual(['c']);
    expect(filterPaletteItems(entries, 'zzz')).toEqual([]);
  });

  it('ranks a label match above a keyword-only match', () => {
    const mixed: PaletteEntry[] = [
      { id: 'kw', label: 'Home', group: 'Navigate', keywords: 'send to address', run: () => {} },
      { id: 'label', label: 'Send', group: 'Navigate', keywords: '', run: () => {} },
    ];
    expect(filterPaletteItems(mixed, 'send').map((entry) => entry.id)).toEqual(['label', 'kw']);
  });
});

describe('CommandPalette dialog', () => {
  it('opens with focus in the search field and lists the route + action catalog', async () => {
    const { getByTestId, getAllByTestId } = await openRendered();
    const input = getByTestId('palette-input');
    expect(input).toBeInTheDocument();
    expect(document.activeElement).toBe(input);
    const options = getAllByTestId('palette-option');
    expect(options.length).toBeGreaterThanOrEqual(13);
    expect(options.some((option) => option.getAttribute('data-option-id') === 'action-lock')).toBe(
      true,
    );
    expect(getByTestId('command-palette')).toBeInTheDocument();
  });

  it('filters as the user types and runs the top match with Enter (goto)', async () => {
    const { getByTestId, getAllByTestId } = await openRendered();
    const input = getByTestId('palette-input');

    await fireEvent.input(input, { target: { value: 'tokens' } });
    await flush();
    const options = getAllByTestId('palette-option');
    expect(options.map((option) => option.getAttribute('data-option-id'))).toEqual(['nav-tokens']);

    await fireEvent.keyDown(input, { key: 'Enter' });
    await flush();

    expect(gotoMock).toHaveBeenCalledWith('/tokens');
    expect(palette.open).toBe(false);
  });

  it('moves the selection with ArrowDown/ArrowUp and runs with Enter', async () => {
    const { getByTestId, getAllByTestId } = await openRendered();
    const input = getByTestId('palette-input');

    await fireEvent.keyDown(input, { key: 'ArrowDown' });
    await flush();
    let options = getAllByTestId('palette-option');
    expect(options[1].getAttribute('aria-selected')).toBe('true');

    await fireEvent.keyDown(input, { key: 'ArrowUp' });
    await flush();
    options = getAllByTestId('palette-option');
    expect(options[0].getAttribute('aria-selected')).toBe('true');

    await fireEvent.keyDown(input, { key: 'Enter' });
    await flush();
    expect(gotoMock).toHaveBeenCalledWith('/');
  });

  it('runs the Lock vault action: clears capability and routes to /lock', async () => {
    const { getByTestId } = await openRendered();
    const input = getByTestId('palette-input');

    await fireEvent.input(input, { target: { value: 'lock' } });
    await flush();
    await fireEvent.keyDown(input, { key: 'Enter' });
    await flush();

    expect(mocks.clearCapability).toHaveBeenCalled();
    expect(mocks.vaultState.authStatus).toBe('unauthenticated');
    expect(gotoMock).toHaveBeenCalledWith('/lock');
  });

  it('runs the Toggle theme action via theme.svelte.ts', async () => {
    const { getByTestId } = await openRendered();
    const input = getByTestId('palette-input');
    expect(uiPrefs.theme).toBe('dark');

    await fireEvent.input(input, { target: { value: 'theme' } });
    await flush();
    await fireEvent.keyDown(input, { key: 'Enter' });
    await flush();

    expect(uiPrefs.theme).toBe('light');
    expect(palette.open).toBe(false);
  });

  it('runs the Refresh balances action and the Open beta gate action', async () => {
    const refresh = await openRendered();
    await fireEvent.input(refresh.getByTestId('palette-input'), { target: { value: 'refresh' } });
    await flush();
    await fireEvent.keyDown(refresh.getByTestId('palette-input'), { key: 'Enter' });
    await flush();
    expect(mocks.refreshBalances).toHaveBeenCalledTimes(1);
    cleanup();

    resetPalette();
    closePalette();
    const gate = await openRendered();
    await fireEvent.input(gate.getByTestId('palette-input'), { target: { value: 'beta' } });
    await flush();
    await fireEvent.keyDown(gate.getByTestId('palette-input'), { key: 'Enter' });
    await flush();
    expect(gotoMock).toHaveBeenCalledWith('/beta-gate');
  });

  it('shows an empty state for a query with no matches', async () => {
    const { getByTestId, queryAllByTestId } = await openRendered();
    await fireEvent.input(getByTestId('palette-input'), { target: { value: 'zzzzzz' } });
    await flush();
    expect(getByTestId('palette-empty').textContent).toContain('No matching commands');
    expect(queryAllByTestId('palette-option')).toHaveLength(0);
  });

  it('runs an entry when clicked', async () => {
    const { getByTestId } = await openRendered();
    await fireEvent.input(getByTestId('palette-input'), { target: { value: 'receive' } });
    await flush();
    const option = getByTestId('palette-option');
    await fireEvent.click(option);
    await flush();
    expect(gotoMock).toHaveBeenCalledWith('/receive');
  });

  it('closes on Escape (Dialog modal tier) and restores focus to the opener', async () => {
    const opener = document.createElement('button');
    opener.textContent = 'Open';
    document.body.appendChild(opener);
    opener.focus();
    expect(document.activeElement).toBe(opener);

    await openRendered();
    expect(palette.open).toBe(true);
    expect(document.activeElement).toBe(document.querySelector('[data-testid="palette-input"]'));

    await fireEvent.keyDown(window, { key: 'Escape' });
    await flush();

    expect(palette.open).toBe(false);
    expect(document.activeElement).toBe(opener);
    opener.remove();
  });

  it('Escape closes a dialog opened on top of the palette first (Dialog over palette)', async () => {
    const { queryByTestId, getByTestId } = await openRendered();
    expect(getByTestId('palette-input')).toBeInTheDocument();

    const top = render(Dialog, { props: { open: true, title: 'On top' } });
    await flush();
    expect(top.getByText('On top')).toBeInTheDocument();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await flush();
    expect(top.queryByText('On top')).toBeNull();
    // Palette is still open: the modal stack only closed the top dialog.
    expect(palette.open).toBe(true);
    expect(queryByTestId('palette-input')).toBeInTheDocument();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await flush();
    expect(palette.open).toBe(false);
    expect(queryByTestId('palette-input')).toBeNull();
  });
});
