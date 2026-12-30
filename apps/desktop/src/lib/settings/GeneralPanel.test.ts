import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

const mocks = vi.hoisted(() => ({
  mockVault: { connected: true },
  getFiatSettingsMock: vi.fn(),
  setFiatEnabledMock: vi.fn(),
  getFiatPricesMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  getFiatSettings: mocks.getFiatSettingsMock,
  setFiatEnabled: mocks.setFiatEnabledMock,
  getFiatPrices: mocks.getFiatPricesMock,
}));

import GeneralPanel from './GeneralPanel.svelte';
import { resetThemeStore, uiPrefs } from '$lib/theme.svelte';

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

function fiatPrices(overrides: Record<string, unknown> = {}) {
  return {
    enabled: true,
    currency: 'usd',
    fetched_at: Math.floor(Date.now() / 1000) - 120,
    source: 'CoinGecko',
    stale: false,
    prices: { btc_usd: 65000, ltc_usd: 80, eth_usd: 3200, xmr_usd: 160 },
    ...overrides,
  };
}

beforeEach(() => {
  resetThemeStore();
  mocks.mockVault.connected = true;
  mocks.getFiatSettingsMock.mockReset().mockResolvedValue({ enabled: false, currency: 'usd' });
  mocks.setFiatEnabledMock.mockReset().mockResolvedValue({ enabled: true, currency: 'usd' });
  mocks.getFiatPricesMock.mockReset().mockResolvedValue(fiatPrices());
});

afterEach(() => {
  cleanup();
  resetThemeStore();
});

describe('GeneralPanel — theme, accent and motion controls', () => {
  it('renders the three appearance controls with store defaults', async () => {
    const { getByTestId, getByRole } = render(GeneralPanel);
    await flush();
    expect(getByTestId('general-panel')).toBeInTheDocument();
    expect(getByTestId('theme-control')).toBeInTheDocument();
    expect(getByTestId('accent-control')).toBeInTheDocument();
    expect(getByTestId('motion-control')).toBeInTheDocument();
    expect(getByTestId('accent-current').textContent).toContain('Indigo');
    expect(getByRole('radio', { name: 'Dark' })).toHaveAttribute('aria-checked', 'true');
    expect(getByRole('radio', { name: 'Normal' })).toHaveAttribute('aria-checked', 'true');
  });

  it('switches to light theme, persists it and updates the html attribute', async () => {
    const { getByRole } = render(GeneralPanel);
    await flush();
    await fireEvent.click(getByRole('radio', { name: 'Light' }));
    await flush();

    expect(uiPrefs.theme).toBe('light');
    expect(document.documentElement.dataset.theme).toBe('light');
    const saved = JSON.parse(localStorage.getItem('gullbur_ui_prefs') ?? '{}');
    expect(saved.theme).toBe('light');
  });

  it('selects an accent preset, persists it and updates the html attribute', async () => {
    const { getByRole, getByTestId } = render(GeneralPanel);
    await flush();
    await fireEvent.click(getByRole('radio', { name: 'Emerald accent' }));
    await flush();

    expect(uiPrefs.accent).toBe('emerald');
    expect(document.documentElement.dataset.accent).toBe('emerald');
    expect(getByTestId('accent-current').textContent).toContain('Emerald');
    expect(getByTestId('accent-emerald')).toHaveAttribute('aria-checked', 'true');
    const saved = JSON.parse(localStorage.getItem('gullbur_ui_prefs') ?? '{}');
    expect(saved.accent).toBe('emerald');
  });

  it('selects the reduced motion preference and persists it', async () => {
    const { getByRole } = render(GeneralPanel);
    await flush();
    await fireEvent.click(getByRole('radio', { name: 'Reduced' }));
    await flush();

    expect(uiPrefs.motion).toBe('reduced');
    expect(document.documentElement.dataset.motion).toBe('reduced');
    const saved = JSON.parse(localStorage.getItem('gullbur_ui_prefs') ?? '{}');
    expect(saved.motion).toBe('reduced');
  });
});

describe('GeneralPanel — opt-in fiat price display', () => {
  it('shows the switch off by default, hides provenance and never fetches prices', async () => {
    const { getByTestId, getByRole, queryByTestId } = render(GeneralPanel);
    await flush();

    expect(getByTestId('fiat-control')).toBeInTheDocument();
    const toggle = getByRole('switch', { name: 'Show fiat prices' });
    expect(toggle).toHaveAttribute('aria-checked', 'false');
    expect(getByTestId('fiat-disabled-copy').textContent).toContain('off');
    expect(queryByTestId('fiat-provenance')).toBeNull();
    expect(queryByTestId('fiat-fetched-at')).toBeNull();
    expect(mocks.getFiatPricesMock).not.toHaveBeenCalled();
    expect(mocks.getFiatSettingsMock).toHaveBeenCalledWith();
  });

  it('toggles on, calls set_fiat_enabled and shows source + age + fetched_at', async () => {
    const { getByRole, getByTestId, queryByTestId } = render(GeneralPanel);
    await flush();

    await fireEvent.click(getByRole('switch', { name: 'Show fiat prices' }));
    await flush();

    expect(mocks.setFiatEnabledMock).toHaveBeenCalledWith(true);
    expect(mocks.getFiatPricesMock).toHaveBeenCalledWith(false);
    expect(getByRole('switch', { name: 'Show fiat prices' })).toHaveAttribute(
      'aria-checked',
      'true',
    );
    expect(getByTestId('fiat-enabled-copy').textContent).toContain('on');
    const provenance = getByTestId('fiat-provenance');
    expect(provenance.textContent).toContain('CoinGecko');
    expect(provenance.textContent).toContain('2 min ago');
    expect(queryByTestId('fiat-fetched-at')?.textContent ?? '').toContain('Fetched');
    expect(getByTestId('fiat-fetched-at').textContent).toContain('UTC');
    expect(getByTestId('fiat-available')).toBeInTheDocument();
  });

  it('shows the stale marker when the cached snapshot is stale', async () => {
    mocks.getFiatSettingsMock.mockResolvedValue({ enabled: true, currency: 'usd' });
    mocks.getFiatPricesMock.mockResolvedValue(
      fiatPrices({ fetched_at: Math.floor(Date.now() / 1000) - 600, stale: true }),
    );
    const { getByTestId, getByRole } = render(GeneralPanel);
    await flush();

    expect(getByRole('switch', { name: 'Show fiat prices' })).toHaveAttribute(
      'aria-checked',
      'true',
    );
    const provenance = getByTestId('fiat-provenance');
    expect(provenance.textContent).toContain('CoinGecko');
    expect(provenance.textContent).toContain('Stale');
    expect(provenance.textContent).toContain('10 min ago');
  });

  it('shows the no-prices copy when enabled but the cache is empty', async () => {
    mocks.getFiatSettingsMock.mockResolvedValue({ enabled: true, currency: 'usd' });
    mocks.getFiatPricesMock.mockResolvedValue({
      enabled: true,
      currency: 'usd',
      fetched_at: 0,
      source: '',
      stale: true,
      prices: {},
    });
    const { getByTestId, queryByTestId } = render(GeneralPanel);
    await flush();

    expect(getByTestId('fiat-no-prices')).toBeInTheDocument();
    expect(queryByTestId('fiat-provenance')).toBeNull();
  });

  it('surfaces a locked toggle error and keeps the switch off', async () => {
    mocks.setFiatEnabledMock.mockRejectedValue(
      Object.assign(new Error('Authentication required'), { code: -32002 }),
    );
    const { getByRole, getByTestId } = render(GeneralPanel);
    await flush();

    await fireEvent.click(getByRole('switch', { name: 'Show fiat prices' }));
    await flush();

    expect(getByTestId('fiat-error')).toBeInTheDocument();
    expect(getByRole('switch', { name: 'Show fiat prices' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
    expect(mocks.getFiatPricesMock).not.toHaveBeenCalled();
  });
});
