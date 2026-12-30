import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import type { PluginInfo } from '$lib/types';

const mocks = vi.hoisted(() => ({
  listPluginsMock: vi.fn(),
  setPluginEnabledMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  listPlugins: mocks.listPluginsMock,
  setPluginEnabled: mocks.setPluginEnabledMock,
}));

import PluginPanel from './PluginPanel.svelte';
import {
  EXTERNAL_EMPTY_TEXT,
  PLUGIN_TOGGLE_NOTICE,
} from './pluginModel';

const BUILTIN: PluginInfo = {
  id: 'btc',
  name: 'Bitcoin',
  plugin_version: '1.0.0-beta.1',
  fpi_version: '1.0',
  external: false,
  signature: null,
  capabilities: ['balance', 'fee_estimate'],
  builds_transactions: true,
  networks: ['bitcoin', 'bitcoin-testnet'],
};

const VERIFIED_EXT: PluginInfo = {
  id: 'custom-evm',
  name: 'Custom EVM',
  plugin_version: '0.4.0',
  fpi_version: '1.0',
  external: true,
  signature: 'verified',
  capabilities: ['balance', { name: 'token' }],
  builds_transactions: false,
  networks: ['ethereum'],
};

const UNVERIFIED_EXT: PluginInfo = {
  id: 'rogue',
  name: 'Rogue Plugin',
  plugin_version: '0.1.0',
  fpi_version: '1.0',
  external: true,
  signature: 'unverified',
  capabilities: ['balance'],
  builds_transactions: false,
  networks: ['sepolia'],
};

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  mocks.listPluginsMock.mockReset();
  mocks.listPluginsMock.mockResolvedValue({
    plugins: [BUILTIN, VERIFIED_EXT, UNVERIFIED_EXT],
    disabled_external: [],
  });
  mocks.setPluginEnabledMock.mockReset();
  mocks.setPluginEnabledMock.mockImplementation(async (id: string, enabled: boolean) => ({
    id,
    enabled,
    effective: 'next_start',
  }));
});

afterEach(() => {
  cleanup();
});

describe('PluginPanel — list, badges and states', () => {
  it('shows loading, then splits built-in and external plugins with metadata badges', async () => {
    const { getByTestId, queryByTestId } = render(PluginPanel);
    expect(getByTestId('plugins-loading')).toBeInTheDocument();

    await flush();
    expect(queryByTestId('plugins-loading')).toBeNull();

    const builtin = getByTestId('plugin-row-btc');
    expect(builtin.textContent).toContain('Bitcoin');
    expect(builtin.textContent).toContain('Built-in');
    expect(builtin.textContent).toContain('v1.0.0-beta.1 · FPI 1.0');
    expect(builtin.textContent).toContain('2 networks');
    expect(builtin.textContent).toContain('Builds transactions: Yes');
    expect(builtin.textContent).toContain('balance');
    expect(builtin.textContent).toContain('Always enabled');

    const verified = getByTestId('plugin-row-custom-evm');
    expect(verified.textContent).toContain('External');
    expect(verified.textContent).toContain('Verified');
    expect(verified.textContent).toContain('v0.4.0 · FPI 1.0');
    expect(verified.textContent).toContain('1 network');
    expect(verified.textContent).toContain('Builds transactions: No');
    expect(verified.textContent).toContain('"token"');

    const unverified = getByTestId('plugin-row-rogue');
    expect(unverified.textContent).toContain('Unverified');
    expect(getByTestId('plugin-state-btc').textContent).toBe('Always enabled');
  });

  it('shows an empty state explaining ~/.gullbur/plugins when no external plugins exist', async () => {
    mocks.listPluginsMock.mockResolvedValue({ plugins: [BUILTIN], disabled_external: [] });
    const { getByTestId } = render(PluginPanel);
    await flush();

    expect(getByTestId('plugins-external-empty').textContent).toContain('No external plugins');
    expect(getByTestId('plugins-external-empty').textContent).toContain(EXTERNAL_EMPTY_TEXT);
    expect(getByTestId('plugin-row-btc')).toBeInTheDocument();
  });

  it('surfaces a load error and retries via the Retry button', async () => {
    mocks.listPluginsMock.mockRejectedValueOnce(new Error('boom'));
    const { getByTestId, getByRole, queryByTestId } = render(PluginPanel);
    await flush();

    expect(getByTestId('plugins-error').textContent).toContain('Boom');
    await fireEvent.click(getByRole('button', { name: 'Retry' }));
    await flush();

    expect(mocks.listPluginsMock).toHaveBeenCalledTimes(2);
    expect(queryByTestId('plugins-error')).toBeNull();
    expect(getByTestId('plugin-row-btc')).toBeInTheDocument();
  });
});

describe('PluginPanel — enable/disable toggle and next-start notice', () => {
  it('disables an external plugin, persists via set_plugin_enabled and shows the restart notice', async () => {
    const { getByRole, getByTestId } = render(PluginPanel);
    await flush();

    const sw = getByRole('switch', { name: 'Enable Custom EVM' });
    expect(sw).toHaveAttribute('aria-checked', 'true');

    await fireEvent.click(sw);
    await flush();

    expect(mocks.setPluginEnabledMock).toHaveBeenCalledWith('custom-evm', false);
    expect(getByRole('switch', { name: 'Enable Custom EVM' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
    expect(getByTestId('plugin-state-custom-evm').textContent).toBe('Disabled');
    expect(getByTestId('plugin-toggle-notice').textContent).toContain(PLUGIN_TOGGLE_NOTICE);
    expect(getByTestId('plugin-toggle-notice').textContent).toContain('next_start');
  });

  it('enables a plugin that was disabled in disabled_external', async () => {
    mocks.listPluginsMock.mockResolvedValue({
      plugins: [BUILTIN, UNVERIFIED_EXT],
      disabled_external: ['rogue'],
    });
    const { getByRole, getByTestId } = render(PluginPanel);
    await flush();

    const sw = getByRole('switch', { name: 'Enable Rogue Plugin' });
    expect(sw).toHaveAttribute('aria-checked', 'false');

    await fireEvent.click(sw);
    await flush();

    expect(mocks.setPluginEnabledMock).toHaveBeenCalledWith('rogue', true);
    expect(getByTestId('plugin-state-rogue').textContent).toBe('Enabled');
    expect(getByRole('switch', { name: 'Enable Rogue Plugin' })).toHaveAttribute(
      'aria-checked',
      'true',
    );
    expect(getByTestId('plugin-toggle-notice').textContent).toContain('next_start');
  });

  it('reverts the switch and surfaces the error when set_plugin_enabled rejects', async () => {
    mocks.setPluginEnabledMock.mockRejectedValue(new Error('unknown external plugin: rogue'));
    const { getByRole, getByTestId } = render(PluginPanel);
    await flush();

    await fireEvent.click(getByRole('switch', { name: 'Enable Rogue Plugin' }));
    await flush();

    expect(getByTestId('plugin-toggle-error').textContent).toMatch(/unknown external plugin/i);
    expect(getByTestId('plugin-state-rogue').textContent).toBe('Enabled');
    expect(getByRole('switch', { name: 'Enable Rogue Plugin' })).toHaveAttribute(
      'aria-checked',
      'true',
    );
  });

  it('refresh reloads the plugin list from the vault', async () => {
    mocks.listPluginsMock
      .mockResolvedValueOnce({ plugins: [BUILTIN], disabled_external: [] })
      .mockResolvedValueOnce({ plugins: [BUILTIN, VERIFIED_EXT], disabled_external: [] });
    const { getByRole, getByTestId, queryByTestId } = render(PluginPanel);
    await flush();

    expect(queryByTestId('plugin-row-custom-evm')).toBeNull();
    await fireEvent.click(getByRole('button', { name: 'Refresh' }));
    await flush();

    expect(mocks.listPluginsMock).toHaveBeenCalledTimes(2);
    expect(getByTestId('plugin-row-custom-evm')).toBeInTheDocument();
  });
});
