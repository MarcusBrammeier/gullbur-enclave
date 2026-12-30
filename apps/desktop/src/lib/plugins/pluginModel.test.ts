import { describe, it, expect } from 'vitest';
import type { PluginInfo } from '$lib/types';
import {
  BUILTIN_SECTION_TITLE,
  EXTERNAL_EMPTY_TEXT,
  PLUGIN_TOGGLE_NOTICE,
  capabilityLabels,
  isPluginEnabled,
  pluginNetworksLabel,
  pluginVersionLabel,
  signatureBadge,
  splitPlugins,
} from './pluginModel';

const BUILTIN: PluginInfo = {
  id: 'btc',
  name: 'Bitcoin',
  plugin_version: '1.0.0-beta.1',
  fpi_version: '1.0',
  external: false,
  signature: null,
  capabilities: ['balance'],
  builds_transactions: true,
  networks: ['bitcoin'],
};

const EXTERNAL: PluginInfo = {
  id: 'custom',
  name: 'Custom',
  plugin_version: '0.2.0',
  fpi_version: '1.0',
  external: true,
  signature: 'verified',
  capabilities: ['balance'],
  builds_transactions: false,
  networks: ['ethereum', 'sepolia'],
};

describe('plugin model', () => {
  it('splits built-in and external plugins', () => {
    expect(BUILTIN_SECTION_TITLE).toBe('Built-in plugins');
    const sections = splitPlugins([BUILTIN, EXTERNAL]);
    expect(sections.builtin.map((plugin) => plugin.id)).toEqual(['btc']);
    expect(sections.external.map((plugin) => plugin.id)).toEqual(['custom']);
    expect(EXTERNAL_EMPTY_TEXT).toContain('~/.gullbur/plugins/');
  });

  it('treats built-ins as always enabled and external plugins via disabled_external', () => {
    expect(isPluginEnabled(BUILTIN, ['btc'])).toBe(true);
    expect(isPluginEnabled(EXTERNAL, [])).toBe(true);
    expect(isPluginEnabled(EXTERNAL, ['custom'])).toBe(false);
    expect(isPluginEnabled(EXTERNAL, ['other'])).toBe(true);
  });

  it('derives signature badges for built-in, verified and unverified plugins', () => {
    expect(signatureBadge(BUILTIN)).toEqual({ label: 'Built-in', tone: 'neutral' });
    expect(signatureBadge(EXTERNAL)).toEqual({ label: 'Verified', tone: 'verified' });
    expect(signatureBadge({ external: true, signature: 'unverified' })).toEqual({
      label: 'Unverified',
      tone: 'warn',
    });
    expect(signatureBadge({ external: true, signature: null })).toEqual({
      label: 'Unverified',
      tone: 'warn',
    });
  });

  it('formats capability, version and network labels', () => {
    expect(capabilityLabels(['balance', { name: 'token', kind: 'erc20' }])).toEqual([
      'balance',
      '{"name":"token","kind":"erc20"}',
    ]);
    expect(pluginVersionLabel(EXTERNAL)).toBe('v0.2.0 · FPI 1.0');
    expect(pluginNetworksLabel(EXTERNAL)).toBe('2 networks');
    expect(pluginNetworksLabel(BUILTIN)).toBe('1 network');
    expect(PLUGIN_TOGGLE_NOTICE).toContain('next_start');
  });
});
