import { describe, it, expect } from 'vitest';
import {
  APP_LICENSE,
  APP_VERSION,
  DEFAULT_SETTINGS_PANEL,
  NETWORKS_SUMMARY,
  SETTINGS_PANELS,
  SETTINGS_PANEL_IDS,
  TOR_CARD_TITLE,
  TOR_DAEMON_MISSING_TEXT,
  TOR_DISABLED_COPY,
  TOR_ENABLED_COPY,
  TOR_UNWIRED_COPY,
  isSettingsPanel,
  panelFromHash,
  settingsHash,
} from './settingsModel';

describe('settings model — panels and hash routing', () => {
  it('declares the eight panels in navigation order', () => {
    expect(SETTINGS_PANELS.map((panel) => panel.id)).toEqual([
      'general',
      'networks',
      'security',
      'hardware',
      'plugins',
      'agent',
      'addressbook',
      'diagnostics',
    ]);
    expect(SETTINGS_PANELS.map((panel) => panel.label)).toEqual([
      'General',
      'Networks',
      'Security',
      'Hardware',
      'Plugins',
      'Agent',
      'Address book',
      'Diagnostics',
    ]);
    expect(SETTINGS_PANEL_IDS).toHaveLength(8);
  });

  it('normalizes hashes to valid panel ids and falls back to general', () => {
    expect(panelFromHash('#plugins')).toBe('plugins');
    expect(panelFromHash('networks')).toBe('networks');
    expect(panelFromHash('#HARDWARE')).toBe('hardware');
    expect(panelFromHash('#addressbook')).toBe('addressbook');
    expect(panelFromHash('#unknown')).toBe(DEFAULT_SETTINGS_PANEL);
    expect(panelFromHash('')).toBe(DEFAULT_SETTINGS_PANEL);
    expect(panelFromHash(null)).toBe(DEFAULT_SETTINGS_PANEL);
  });

  it('builds hashes and recognises panel ids', () => {
    expect(settingsHash('security')).toBe('#security');
    expect(isSettingsPanel('diagnostics')).toBe(true);
    expect(isSettingsPanel('nope')).toBe(false);
    expect(isSettingsPanel(42)).toBe(false);
  });

  it('formats the network summary with pluralisation', () => {
    expect(NETWORKS_SUMMARY(20, 12, 8)).toBe('20 networks · 12 testnet · 8 mainnet');
    expect(NETWORKS_SUMMARY(1, 1, 0)).toBe('1 network · 1 testnet · 0 mainnet');
  });

  it('keeps honest Tor copy and the app version', () => {
    expect(TOR_CARD_TITLE).toBe('Tor proxy');
    expect(TOR_DISABLED_COPY).toContain('connects directly');
    expect(TOR_ENABLED_COPY).toContain('routed through the SOCKS5 proxy');
    expect(TOR_UNWIRED_COPY).toContain('cannot route');
    expect(TOR_DAEMON_MISSING_TEXT).toContain('Tor daemon not available');
    expect(APP_VERSION).toBe('1.0.0-beta.9');
    expect(APP_LICENSE).toBe('Apache-2.0 OR GPL-3.0-or-later');
  });
});
