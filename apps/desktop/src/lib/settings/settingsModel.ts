/**
 * Settings hub model — pure panel metadata and honest copy constants.
 *
 * The `/settings` route is hash-routed (`#general`, `#networks`, `#security`,
 * `#hardware`, `#plugins`, `#agent`, `#diagnostics`). Keeping the panel list
 * and hash normalization here makes deep links testable without mounting the
 * route.
 */
import type { IconName } from '$lib/ui/icons';

export const SETTINGS_PANEL_IDS = [
  'general',
  'networks',
  'security',
  'hardware',
  'plugins',
  'agent',
  'addressbook',
  'diagnostics',
] as const;

export type SettingsPanelId = (typeof SETTINGS_PANEL_IDS)[number];

export const DEFAULT_SETTINGS_PANEL: SettingsPanelId = 'general';

export interface SettingsPanelMeta {
  id: SettingsPanelId;
  label: string;
  icon: IconName;
}

export const SETTINGS_PANELS: readonly SettingsPanelMeta[] = [
  { id: 'general', label: 'General', icon: 'settings' },
  { id: 'networks', label: 'Networks', icon: 'globe' },
  { id: 'security', label: 'Security', icon: 'shield' },
  { id: 'hardware', label: 'Hardware', icon: 'key' },
  { id: 'plugins', label: 'Plugins', icon: 'grid' },
  { id: 'agent', label: 'Agent', icon: 'terminal' },
  { id: 'addressbook', label: 'Address book', icon: 'book' },
  { id: 'diagnostics', label: 'Diagnostics', icon: 'bug' },
];

export function isSettingsPanel(value: unknown): value is SettingsPanelId {
  return (
    typeof value === 'string' && (SETTINGS_PANEL_IDS as readonly string[]).includes(value)
  );
}

/** Normalize any hash / raw id into a valid panel id (unknown → default). */
export function panelFromHash(hash: string | null | undefined): SettingsPanelId {
  if (!hash) return DEFAULT_SETTINGS_PANEL;
  const raw = hash.trim().replace(/^#/, '').toLowerCase();
  return isSettingsPanel(raw) ? raw : DEFAULT_SETTINGS_PANEL;
}

export function settingsHash(id: SettingsPanelId): string {
  return `#${id}`;
}

// ── About / honest limitation copy ─────────────────────────────────────────

export const APP_NAME = 'Gullbúr Enclave';
export const APP_VERSION = '1.0.0-beta.4';
export const APP_LICENSE = 'Apache-2.0 OR GPL-3.0-or-later';

export const AUTO_LOCK_NOTE =
  'Auto-lock is enforced by the engine (30 second default). No timeout control is exposed in this build.';

export const TOR_CARD_TITLE = 'Tor proxy';
export const TOR_CARD_LEDE =
  'Routes built-in plugin HTTP traffic through a local Tor SOCKS5 proxy when enabled.';
export const TOR_TOGGLE_LABEL = 'Enable Tor proxy';
export const TOR_TOGGLE_HELP =
  'Changing this requires an unlocked vault. Persists the preference and reconfigures plugin HTTP clients.';
export const TOR_DISABLED_COPY =
  'Tor routing is off — plugin HTTP traffic connects directly.';
export const TOR_ENABLED_COPY =
  'Plugin HTTP traffic is routed through the SOCKS5 proxy.';
export const TOR_UNWIRED_COPY =
  'Tor is enabled, but this build cannot route plugin HTTP traffic through the proxy.';
export const TOR_DAEMON_RUNNING_TEXT = 'SOCKS5 port is accepting connections.';
export const TOR_DAEMON_MISSING_TEXT =
  'Tor daemon not available — no SOCKS5 listener detected; proxied requests will fail until one is running.';
export const TOR_DAEMON_ERROR_PREFIX = 'Tor daemon not available: ';
export const TOR_LOAD_ERROR_TITLE = "Couldn't load Tor status";

export const FIAT_CARD_TITLE = 'Fiat prices';
export const FIAT_CARD_LEDE =
  'Opt-in approximate USD values under balances. Uses CoinGecko, routed through Tor when Tor is enabled, cached for 5 minutes.';
export const FIAT_TOGGLE_LABEL = 'Show fiat prices';
export const FIAT_TOGGLE_HELP =
  'Off by default. When enabled, fetches public USD prices from CoinGecko (through the Tor SOCKS5 proxy when Tor is on) and caches them for 5 minutes. Changing this requires an unlocked vault.';
export const FIAT_DISABLED_COPY = 'Fiat prices are off — no price requests are made.';
export const FIAT_ENABLED_COPY = 'Fiat prices are on — balances show approximate USD values.';
export const FIAT_NO_PRICES_COPY =
  'No cached prices yet. Prices refresh on demand when the vault is connected.';
export const FIAT_STALE_LABEL = 'Stale';

export const TESTNET_ONLY_LABEL = 'Testnet-Only Mode';
export const TESTNET_ONLY_HELP =
  'While enabled the engine rejects mainnet create-account, sign, build and broadcast calls. Mainnet stays blocked until both this mode is off and the beta warning is acknowledged.';
export const TESTNET_ONLY_DESKTOP_ONLY =
  'Testnet-only mode can only be changed in the desktop app.';

export const BETA_GATE_HELP =
  'Mainnet operations need both gates open: testnet-only mode off and the mainnet beta warning acknowledged.';

export const NETWORKS_EMPTY_TEXT = 'No networks reported by the vault yet.';

export const NETWORKS_SUMMARY = (total: number, testnet: number, mainnet: number): string =>
  `${total} network${total === 1 ? '' : 's'} · ${testnet} testnet · ${mainnet} mainnet`;
