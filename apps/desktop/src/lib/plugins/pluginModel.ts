/**
 * Plugin management model helpers (pure, testable).
 */
import type { PluginInfo } from '$lib/types';

export const PLUGIN_TOGGLE_NOTICE =
  'Changes take effect on next restart (effective: next_start).';

export const BUILTIN_SECTION_TITLE = 'Built-in plugins';
export const BUILTIN_SECTION_LEDE = 'Shipped with the vault; always loaded and immutable.';
export const EXTERNAL_SECTION_TITLE = 'External plugins';
export const EXTERNAL_SECTION_LEDE =
  'Loaded from ~/.gullbur/plugins/. Signature status is reported by the manifest check.';

export const EXTERNAL_EMPTY_TITLE = 'No external plugins';
export const EXTERNAL_EMPTY_TEXT =
  'Plugins installed under ~/.gullbur/plugins/ will appear here with their signature status and enable switch.';

export const NO_BUILTIN_TEXT = 'No built-in plugins were reported by the vault.';

export function splitPlugins(plugins: readonly PluginInfo[]): {
  builtin: PluginInfo[];
  external: PluginInfo[];
} {
  const builtin: PluginInfo[] = [];
  const external: PluginInfo[] = [];
  for (const plugin of plugins) {
    if (plugin.external) external.push(plugin);
    else builtin.push(plugin);
  }
  return { builtin, external };
}

/** Built-ins are always enabled; external plugins honour disabled_external. */
export function isPluginEnabled(
  plugin: Pick<PluginInfo, 'id' | 'external'>,
  disabledExternal: readonly string[],
): boolean {
  if (!plugin.external) return true;
  return !disabledExternal.includes(plugin.id);
}

export type PluginBadgeTone = 'neutral' | 'verified' | 'warn';

/** Badge for the external signature check (built-ins show Built-in). */
export function signatureBadge(plugin: Pick<PluginInfo, 'external' | 'signature'>): {
  label: string;
  tone: PluginBadgeTone;
} {
  if (!plugin.external) return { label: 'Built-in', tone: 'neutral' };
  if (plugin.signature === 'verified') return { label: 'Verified', tone: 'verified' };
  return { label: 'Unverified', tone: 'warn' };
}

export function capabilityLabel(capability: string | Record<string, unknown>): string {
  if (typeof capability === 'string') return capability;
  try {
    return JSON.stringify(capability);
  } catch {
    return 'capability';
  }
}

export function capabilityLabels(
  capabilities: readonly (string | Record<string, unknown>)[],
): string[] {
  return capabilities.map(capabilityLabel);
}

export function pluginVersionLabel(
  plugin: Pick<PluginInfo, 'plugin_version' | 'fpi_version'>,
): string {
  return `v${plugin.plugin_version} · FPI ${plugin.fpi_version}`;
}

export function pluginNetworksLabel(plugin: Pick<PluginInfo, 'networks'>): string {
  const count = plugin.networks.length;
  return `${count} network${count === 1 ? '' : 's'}`;
}
