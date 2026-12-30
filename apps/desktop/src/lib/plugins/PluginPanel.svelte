<script lang="ts">
  /**
   * Plugins settings panel.
   *
   * Lists built-in and external plugins from `vault.list_plugins` with
   * signature/version/capability/network/builds_transactions metadata and
   * lets external plugins be enabled or disabled through
   * `vault.set_plugin_enabled` (unlock-gated; changes apply next start).
   */
  import { onMount } from 'svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import Card from '$lib/ui/Card.svelte';
  import EmptyState from '$lib/ui/EmptyState.svelte';
  import Switch from '$lib/ui/Switch.svelte';
  import { listPlugins, setPluginEnabled } from '$lib/vault.svelte';
  import { describeIpcError } from '$lib/errors';
  import type { PluginInfo } from '$lib/types';
  import {
    BUILTIN_SECTION_LEDE,
    BUILTIN_SECTION_TITLE,
    EXTERNAL_EMPTY_TEXT,
    EXTERNAL_EMPTY_TITLE,
    EXTERNAL_SECTION_LEDE,
    EXTERNAL_SECTION_TITLE,
    NO_BUILTIN_TEXT,
    PLUGIN_TOGGLE_NOTICE,
    capabilityLabels,
    isPluginEnabled,
    pluginNetworksLabel,
    pluginVersionLabel,
    signatureBadge,
    splitPlugins,
  } from './pluginModel';

  let plugins = $state<PluginInfo[]>([]);
  let disabledExternal = $state<string[]>([]);
  let loading = $state(true);
  let error = $state('');
  let togglingId = $state<string | null>(null);
  let toggleError = $state('');
  let toggleNotice = $state('');

  let sections = $derived(splitPlugins(plugins));

  async function refresh(): Promise<void> {
    loading = true;
    error = '';
    try {
      const result = await listPlugins();
      plugins = result?.plugins ?? [];
      disabledExternal = result?.disabled_external ?? [];
    } catch (e) {
      error = describeIpcError(e).message;
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void refresh();
  });

  async function togglePlugin(plugin: PluginInfo, next: boolean): Promise<void> {
    if (togglingId) return;
    togglingId = plugin.id;
    toggleError = '';
    const previous = disabledExternal;
    disabledExternal = next
      ? disabledExternal.filter((id) => id !== plugin.id)
      : [...new Set([...disabledExternal, plugin.id])];
    try {
      const result = await setPluginEnabled(plugin.id, next);
      disabledExternal = result.enabled
        ? disabledExternal.filter((id) => id !== plugin.id)
        : [...new Set([...disabledExternal, plugin.id])];
      toggleNotice = PLUGIN_TOGGLE_NOTICE;
    } catch (e) {
      disabledExternal = previous;
      toggleError = describeIpcError(e).message;
    } finally {
      togglingId = null;
    }
  }
</script>

{#snippet pluginDetails(plugin: PluginInfo)}
  <div class="plugin-head">
    <div class="plugin-title">
      <span class="plugin-name">{plugin.name}</span>
      <code class="mono plugin-id">{plugin.id}</code>
      <span class="plugin-version">{pluginVersionLabel(plugin)}</span>
    </div>
    <div class="plugin-badges">
      {#if plugin.external}
        <Badge tone="neutral" label="External" />
      {/if}
      <Badge tone={signatureBadge(plugin).tone} label={signatureBadge(plugin).label} />
    </div>
  </div>
  <div class="plugin-meta">
    <span data-testid={`plugin-networks-${plugin.id}`}>{pluginNetworksLabel(plugin)}</span>
    <span data-testid={`plugin-builds-${plugin.id}`}>
      Builds transactions: {plugin.builds_transactions ? 'Yes' : 'No'}
    </span>
  </div>
  <div class="caps" aria-label="Capabilities">
    {#if plugin.capabilities.length === 0}
      <span class="cap">No capabilities</span>
    {:else}
      {#each capabilityLabels(plugin.capabilities) as cap, index (index)}
        <span class="cap">{cap}</span>
      {/each}
    {/if}
  </div>
{/snippet}

<div class="plugins-panel" data-testid="plugins-panel">
  <div class="panel-actions">
    <Button
      variant="secondary"
      label="Refresh"
      icon="refresh"
      busy={loading}
      onclick={() => void refresh()}
    />
  </div>

  {#if toggleNotice}
    <div data-testid="plugin-toggle-notice">
      <Callout tone="info" title="Restart required">{toggleNotice}</Callout>
    </div>
  {/if}

  {#if toggleError}
    <div data-testid="plugin-toggle-error">
      <Callout tone="error" title="Couldn't change plugin state">{toggleError}</Callout>
    </div>
  {/if}

  {#if loading && plugins.length === 0}
    <p class="loading" data-testid="plugins-loading" role="status">Loading plugins…</p>
  {:else if error}
    <div data-testid="plugins-error">
      <Callout tone="error" title="Couldn't load plugins">{error}</Callout>
      <div class="panel-actions">
        <Button variant="secondary" label="Retry" onclick={() => void refresh()} />
      </div>
    </div>
  {:else}
    <Card title={BUILTIN_SECTION_TITLE} lede={BUILTIN_SECTION_LEDE}>
      {#if sections.builtin.length === 0}
        <p class="hint" data-testid="plugins-builtin-empty">{NO_BUILTIN_TEXT}</p>
      {:else}
        <ul class="plugin-list" data-testid="plugins-builtin-list">
          {#each sections.builtin as plugin (plugin.id)}
            <li class="plugin-row" data-testid={`plugin-row-${plugin.id}`}>
              {@render pluginDetails(plugin)}
              <span class="state" data-testid={`plugin-state-${plugin.id}`}>Always enabled</span>
            </li>
          {/each}
        </ul>
      {/if}
    </Card>

    <Card title={EXTERNAL_SECTION_TITLE} lede={EXTERNAL_SECTION_LEDE}>
      {#if sections.external.length === 0}
        <div data-testid="plugins-external-empty">
          <EmptyState icon="folder" title={EXTERNAL_EMPTY_TITLE} description={EXTERNAL_EMPTY_TEXT} />
        </div>
      {:else}
        <ul class="plugin-list" data-testid="plugins-external-list">
          {#each sections.external as plugin (plugin.id)}
            {@const enabled = isPluginEnabled(plugin, disabledExternal)}
            <li class="plugin-row" data-testid={`plugin-row-${plugin.id}`}>
              {@render pluginDetails(plugin)}
              <div class="toggle">
                {#key `${plugin.id}:${enabled}`}
                  <Switch
                    id={`plugin-toggle-${plugin.id}`}
                    label={`Enable ${plugin.name}`}
                    checked={enabled}
                    disabled={togglingId === plugin.id}
                    onchange={(checked) => void togglePlugin(plugin, checked)}
                  />
                {/key}
                <span class="state" data-testid={`plugin-state-${plugin.id}`}>
                  {enabled ? 'Enabled' : 'Disabled'}
                </span>
              </div>
            </li>
          {/each}
        </ul>
      {/if}
    </Card>
  {/if}
</div>

<style>
  .plugins-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .panel-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--g-space-8);
  }
  .loading {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .plugin-list {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .plugin-row {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
  }
  .plugin-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--g-space-8);
    flex-wrap: wrap;
  }
  .plugin-title {
    display: flex;
    align-items: baseline;
    gap: var(--g-space-8);
    flex-wrap: wrap;
    min-inline-size: 0;
  }
  .plugin-name {
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  .mono {
    font-family: var(--g-font-mono);
  }
  .plugin-id {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .plugin-version {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .plugin-badges {
    display: flex;
    align-items: center;
    gap: var(--g-space-4);
    flex-wrap: wrap;
  }
  .plugin-meta {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
    flex-wrap: wrap;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .caps {
    display: flex;
    align-items: center;
    gap: var(--g-space-4);
    flex-wrap: wrap;
  }
  .cap {
    padding: 2px var(--g-space-8);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-chip);
    background: var(--g-surface-1);
    color: var(--g-text-secondary);
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .toggle {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-12);
    flex-wrap: wrap;
  }
  .state {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
</style>
