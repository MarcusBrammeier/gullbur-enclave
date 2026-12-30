<script lang="ts">
  /**
   * Settings hub (P2c) — `/settings`.
   *
   * Eight hash-routed panels with a secondary sub-nav synced to the URL hash:
   *   #general · #networks · #security · #hardware · #plugins · #agent · #addressbook · #diagnostics
   *
   * Deep links work (`/settings#plugins`), the nav updates the hash without a
   * reload and browser hash changes (back/forward or external anchors) switch
   * the active panel.
   */
  import { onMount } from 'svelte';
  import Icon from '$lib/ui/Icon.svelte';
  import GeneralPanel from '$lib/settings/GeneralPanel.svelte';
  import NetworksPanel from '$lib/settings/NetworksPanel.svelte';
  import SecurityPanel from '$lib/settings/SecurityPanel.svelte';
  import LedgerPanel from '$lib/hardware/LedgerPanel.svelte';
  import PluginPanel from '$lib/plugins/PluginPanel.svelte';
  import AgentPanel from '$lib/settings/AgentPanel.svelte';
  import AddressBookPanel from '$lib/settings/AddressBookPanel.svelte';
  import DiagnosticsPanel from '$lib/settings/DiagnosticsPanel.svelte';
  import {
    DEFAULT_SETTINGS_PANEL,
    SETTINGS_PANELS,
    panelFromHash,
    settingsHash,
    type SettingsPanelId,
  } from '$lib/settings/settingsModel';

  let active = $state<SettingsPanelId>(DEFAULT_SETTINGS_PANEL);
  let activeMeta = $derived(
    SETTINGS_PANELS.find((panel) => panel.id === active) ?? SETTINGS_PANELS[0],
  );

  function readHash(): SettingsPanelId {
    if (typeof window === 'undefined') return DEFAULT_SETTINGS_PANEL;
    return panelFromHash(window.location.hash);
  }

  function writeHash(id: SettingsPanelId): void {
    if (typeof window === 'undefined') return;
    const hash = settingsHash(id);
    if (window.location.hash === hash) return;
    try {
      window.history.replaceState(null, '', hash);
    } catch {
      window.location.hash = hash;
    }
  }

  function select(id: SettingsPanelId): void {
    active = id;
    writeHash(id);
  }

  onMount(() => {
    active = readHash();
    writeHash(active);
    const onHashChange = () => {
      active = readHash();
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  });
</script>

<div class="settings-page" data-testid="settings-page">
  <header class="page-header" data-testid="page-header">
    <h1>Settings</h1>
    <p class="lede">
      Appearance, mainnet gates, backup ceremony, Ledger hardware, plugins, agent access, address
      book and diagnostics.
    </p>
  </header>

  <div class="settings-layout">
    <nav class="settings-nav" aria-label="Settings sections" data-testid="settings-nav">
      {#each SETTINGS_PANELS as panel (panel.id)}
        <a
          class="nav-item"
          class:active={active === panel.id}
          aria-current={active === panel.id ? 'page' : undefined}
          href={settingsHash(panel.id)}
          data-testid={`settings-nav-${panel.id}`}
          onclick={(event) => {
            event.preventDefault();
            select(panel.id);
          }}
        >
          <span class="nav-icon" aria-hidden="true"><Icon name={panel.icon} size={16} /></span>
          <span class="nav-label">{panel.label}</span>
        </a>
      {/each}
    </nav>

    <section
      class="settings-panel"
      aria-label={`${activeMeta.label} settings`}
      data-testid={`settings-panel-${active}`}
    >
      {#if active === 'general'}
        <GeneralPanel />
      {:else if active === 'networks'}
        <NetworksPanel />
      {:else if active === 'security'}
        <SecurityPanel />
      {:else if active === 'hardware'}
        <LedgerPanel />
      {:else if active === 'plugins'}
        <PluginPanel />
      {:else if active === 'agent'}
        <AgentPanel />
      {:else if active === 'addressbook'}
        <AddressBookPanel />
      {:else if active === 'diagnostics'}
        <DiagnosticsPanel />
      {/if}
    </section>
  </div>
</div>

<style>
  .settings-page {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-24);
  }
  .page-header {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  h1 {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-heading-size);
    line-height: var(--g-type-heading-line);
    font-weight: var(--g-weight-semibold);
  }
  .lede {
    margin: 0;
    max-inline-size: 720px;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .settings-layout {
    display: grid;
    grid-template-columns: 180px minmax(0, 1fr);
    gap: var(--g-space-24);
    align-items: start;
  }
  .settings-nav {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    position: sticky;
    inset-block-start: 0;
  }
  .nav-item {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
    block-size: 40px;
    padding-inline: var(--g-space-12);
    border-radius: var(--g-radius-button);
    color: var(--g-text-secondary);
    text-decoration: none;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      color var(--g-dur-fast) var(--g-ease-std);
  }
  .nav-item:hover {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
  }
  .nav-item.active {
    background: var(--g-accent-subtle);
    color: var(--g-text-primary);
  }
  .nav-item:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .nav-icon {
    display: inline-flex;
    inline-size: 16px;
    block-size: 16px;
    flex: 0 0 16px;
  }
  .nav-label {
    white-space: nowrap;
  }
  .settings-panel {
    min-inline-size: 0;
  }
  @media (max-width: 799px) {
    .settings-layout {
      grid-template-columns: minmax(0, 1fr);
    }
    .settings-nav {
      flex-direction: row;
      flex-wrap: wrap;
      position: static;
    }
  }
</style>
