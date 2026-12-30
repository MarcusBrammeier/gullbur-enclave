<script lang="ts">
  /**
   * Networks &amp; mainnet gates panel.
   *
   * Exposes both mainnet guards side-by-side (decision #4):
   *   · Testnet-Only Mode — real Tauri `set_testnet_only` command; read-only
   *     status with an honest note when no Tauri runtime is present.
   *   · Mainnet Beta Warning — `vault.get_beta_gate` / `set_beta_gate` via the
   *     shared beta-gate store; the sole acknowledgement writer remains the
   *     separate `/beta-gate` page.
   *
   * Below: summary + collapsible directory of every network `vault.status`
   * reports (name, id, symbol, decimals, testnet badge).
   */
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import Badge from '$lib/ui/Badge.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import Card from '$lib/ui/Card.svelte';
  import EmptyState from '$lib/ui/EmptyState.svelte';
  import Switch from '$lib/ui/Switch.svelte';
  import { vault } from '$lib/vault.svelte';
  import { betaGate, loadBetaGate, reenableBetaWarnings } from '$lib/beta/betaGate.svelte';
  import { describeIpcError } from '$lib/errors';
  import { hasTauriRuntime, setTestnetOnly } from './settingsBackend';
  import {
    BETA_GATE_HELP,
    NETWORKS_EMPTY_TEXT,
    NETWORKS_SUMMARY,
    TESTNET_ONLY_DESKTOP_ONLY,
    TESTNET_ONLY_HELP,
    TESTNET_ONLY_LABEL,
  } from './settingsModel';

  let tauriAvailable = hasTauriRuntime();
  let toggling = $state(false);
  let testnetError = $state('');
  let revision = $state(0);
  let betaBusy = $state(false);

  let networks = $derived(vault.networks ?? []);
  let testnetCount = $derived(networks.filter((network) => network.is_testnet === true).length);
  let mainnetCount = $derived(networks.length - testnetCount);
  let summary = $derived(NETWORKS_SUMMARY(networks.length, testnetCount, mainnetCount));

  onMount(() => {
    if (!betaGate.loaded) void loadBetaGate();
  });

  async function handleTestnetToggle(next: boolean): Promise<void> {
    if (toggling || !tauriAvailable) return;
    toggling = true;
    testnetError = '';
    const previous = vault.testnetOnly;
    try {
      const result = await setTestnetOnly(next);
      vault.testnetOnly = result;
    } catch (e) {
      vault.testnetOnly = previous;
      testnetError = describeIpcError(e).message;
    } finally {
      toggling = false;
      revision += 1;
    }
  }

  async function reenable(): Promise<void> {
    if (betaBusy) return;
    betaBusy = true;
    try {
      await reenableBetaWarnings();
    } finally {
      betaBusy = false;
    }
  }
</script>

<div class="networks-panel" data-testid="networks-panel">
  <Card title="Mainnet gates" lede={BETA_GATE_HELP}>
    <div class="gate" data-testid="testnet-gate">
      <div class="gate-copy">
        {#key `${vault.testnetOnly}-${revision}`}
          <Switch
            id="testnet-only-switch"
            label={TESTNET_ONLY_LABEL}
            description={TESTNET_ONLY_HELP}
            checked={vault.testnetOnly}
            disabled={!tauriAvailable || toggling}
            onchange={(checked) => void handleTestnetToggle(checked)}
          />
        {/key}
        {#if !tauriAvailable}
          <p class="note" data-testid="testnet-desktop-only">{TESTNET_ONLY_DESKTOP_ONLY}</p>
        {/if}
      </div>
      <Badge
        tone={vault.testnetOnly ? 'warn' : 'accent'}
        label={vault.testnetOnly ? 'Mainnet blocked' : 'Mainnet allowed'}
      />
    </div>

    {#if testnetError}
      <div data-testid="testnet-error">
        <Callout tone="error" title="Couldn't change testnet-only mode">
          {testnetError}
        </Callout>
      </div>
    {/if}

    <div class="gate beta" data-testid="beta-gate-status">
      <div class="gate-copy">
        <p class="gate-label">Mainnet Beta Warning</p>
        <p class="beta-notice" data-testid="beta-gate-notice">{betaGate.notice}</p>
        {#if betaGate.error}
          <p class="error" role="alert" data-testid="beta-gate-error">{betaGate.error}</p>
        {/if}
      </div>
      <div class="beta-side">
        <Badge
          tone={betaGate.mainnet_acknowledged ? 'verified' : 'warn'}
          label={betaGate.mainnet_acknowledged ? 'Acknowledged' : 'Locked'}
        />
        {#if betaGate.mainnet_acknowledged}
          <Button
            variant="secondary"
            label="Warnings off — re-enable"
            busy={betaBusy}
            onclick={() => void reenable()}
          />
        {:else}
          <Button
            variant="secondary"
            label="Open beta warning"
            onclick={() => void goto('/beta-gate')}
          />
        {/if}
      </div>
    </div>
  </Card>

  <Card title="Networks" lede={summary}>
    {#if networks.length === 0}
      <div data-testid="networks-empty">
        <EmptyState icon="globe" title="No networks yet" description={NETWORKS_EMPTY_TEXT} />
      </div>
    {:else}
      <p class="summary" data-testid="networks-summary">{summary}</p>
      <details class="directory" data-testid="networks-directory">
        <summary>Network directory ({networks.length})</summary>
        <ul class="network-list">
          {#each networks as network (network.id)}
            <li
              class="network-row"
              data-testid="network-row"
              data-network-id={network.id}
              data-testnet={network.is_testnet === true ? 'true' : 'false'}
            >
              <span class="network-name">{network.name ?? network.id}</span>
              <code class="mono network-id">{network.id}</code>
              <span class="network-meta">
                {network.symbol ?? '—'} · {network.decimals ?? 0} decimals
              </span>
              <Badge
                tone={network.is_testnet === true ? 'neutral' : 'warn'}
                label={network.is_testnet === true ? 'Testnet' : 'Mainnet'}
              />
            </li>
          {/each}
        </ul>
      </details>
    {/if}
  </Card>
</div>

<style>
  .networks-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .gate {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--g-space-16);
    flex-wrap: wrap;
  }
  .gate-copy {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
    flex: 1 1 320px;
  }
  .gate-label {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  .beta-notice {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .beta {
    padding-block-start: var(--g-space-12);
    border-block-start: 1px solid var(--g-hairline);
  }
  .beta-side {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex-wrap: wrap;
  }
  .note {
    margin: var(--g-space-4) 0 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .summary {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .directory summary {
    cursor: pointer;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  .directory summary:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .network-list {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    margin: var(--g-space-12) 0 0;
    padding: 0;
    list-style: none;
  }
  .network-row {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex-wrap: wrap;
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-secondary);
  }
  .network-name {
    color: var(--g-text-primary);
    font-weight: var(--g-weight-medium);
  }
  .mono {
    font-family: var(--g-font-mono);
  }
  .network-id {
    color: var(--g-text-tertiary);
  }
  .network-meta {
    margin-inline-start: auto;
  }
  .error {
    margin: 0;
    color: var(--g-critical);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
</style>
