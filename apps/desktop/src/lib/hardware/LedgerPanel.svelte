<script lang="ts">
  /**
   * Hardware / Ledger L2 settings panel.
   *
   * Probes for a connected Ledger (`vault.ledger_status`), imports an EVM
   * address as a read-only L2 account (`vault.ledger_import_evm_account`) and
   * lists imported hardware accounts with a link to their detail route. The
   * panel is explicit that device signing (L3) is not implemented yet.
   */
  import { onMount } from 'svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import Card from '$lib/ui/Card.svelte';
  import Field from '$lib/ui/Field.svelte';
  import Select from '$lib/ui/Select.svelte';
  import Spinner from '$lib/ui/Spinner.svelte';
  import Switch from '$lib/ui/Switch.svelte';
  import { describeIpcError } from '$lib/errors';
  import { pushInfo } from '$lib/toasts.svelte';
  import { isEvmNetwork } from '$lib/tokens/tokenModel';
  import { ledgerImportEvmAccount, ledgerStatus, vault } from '$lib/vault.svelte';
  import { accountHref } from '$lib/wallet/walletModel';
  import type { Account } from '$lib/types';
  import {
    LEDGER_DEVICE_SIGNING_NOTE,
    LEDGER_HARDWARE_BADGE,
    LEDGER_L2_NOTE,
    LEDGER_LIVE_PATH,
    LEDGER_NONE_IMPORTED_TEXT,
    LEDGER_PATH_OPTIONS,
    LEDGER_UNAVAILABLE_GUIDANCE,
    ledgerAccounts,
    ledgerNetworkLabel,
    resolveLedgerPath,
    type LedgerPathPreset,
  } from './ledgerModel';

  type ProbeState = 'idle' | 'probing' | 'available' | 'unavailable' | 'error';

  let probeState = $state<ProbeState>('idle');
  let probeBusy = $state(false);
  let probeError = $state('');

  let importing = $state(false);
  let importError = $state('');
  let lastImported = $state<Account | null>(null);

  let networks = $derived(vault.networks ?? []);
  let evmNetworks = $derived(networks.filter((network) => isEvmNetwork(network.id)));
  let networkOptions = $derived(
    evmNetworks.map((network) => ({
      value: network.id,
      label: ledgerNetworkLabel(network.id, networks),
    })),
  );

  let ledgerNetwork = $state('');
  let pathPreset = $state('live');
  let customPath = $state(LEDGER_LIVE_PATH);
  let displayOnDevice = $state(false);
  let accountLabel = $state('');

  let resolvedPath = $derived(resolveLedgerPath(pathPreset as LedgerPathPreset, customPath));
  let importedAccounts = $derived(ledgerAccounts(vault.accounts ?? []));

  $effect(() => {
    if (evmNetworks.length === 0) return;
    if (!ledgerNetwork || !evmNetworks.some((network) => network.id === ledgerNetwork)) {
      ledgerNetwork = evmNetworks[0].id;
    }
  });

  async function probe(): Promise<void> {
    if (probeBusy) return;
    probeBusy = true;
    probeState = 'probing';
    probeError = '';
    try {
      const status = await ledgerStatus();
      probeState = status.available ? 'available' : 'unavailable';
    } catch (e) {
      probeError = describeIpcError(e).message;
      probeState = 'error';
    } finally {
      probeBusy = false;
    }
  }

  onMount(() => {
    void probe();
  });

  async function importAddress(): Promise<void> {
    if (importing || probeState !== 'available') return;
    if (!ledgerNetwork) {
      importError = 'Choose an EVM network first.';
      return;
    }
    if (!resolvedPath) {
      importError = 'Enter a derivation path.';
      return;
    }
    importing = true;
    importError = '';
    lastImported = null;
    try {
      const account = await ledgerImportEvmAccount({
        network: ledgerNetwork,
        path: resolvedPath,
        display: displayOnDevice,
        label: accountLabel.trim() || undefined,
      });
      lastImported = account;
      pushInfo('Account added');
    } catch (e) {
      importError = describeIpcError(e).message;
    } finally {
      importing = false;
    }
  }

  function labelFor(account: Account): string {
    return account.label?.trim() || 'Ledger account';
  }
</script>

<div class="hardware-panel" data-testid="hardware-panel">
  <div data-testid="ledger-l2-note">
    <Callout tone="info" title="Ledger L2 is read-only">
      <p>{LEDGER_L2_NOTE}</p>
      <p>{LEDGER_DEVICE_SIGNING_NOTE}</p>
    </Callout>
  </div>

  <Card title="Device status" lede="Probe for a Ledger over USB HID before importing an address.">
    {#if probeState === 'idle' || probeState === 'probing'}
      <div class="status" data-testid="ledger-probing" role="status">
        <Spinner size={16} />
        <span>Checking for a Ledger device…</span>
      </div>
    {:else if probeState === 'unavailable'}
      <div data-testid="ledger-unavailable">
        <Callout tone="warn" title="No Ledger detected">{LEDGER_UNAVAILABLE_GUIDANCE}</Callout>
        <div class="actions">
          <Button
            variant="secondary"
            label="Check device"
            busy={probeBusy}
            onclick={() => void probe()}
          />
        </div>
      </div>
    {:else if probeState === 'error'}
      <div data-testid="ledger-probe-error">
        <Callout tone="error" title="Ledger probe failed">{probeError}</Callout>
        <div class="actions">
          <Button
            variant="secondary"
            label="Check device"
            busy={probeBusy}
            onclick={() => void probe()}
          />
        </div>
      </div>
    {:else}
      <div class="connected" data-testid="ledger-available">
        <Badge tone="verified" label="Device connected" />
        <Button
          variant="secondary"
          label="Check device"
          size="sm"
          busy={probeBusy}
          onclick={() => void probe()}
        />
      </div>
    {/if}
  </Card>

  {#if probeState === 'available'}
    <Card title="Import EVM address" lede="Import a read-only L2 account from the connected device.">
      {#if evmNetworks.length === 0}
        <p class="hint" data-testid="ledger-no-evm">No EVM networks are configured for Ledger import.</p>
      {:else}
        <Select
          id="ledger-network"
          label="EVM Network"
          options={networkOptions}
          bind:value={ledgerNetwork}
        />
        <Select
          id="ledger-path-preset"
          label="Derivation path"
          options={LEDGER_PATH_OPTIONS}
          bind:value={pathPreset}
        />
        {#if pathPreset === 'custom'}
          <Field
            id="ledger-custom-path"
            label="Custom derivation path"
            placeholder="m/44'/60'/0'/0/0"
            autocomplete="off"
            bind:value={customPath}
          />
        {/if}
        <p class="hint" data-testid="ledger-resolved-path">
          Derivation path: <code class="mono">{resolvedPath}</code>
        </p>
        <Switch
          id="ledger-display"
          label="Confirm on device screen"
          description="Show the address on your Ledger before importing."
          bind:checked={displayOnDevice}
        />
        <Field id="ledger-label" label="Label (optional)" bind:value={accountLabel} />

        {#if importError}
          <div data-testid="ledger-error">
            <Callout tone="error" title="Couldn't import Ledger account">{importError}</Callout>
          </div>
        {/if}

        {#if lastImported}
          <div data-testid="ledger-imported">
            <Callout tone="success" title="Address imported">
              <p>
                {labelFor(lastImported)} — <code class="mono">{lastImported.address}</code>
              </p>
            </Callout>
          </div>
        {/if}

        <div class="actions">
          <Button
            variant="primary"
            label="Import Address"
            busy={importing}
            disabled={!ledgerNetwork || !resolvedPath}
            onclick={() => void importAddress()}
          />
        </div>
      {/if}
    </Card>
  {/if}

  <Card title="Imported Ledger accounts" lede="Hardware accounts stay read-only (L2) until L3 signing ships.">
    {#if importedAccounts.length === 0}
      <p class="hint" data-testid="ledger-none">{LEDGER_NONE_IMPORTED_TEXT}</p>
    {:else}
      <ul class="account-list" data-testid="ledger-account-list">
        {#each importedAccounts as account (account.id)}
          <li class="account-row" data-testid="ledger-account-row">
            <div class="account-main">
              <span class="account-label">{labelFor(account)}</span>
              <code class="mono account-address">{account.address}</code>
              <span class="account-meta">
                {ledgerNetworkLabel(account.network, networks)}
                {#if account.hardware?.path} · {account.hardware.path}{/if}
              </span>
            </div>
            <div class="account-side">
              <Badge tone="readonly" label={LEDGER_HARDWARE_BADGE} />
              <a class="account-link" href={accountHref(account)} data-testid="ledger-account-link">
                View account
              </a>
            </div>
          </li>
        {/each}
      </ul>
    {/if}
  </Card>
</div>

<style>
  .hardware-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .status,
  .connected {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex-wrap: wrap;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .connected {
    justify-content: space-between;
  }
  .actions {
    display: flex;
    justify-content: flex-start;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    margin-block-start: var(--g-space-8);
  }
  .hint {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .mono {
    font-family: var(--g-font-mono);
    color: var(--g-text-primary);
  }
  .account-list {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .account-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-12);
    flex-wrap: wrap;
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
  }
  .account-main {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .account-label {
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  .account-address {
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    overflow-wrap: anywhere;
  }
  .account-meta {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .account-side {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex-wrap: wrap;
  }
  .account-link {
    color: var(--g-accent);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    text-decoration: none;
  }
  .account-link:hover {
    text-decoration: underline;
  }
  .account-link:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
</style>
