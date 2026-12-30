<script lang="ts">
  /**
   * AddAccountDialog (P1b) — one focus-trapped Dialog with three creation
   * paths:
   *   · Derive from Seed — network select + auto-incremented BIP-44 index
   *   · Watch-Only — network + address validation + optional label
   *   · Ledger Hardware — device probe + EVM address import (L2 read-only)
   *
   * Success closes the dialog, toasts "Account added" and notifies the parent
   * so Home can refresh balances. Errors use the shared errors.ts mapper.
   */
  import Dialog from '$lib/ui/Dialog.svelte';
  import Segmented from '$lib/ui/Segmented.svelte';
  import Select from '$lib/ui/Select.svelte';
  import Field from '$lib/ui/Field.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Switch from '$lib/ui/Switch.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import Spinner from '$lib/ui/Spinner.svelte';
  import {
    vault,
    createAccount,
    addWatchOnlyAccount,
    validateAddress,
    ledgerStatus,
    ledgerImportEvmAccount,
  } from '$lib/vault.svelte';
  import { describeIpcError } from '$lib/errors';
  import { pushInfo } from '$lib/toasts.svelte';
  import { isEvmNetwork } from '$lib/tokens/tokenModel';
  import type { Account } from '$lib/types';
  import { nextAccountIndex } from './walletModel';

  let {
    open = $bindable(false),
    onadded,
  }: {
    open?: boolean;
    onadded?: (account: Account) => void;
  } = $props();

  const TABS = [
    { value: 'derived', label: 'Derive from Seed' },
    { value: 'watch-only', label: 'Watch-Only' },
    { value: 'ledger', label: 'Ledger Hardware' },
  ];

  const LEDGER_LIVE_PATH = "m/44'/60'/0'/0/0";
  const LEDGER_LEGACY_PATH = "m/44'/60'/0'/0";

  let tab = $state('derived');

  let networks = $derived(vault.networks ?? []);
  let accounts = $derived(vault.accounts ?? []);
  let networkOptions = $derived(
    networks.map((network) => ({
      value: network.id,
      label: `${network.name ?? network.id}${network.is_testnet ? ' (testnet)' : ''}`,
    })),
  );
  let ledgerNetworks = $derived(networks.filter((network) => isEvmNetwork(network.id)));
  let ledgerNetworkOptions = $derived(
    ledgerNetworks.map((network) => ({
      value: network.id,
      label: `${network.name ?? network.id}${network.is_testnet ? ' (testnet)' : ''}`,
    })),
  );

  function labelFor(networkId: string): string {
    const spec = networks.find((network) => network.id === networkId);
    return spec?.name ?? networkId;
  }

  // ── Default network selections ─────────────────────────────────────────────

  let derivedNetwork = $state('');
  let woNetwork = $state('');
  let ledgerNetwork = $state('');

  $effect(() => {
    if (networks.length === 0) return;
    if (!derivedNetwork || !networks.some((network) => network.id === derivedNetwork)) {
      derivedNetwork = networks[0].id;
    }
  });

  $effect(() => {
    if (networks.length === 0) return;
    if (!woNetwork || !networks.some((network) => network.id === woNetwork)) {
      woNetwork = networks[0].id;
    }
  });

  $effect(() => {
    if (ledgerNetworks.length === 0) return;
    if (!ledgerNetwork || !ledgerNetworks.some((network) => network.id === ledgerNetwork)) {
      ledgerNetwork = ledgerNetworks[0].id;
    }
  });

  let nextIndex = $derived(nextAccountIndex(accounts, derivedNetwork));

  // ── Reset transient state whenever the dialog opens ───────────────────────

  let wasOpen = false;
  $effect(() => {
    if (open === wasOpen) return;
    wasOpen = open;
    if (!open) return;
    derivedError = '';
    woError = '';
    ledgerError = '';
    ledgerState = 'idle';
  });

  // ── Derived tab ────────────────────────────────────────────────────────────

  let derivedBusy = $state(false);
  let derivedError = $state('');

  async function submitDerived(): Promise<void> {
    if (derivedBusy) return;
    if (!derivedNetwork) {
      derivedError = 'Choose a network first.';
      return;
    }
    derivedBusy = true;
    derivedError = '';
    try {
      const account = await createAccount(derivedNetwork, nextIndex);
      pushInfo('Account added');
      onadded?.(account);
      open = false;
    } catch (e) {
      derivedError = describeIpcError(e).message;
    } finally {
      derivedBusy = false;
    }
  }

  // ── Watch-only tab ─────────────────────────────────────────────────────────

  let woAddress = $state('');
  let woLabel = $state('');
  let woBusy = $state(false);
  let woError = $state('');

  async function submitWatchOnly(): Promise<void> {
    if (woBusy) return;
    const network = woNetwork;
    const address = woAddress.trim();
    if (!network || !address) {
      woError = 'Choose a network and enter an address.';
      return;
    }
    woBusy = true;
    woError = '';
    try {
      let valid = false;
      try {
        valid = await validateAddress(address, network);
      } catch (e) {
        woError = describeIpcError(e).message;
        return;
      }
      if (!valid) {
        woError = `That address isn't valid for ${labelFor(network)}.`;
        return;
      }
      const account = await addWatchOnlyAccount({
        network,
        address,
        label: woLabel.trim() || undefined,
      });
      pushInfo('Account added');
      onadded?.(account);
      open = false;
    } catch (e) {
      const message = describeIpcError(e).message;
      woError = /already exists/i.test(message)
        ? 'An account with this address already exists on this network.'
        : message;
    } finally {
      woBusy = false;
    }
  }

  // ── Ledger tab ─────────────────────────────────────────────────────────────

  type LedgerState = 'idle' | 'probing' | 'available' | 'unavailable' | 'error';
  let ledgerState = $state<LedgerState>('idle');
  let ledgerError = $state('');
  let ledgerBusy = $state(false);
  let ledgerPathPreset = $state('live');
  let customPath = $state(LEDGER_LIVE_PATH);
  let displayOnDevice = $state(false);
  let ledgerLabel = $state('');

  let ledgerPath = $derived(
    ledgerPathPreset === 'live'
      ? LEDGER_LIVE_PATH
      : ledgerPathPreset === 'legacy'
        ? LEDGER_LEGACY_PATH
        : customPath.trim(),
  );

  let ledgerPathOptions = [
    { value: 'live', label: `Ledger Live (${LEDGER_LIVE_PATH})` },
    { value: 'legacy', label: `Legacy (${LEDGER_LEGACY_PATH})` },
    { value: 'custom', label: 'Custom path' },
  ];

  async function probeLedger(): Promise<void> {
    ledgerState = 'probing';
    ledgerError = '';
    try {
      const status = await ledgerStatus();
      ledgerState = status.available ? 'available' : 'unavailable';
    } catch (e) {
      ledgerError = describeIpcError(e).message;
      ledgerState = 'error';
    }
  }

  $effect(() => {
    if (open && tab === 'ledger' && ledgerState === 'idle') {
      void probeLedger();
    }
  });

  async function submitLedger(): Promise<void> {
    if (ledgerBusy || ledgerState !== 'available') return;
    if (!ledgerNetwork) {
      ledgerError = 'Choose an EVM network first.';
      return;
    }
    if (!ledgerPath) {
      ledgerError = 'Enter a derivation path.';
      return;
    }
    ledgerBusy = true;
    ledgerError = '';
    try {
      const account = await ledgerImportEvmAccount({
        network: ledgerNetwork,
        path: ledgerPath,
        display: displayOnDevice,
        label: ledgerLabel.trim() || undefined,
      });
      pushInfo('Account added');
      onadded?.(account);
      open = false;
    } catch (e) {
      ledgerError = describeIpcError(e).message;
    } finally {
      ledgerBusy = false;
    }
  }
</script>

<Dialog
  bind:open
  title="Add Account"
  description="Derive an account from your seed, track a watch-only address, or import a Ledger address."
  size="lg"
>
  <Segmented options={TABS} bind:value={tab} ariaLabel="Account type" />

  {#if tab === 'derived'}
    <div class="tab-body" data-testid="tab-derived">
      <Select
        id="add-derived-network"
        label="Network"
        options={networkOptions}
        bind:value={derivedNetwork}
      />
      <p class="hint" data-testid="derived-next-index">
        Next derivation index: <span class="mono">{nextIndex}</span>
      </p>
      <p class="hint">
        Each new account uses the next BIP-44 index for the selected network and is derived from
        your vault seed.
      </p>
      {#if derivedError}
        <div data-testid="derived-error">
          <Callout tone="error" title="Couldn't create account">{derivedError}</Callout>
        </div>
      {/if}
      <div class="actions">
        <Button
          variant="primary"
          label="Create Account"
          busy={derivedBusy}
          disabled={!derivedNetwork}
          onclick={() => void submitDerived()}
        />
      </div>
    </div>
  {:else if tab === 'watch-only'}
    <div class="tab-body" data-testid="tab-watch-only">
      <Select id="add-watch-network" label="Network" options={networkOptions} bind:value={woNetwork} />
      <Field
        id="add-watch-address"
        label="Address"
        placeholder="Paste the address to track"
        autocomplete="off"
        bind:value={woAddress}
      />
      <Field id="add-watch-label" label="Label (optional)" bind:value={woLabel} />
      <p class="hint">
        Watch-only accounts show balances and history but can never send or sign.
      </p>
      {#if woError}
        <div data-testid="watch-only-error">
          <Callout tone="error" title="Couldn't add watch-only account">{woError}</Callout>
        </div>
      {/if}
      <div class="actions">
        <Button
          variant="primary"
          label="Add Watch-Only Account"
          busy={woBusy}
          disabled={!woNetwork || !woAddress.trim()}
          onclick={() => void submitWatchOnly()}
        />
      </div>
    </div>
  {:else}
    <div class="tab-body" data-testid="tab-ledger">
      <div data-testid="ledger-l2-note">
        <Callout tone="info" title="Ledger L2 is read-only">
          {'Ledger L2 accounts are read-only — balances and history are live, but hardware signing is not implemented yet.'}
        </Callout>
      </div>

      {#if ledgerState === 'probing' || ledgerState === 'idle'}
        <div class="ledger-status" data-testid="ledger-probing" role="status">
          <Spinner size={16} />
          <span>Checking for a Ledger device…</span>
        </div>
      {:else if ledgerState === 'unavailable'}
        <div data-testid="ledger-unavailable">
          <Callout tone="warn" title="No Ledger detected">
            Connect your Ledger, unlock it with your PIN, and open the Ethereum app, then check
            again.
          </Callout>
          <div class="actions">
            <Button variant="secondary" label="Check device" onclick={() => void probeLedger()} />
          </div>
        </div>
      {:else if ledgerState === 'error'}
        <div data-testid="ledger-probe-error">
          <Callout tone="error" title="Ledger probe failed">{ledgerError}</Callout>
          <div class="actions">
            <Button variant="secondary" label="Check device" onclick={() => void probeLedger()} />
          </div>
        </div>
      {:else}
        <div class="ledger-connected" data-testid="ledger-available">
          <Badge tone="verified" label="Device connected" />
        </div>
        {#if ledgerNetworks.length === 0}
          <p class="hint">No EVM networks are configured for Ledger import.</p>
        {:else}
          <Select
            id="ledger-network"
            label="EVM Network"
            options={ledgerNetworkOptions}
            bind:value={ledgerNetwork}
          />
          <Select
            id="ledger-path-preset"
            label="Derivation path"
            options={ledgerPathOptions}
            bind:value={ledgerPathPreset}
          />
          {#if ledgerPathPreset === 'custom'}
            <Field
              id="ledger-custom-path"
              label="Custom derivation path"
              placeholder="m/44'/60'/0'/0/0"
              autocomplete="off"
              bind:value={customPath}
            />
          {/if}
          <Switch
            id="ledger-display"
            label="Confirm on device screen"
            description="Show the address on your Ledger before importing."
            bind:checked={displayOnDevice}
          />
          <Field id="ledger-label" label="Label (optional)" bind:value={ledgerLabel} />
        {/if}
      {/if}

      {#if ledgerError && ledgerState !== 'error'}
        <div data-testid="ledger-error">
          <Callout tone="error" title="Couldn't import Ledger account">{ledgerError}</Callout>
        </div>
      {/if}

      {#if ledgerState === 'available' && ledgerNetworks.length > 0}
        <div class="actions">
          <Button
            variant="primary"
            label="Import Address"
            busy={ledgerBusy}
            disabled={!ledgerNetwork || !ledgerPath}
            onclick={() => void submitLedger()}
          />
        </div>
      {/if}
    </div>
  {/if}
</Dialog>

<style>
  .tab-body {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .hint {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .mono {
    font-family: var(--g-font-mono);
    color: var(--g-text-primary);
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    margin-block-start: var(--g-space-4);
  }
  .ledger-status {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .ledger-connected {
    display: flex;
    align-items: center;
  }
  @media (max-width: 599px) {
    .actions {
      justify-content: stretch;
    }
  }
</style>
