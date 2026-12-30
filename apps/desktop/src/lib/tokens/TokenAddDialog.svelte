<script lang="ts">
  /**
   * Add-token Dialog — pick an EVM network, enter an ERC-20 contract address,
   * read its metadata via `vault.token_metadata` (beta-guarded for mainnet)
   * and save it to the local watch list.
   */
  import { Button, Dialog, Field, Select } from '$lib/ui';
  import { tokenMetadata, vault } from '$lib/vault.svelte';
  import { guardMainnetAction } from '$lib/beta/betaGate.svelte';
  import type { NetworkSpec, TokenMetadata } from '$lib/types';
  import {
    isEvmNetwork,
    isValidTokenAddress,
    tokenNetworkLabel,
    type SavedToken,
  } from './tokenModel';
  import { addToken, hasToken } from './tokenStore.svelte';

  let {
    open = $bindable(false),
    onadded,
  }: {
    open?: boolean;
    onadded?: (token: SavedToken) => void;
  } = $props();

  let evmNetworks = $derived(
    (vault.networks ?? []).filter((net: NetworkSpec) => isEvmNetwork(net.id)),
  );
  let networkOptions = $derived(
    evmNetworks.map((net: NetworkSpec) => ({ value: net.id, label: net.name ?? net.id })),
  );

  let addNetwork = $state('');
  let addAddress = $state('');
  let lookupBusy = $state(false);
  let error = $state('');
  let preview = $state<TokenMetadata | null>(null);

  $effect(() => {
    if (!addNetwork && evmNetworks.length > 0) {
      addNetwork = evmNetworks[0].id;
    }
  });

  $effect(() => {
    if (!open) {
      addAddress = '';
      preview = null;
      error = '';
      lookupBusy = false;
    }
  });

  // Changing the network (or contract address) invalidates a preview read for
  // the previous target — never let Save add metadata for the wrong network.
  $effect(() => {
    addNetwork;
    addAddress;
    preview = null;
    error = '';
    lookupBusy = false;
  });

  async function lookup(): Promise<void> {
    if (lookupBusy) return;
    error = '';
    preview = null;
    const network = addNetwork.trim();
    const address = addAddress.trim();
    if (!network) {
      error = 'Choose an EVM network.';
      return;
    }
    if (!isValidTokenAddress(address)) {
      error = 'Enter a token contract address (0x followed by 40 hex characters).';
      return;
    }
    if (hasToken(network, address)) {
      error = `This contract is already in your token list on ${tokenNetworkLabel(network, vault.networks)}.`;
      return;
    }
    lookupBusy = true;
    try {
      const allowed = await guardMainnetAction(network);
      if (!allowed) return;
      const metadata = await tokenMetadata(network, address);
      if (!open) return;
      // Ignore a stale response if the network/address changed mid-lookup.
      if (addNetwork.trim() !== network || addAddress.trim() !== address) return;
      preview = metadata;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e ?? 'Could not read token metadata.');
    } finally {
      lookupBusy = false;
    }
  }

  function save(): void {
    if (!preview) return;
    error = '';
    const saved = addToken(addNetwork, preview);
    if (!saved) {
      error = `${preview.symbol} is already in your token list on ${tokenNetworkLabel(addNetwork, vault.networks)}.`;
      return;
    }
    onadded?.(saved);
    open = false;
  }
</script>

<Dialog
  bind:open
  title="Add token"
  description="Read the ERC-20 metadata from the contract, then add it to your local watch list."
  size="md"
>
  <div class="add-token" data-testid="token-add-dialog">
    <Select
      id="token-add-network"
      label="Network"
      options={networkOptions}
      bind:value={addNetwork}
    />
    <Field
      id="token-add-address"
      label="Token contract address"
      bind:value={addAddress}
      placeholder="0x…"
      helper="ERC-20 contract on the selected EVM network."
    />

    <div class="actions">
      <Button
        variant="secondary"
        label={lookupBusy ? 'Reading contract…' : 'Look up token'}
        busy={lookupBusy}
        disabled={!addNetwork || !addAddress.trim()}
        onclick={() => void lookup()}
      />
    </div>

    {#if error}
      <p class="error" role="alert" data-testid="token-add-error">{error}</p>
    {/if}

    {#if preview}
      <div class="preview" data-testid="token-add-preview" role="status">
        <span class="label">Contract metadata</span>
        <span class="row"><span class="k">Name</span><span class="v">{preview.name}</span></span>
        <span class="row"><span class="k">Symbol</span><span class="v">{preview.symbol}</span></span>
        <span class="row"><span class="k">Decimals</span><span class="v">{preview.decimals}</span></span>
        <span class="row"><span class="k">Address</span><span class="v mono">{preview.address}</span></span>
      </div>
    {/if}

    <div class="actions end">
      <Button variant="secondary" label="Cancel" onclick={() => (open = false)} />
      <Button variant="primary" label="Save token" disabled={!preview} onclick={save} />
    </div>
  </div>
</Dialog>

<style>
  .add-token {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .actions.end {
    justify-content: flex-end;
    padding-block-start: var(--g-space-8);
    border-block-start: 1px solid var(--g-hairline);
  }
  .error {
    margin: 0;
    color: var(--g-critical);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    overflow-wrap: anywhere;
  }
  .preview {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .label {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  .row {
    display: flex;
    justify-content: space-between;
    gap: var(--g-space-12);
  }
  .k {
    color: var(--g-text-tertiary);
  }
  .v {
    color: var(--g-text-primary);
    overflow-wrap: anywhere;
    text-align: end;
  }
  .mono {
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
</style>
