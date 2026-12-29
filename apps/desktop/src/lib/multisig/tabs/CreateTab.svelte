<script lang="ts">
  /**
   * Multisig · Create tab — m-of-n P2WSH descriptor creation.
   *
   * The vault canonicalizes the compressed public keys (BIP-67) and returns
   * the plugin `MultisigSpec` with byte-array `pubkeys` / `witness_script`;
   * `multisigSpecHex` converts that wire shape for display, and the created
   * account is handed to the page so Build Spend can preselect it.
   */
  import { Button, Field, Select } from '$lib/ui';
  import { createMultisig } from '$lib/vault.svelte';
  import type { Account, VaultCreateMultisigResponse } from '$lib/types';
  import {
    MULTISIG_NETWORKS,
    describeMultisigError,
    mOfN,
    multisigNetworkLabel,
    multisigSpecHex,
    validateCreateMultisigForm,
    type MultisigDisplaySpec,
  } from '../multisigModel';

  let {
    oncreated,
    oncontinue,
  }: {
    oncreated?: (info: { spec: MultisigDisplaySpec; account: Account }) => void;
    oncontinue?: () => void;
  } = $props();

  const NETWORK_OPTIONS = MULTISIG_NETWORKS.map((option) => ({
    value: option.id,
    label: option.label,
  }));

  let createNetwork = $state('bitcoin');
  let createM = $state('2');
  let createPubkeys = $state('');
  let createLabel = $state('');
  let createBusy = $state(false);
  let createError = $state('');
  let createResult = $state<MultisigDisplaySpec | null>(null);

  async function submitCreate(): Promise<void> {
    if (createBusy) return;
    createError = '';
    createResult = null;
    const check = validateCreateMultisigForm({
      network: createNetwork,
      m: createM,
      pubkeys: createPubkeys,
      label: createLabel,
    });
    if (!check.ok) {
      createError = check.error;
      return;
    }
    createBusy = true;
    try {
      const raw: VaultCreateMultisigResponse = await createMultisig(check.request);
      const spec = multisigSpecHex(raw.spec);
      if (!spec) throw new Error('The vault returned no multisig descriptor.');
      createResult = spec;
      oncreated?.({ spec, account: raw.account });
      createPubkeys = '';
      createLabel = '';
    } catch (e) {
      createError = describeMultisigError(e, 'Could not create multisig.');
    } finally {
      createBusy = false;
    }
  }
</script>

<div class="ms-tab" data-testid="multisig-create-form">
  <div class="ms-form">
    <div class="ms-row">
      <Select
        id="multisig-create-network"
        label="Network"
        options={NETWORK_OPTIONS}
        bind:value={createNetwork}
      />
      <div class="ms-field">
        <label for="multisig-create-m">Required signatures (m)</label>
        <input
          id="multisig-create-m"
          data-testid="multisig-create-m"
          type="text"
          inputmode="numeric"
          bind:value={createM}
        />
      </div>
    </div>

    <div class="ms-field">
      <label for="multisig-create-pubkeys">Public keys (compressed hex, one per line)</label>
      <textarea
        id="multisig-create-pubkeys"
        data-testid="multisig-create-pubkeys"
        rows="4"
        bind:value={createPubkeys}
        placeholder="02…"
      ></textarea>
      <p class="ms-helper">
        One 33-byte compressed public key per line (66 hex characters, starting with 02 or 03).
      </p>
    </div>

    <Field id="multisig-create-label" label="Label (optional)" bind:value={createLabel} />

    <div class="ms-actions">
      <Button
        variant="primary"
        label={createBusy ? 'Creating…' : 'Create multisig'}
        busy={createBusy}
        onclick={() => void submitCreate()}
      />
    </div>
  </div>

  {#if createError}
    <p class="ms-error" role="alert" data-testid="multisig-create-error">{createError}</p>
  {/if}

  {#if createResult}
    <div class="ms-result" data-testid="multisig-create-result">
      <p class="ms-success" data-testid="multisig-create-success">
        Created {mOfN(createResult.m, createResult.n)} multisig on
        {multisigNetworkLabel(createResult.network)}.
      </p>
      <div class="ms-result-block">
        <span class="ms-result-label">Address</span>
        <code class="ms-value ms-mono" data-testid="multisig-create-address">{createResult.address}</code>
      </div>
      <div class="ms-result-block">
        <span class="ms-result-label">Witness script</span>
        <code class="ms-value ms-mono" data-testid="multisig-create-witness">{createResult.witness_script}</code>
      </div>
      <div class="ms-result-block">
        <span class="ms-result-label">Public keys</span>
        <ul class="ms-pubkeys" data-testid="multisig-create-pubkeys-result">
          {#each createResult.pubkeys as pubkey (pubkey)}
            <li>{pubkey}</li>
          {/each}
        </ul>
      </div>
      {#if oncontinue}
        <div class="ms-actions">
          <Button variant="secondary" label="Continue to Build Spend →" onclick={oncontinue} />
        </div>
      {/if}
    </div>
  {/if}
</div>
