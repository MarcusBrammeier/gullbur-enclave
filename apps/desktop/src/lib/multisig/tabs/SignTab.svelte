<script lang="ts">
  /**
   * Multisig · Sign PSBT tab — partially signs the PSBT with the key at
   * `account_index` (`vault.sign_multisig_psbt`, approval-gated). The signed
   * PSBT is handed to the page so Finalize & broadcast is prefilled.
   */
  import { Button, CopyButton, Select } from '$lib/ui';
  import { signMultisigPsbt } from '$lib/vault.svelte';
  import {
    MULTISIG_COSIGNER_NOTE,
    MULTISIG_NETWORKS,
    describeMultisigError,
    validateSignForm,
  } from '../multisigModel';

  let {
    psbt = $bindable(''),
    network = $bindable('bitcoin'),
    onsigned,
    oncontinue,
  }: {
    psbt?: string;
    network?: string;
    onsigned?: (payload: { network: string; psbt_hex: string }) => void;
    oncontinue?: () => void;
  } = $props();

  const NETWORK_OPTIONS = MULTISIG_NETWORKS.map((option) => ({
    value: option.id,
    label: option.label,
  }));

  let signAccountIndex = $state('0');
  let signBusy = $state(false);
  let signError = $state('');
  let signResult = $state<{ psbt_hex: string } | null>(null);

  async function submitSign(): Promise<void> {
    if (signBusy) return;
    signError = '';
    signResult = null;
    const check = validateSignForm({
      network,
      psbtHex: psbt,
      accountIndex: signAccountIndex,
    });
    if (!check.ok) {
      signError = check.error;
      return;
    }
    signBusy = true;
    try {
      const result = await signMultisigPsbt(check.request);
      signResult = result;
      psbt = result.psbt_hex;
      onsigned?.({ network: check.request.network, psbt_hex: result.psbt_hex });
    } catch (e) {
      signError = describeMultisigError(e, 'Could not sign PSBT.');
    } finally {
      signBusy = false;
    }
  }
</script>

<div class="ms-tab" data-testid="multisig-sign-form">
  <p class="ms-helper">{MULTISIG_COSIGNER_NOTE}</p>

  <div class="ms-form">
    <Select id="multisig-sign-network" label="PSBT network" options={NETWORK_OPTIONS} bind:value={network} />
    <p class="ms-helper">Used for signing, finalizing and broadcasting this PSBT.</p>

    <div class="ms-field">
      <label for="multisig-sign-psbt">PSBT hex to sign</label>
      <textarea
        id="multisig-sign-psbt"
        data-testid="multisig-sign-psbt"
        rows="4"
        bind:value={psbt}
        placeholder="70736274ff…"
      ></textarea>
    </div>

    <div class="ms-field">
      <label for="multisig-sign-index">Account index</label>
      <input
        id="multisig-sign-index"
        data-testid="multisig-sign-index"
        type="text"
        inputmode="numeric"
        bind:value={signAccountIndex}
      />
      <p class="ms-helper">
        Key index derived from this vault's seed (default 0 = first key). Sign on each cosigner
        device with the same PSBT, then finalize.
      </p>
    </div>

    <div class="ms-actions">
      <Button
        variant="primary"
        label={signBusy ? 'Signing…' : 'Sign PSBT'}
        busy={signBusy}
        onclick={() => void submitSign()}
      />
    </div>
  </div>

  {#if signError}
    <p class="ms-error" role="alert" data-testid="multisig-sign-error">{signError}</p>
  {/if}

  {#if signResult}
    <div class="ms-result" data-testid="multisig-sign-result">
      <p class="ms-success" data-testid="multisig-sign-success">
        PSBT signed. Copy it to the next cosigner device, or continue to finalize once enough
        signatures are collected.
      </p>
      <div class="ms-result-block">
        <span class="ms-result-label">Updated PSBT</span>
        <code class="ms-value ms-mono" data-testid="multisig-sign-result-psbt">
          {signResult.psbt_hex}
        </code>
      </div>
      <div class="ms-actions">
        <CopyButton value={signResult.psbt_hex} label="Copy signed PSBT" />
        {#if oncontinue}
          <Button variant="secondary" label="Continue to Finalize →" onclick={oncontinue} />
        {/if}
      </div>
    </div>
  {/if}
</div>
