<script lang="ts">
  /**
   * Multisig · Finalize & broadcast tab — finalizes the sufficiently signed
   * PSBT into raw tx hex (`vault.finalize_multisig_psbt`, Open), then asks for
   * explicit confirmation before `vault.broadcast_transaction`.
   */
  import { Button, CopyButton, Dialog, Select } from '$lib/ui';
  import { broadcastTransaction, finalizeMultisigPsbt } from '$lib/vault.svelte';
  import {
    MULTISIG_NETWORKS,
    describeMultisigError,
    validateBroadcastForm,
    validateFinalizeForm,
  } from '../multisigModel';

  let {
    psbt = $bindable(''),
    network = $bindable('bitcoin'),
  }: {
    psbt?: string;
    network?: string;
  } = $props();

  const NETWORK_OPTIONS = MULTISIG_NETWORKS.map((option) => ({
    value: option.id,
    label: option.label,
  }));

  let finalizeBusy = $state(false);
  let finalizeError = $state('');
  let txHex = $state('');
  let broadcastBusy = $state(false);
  let broadcastError = $state('');
  let txid = $state('');
  let confirmOpen = $state(false);

  async function submitFinalize(): Promise<void> {
    if (finalizeBusy) return;
    finalizeError = '';
    txHex = '';
    txid = '';
    broadcastError = '';
    const check = validateFinalizeForm({ network, psbtHex: psbt });
    if (!check.ok) {
      finalizeError = check.error;
      return;
    }
    finalizeBusy = true;
    try {
      const result = await finalizeMultisigPsbt(check.request);
      txHex = result.tx_hex;
    } catch (e) {
      finalizeError = describeMultisigError(e, 'Could not finalize PSBT.');
    } finally {
      finalizeBusy = false;
    }
  }

  function openBroadcastConfirm(): void {
    broadcastError = '';
    if (!txHex) {
      broadcastError = 'Finalize the PSBT before broadcasting.';
      return;
    }
    confirmOpen = true;
  }

  async function confirmBroadcast(): Promise<void> {
    if (broadcastBusy) return;
    confirmOpen = false;
    broadcastError = '';
    txid = '';
    const check = validateBroadcastForm({ network, txHex });
    if (!check.ok) {
      broadcastError = check.error;
      return;
    }
    broadcastBusy = true;
    try {
      const result = await broadcastTransaction(check.request);
      txid = result.txid;
    } catch (e) {
      broadcastError = describeMultisigError(e, 'Broadcast failed.');
    } finally {
      broadcastBusy = false;
    }
  }
</script>

<div class="ms-tab" data-testid="multisig-finalize-form">
  <div class="ms-form">
    <Select
      id="multisig-finalize-network"
      label="PSBT network"
      options={NETWORK_OPTIONS}
      bind:value={network}
    />

    <div class="ms-field">
      <label for="multisig-finalize-psbt">PSBT hex to finalize</label>
      <textarea
        id="multisig-finalize-psbt"
        data-testid="multisig-finalize-psbt"
        rows="4"
        bind:value={psbt}
        placeholder="70736274ff…"
      ></textarea>
      <p class="ms-helper">Every input needs at least m signatures.</p>
    </div>

    <div class="ms-actions">
      <Button
        variant="primary"
        label={finalizeBusy ? 'Finalizing…' : 'Finalize PSBT'}
        busy={finalizeBusy}
        onclick={() => void submitFinalize()}
      />
    </div>
  </div>

  {#if finalizeError}
    <p class="ms-error" role="alert" data-testid="multisig-finalize-error">{finalizeError}</p>
  {/if}

  {#if txHex}
    <div class="ms-result" data-testid="multisig-finalize-result">
      <div class="ms-result-block">
        <span class="ms-result-label">Final transaction</span>
        <code class="ms-value ms-mono" data-testid="multisig-tx-hex">{txHex}</code>
      </div>
      <div class="ms-actions">
        <CopyButton value={txHex} label="Copy transaction hex" />
        <Button
          variant="secondary"
          label={broadcastBusy ? 'Broadcasting…' : 'Broadcast transaction'}
          busy={broadcastBusy}
          onclick={openBroadcastConfirm}
        />
      </div>
    </div>
  {/if}

  {#if broadcastError}
    <p class="ms-error" role="alert" data-testid="multisig-broadcast-error">{broadcastError}</p>
  {/if}

  {#if txid}
    <div class="ms-result" data-testid="multisig-broadcast-result">
      <div class="ms-result-block">
        <span class="ms-result-label">Broadcast txid</span>
        <code class="ms-value ms-mono" data-testid="multisig-txid">{txid}</code>
      </div>
      <div class="ms-actions">
        <CopyButton value={txid} label="Copy txid" />
      </div>
    </div>
  {/if}
</div>

<Dialog
  bind:open={confirmOpen}
  title="Broadcast transaction?"
  description={`This sends the finalized transaction to the ${network} network. Broadcasting cannot be undone.`}
  size="sm"
>
  <p class="ms-value ms-mono" data-testid="multisig-broadcast-confirm-tx">{txHex}</p>
  <div class="ms-actions">
    <Button variant="secondary" label="Cancel" onclick={() => (confirmOpen = false)} />
    <Button
      variant="primary"
      label="Confirm broadcast"
      busy={broadcastBusy}
      onclick={() => void confirmBroadcast()}
    />
  </div>
</Dialog>
