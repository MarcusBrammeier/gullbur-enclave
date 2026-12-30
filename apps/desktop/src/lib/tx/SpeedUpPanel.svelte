<script lang="ts">
  /**
   * Speed-up (RBF fee bump) panel — shared by the standalone Capabilities card
   * (`SpeedUpCard`) and the contextual Activity TxInspector.
   *
   * Calls `vault.replace_transaction {network, tx_hex, fee_rate?, broadcast}`.
   * Only unconfirmed RBF-signalling BTC/LTC transactions can be bumped; the
   * vault re-signs a replacement at the higher fee. Broadcast is on by default
   * so the replacement is relayed immediately; turning it off returns the
   * replacement hex for manual broadcast.
   *
   * Contextual mode (`context` prop) pre-fills the network and source account
   * from the pending transaction. The signed raw transaction hex is not part
   * of the history record, so the field stays available for paste (or is
   * pre-filled when the caller already has it).
   */
  import { untrack } from 'svelte';
  import { replaceTransaction } from '$lib/vault.svelte';
  import type { VaultReplaceTransactionResponse } from '$lib/types';
  import {
    RBF_BROADCAST_NOTE,
    RBF_FEE_RATE_HELPER,
    RBF_NETWORKS,
    RBF_NOTE,
    RBF_PENDING_TEXT,
    describeSpeedUpError,
    isRbfNetwork,
    rbfNetworkLabel,
    validateSpeedUpForm,
    type SpeedUpContext,
  } from './speedUpModel';

  let {
    context = null,
    onreplaced,
  }: {
    context?: SpeedUpContext | null;
    onreplaced?: (result: VaultReplaceTransactionResponse) => void;
  } = $props();

  let network = $state(untrack(() => context?.network ?? 'bitcoin'));
  let txHex = $state(untrack(() => context?.txHex ?? ''));
  let feeRate = $state('');
  let broadcast = $state(true);
  let busy = $state(false);
  let error = $state('');
  let result = $state<VaultReplaceTransactionResponse | null>(null);
  let copied = $state('');

  let contextKey = $derived(context ? `${context.network}:${context.txid ?? ''}` : '');
  let lastContextKey = '';

  $effect(() => {
    const key = contextKey;
    if (key === lastContextKey) return;
    lastContextKey = key;
    network = context?.network ?? 'bitcoin';
    txHex = context?.txHex ?? '';
    feeRate = '';
    broadcast = true;
    error = '';
    result = null;
    copied = '';
  });

  let supportedNetwork = $derived(isRbfNetwork(network));
  let networkLabel = $derived(rbfNetworkLabel(network));

  async function submit(): Promise<void> {
    if (busy) return;
    error = '';
    result = null;
    copied = '';
    const check = validateSpeedUpForm({ network, tx_hex: txHex, fee_rate: feeRate, broadcast });
    if (!check.ok) {
      error = check.error;
      return;
    }
    const request = check.request;
    busy = true;
    try {
      const accountIndex = context?.accountIndex;
      result = await replaceTransaction({
        network: request.network,
        tx_hex: request.tx_hex,
        ...(request.fee_rate !== undefined ? { fee_rate: request.fee_rate } : {}),
        broadcast: request.broadcast,
        ...(typeof accountIndex === 'number' ? { account_index: accountIndex } : {}),
      });
      onreplaced?.(result);
    } catch (e) {
      error = describeSpeedUpError(e);
    } finally {
      busy = false;
    }
  }

  async function copyTxid(): Promise<void> {
    const txid = result?.txid;
    if (!txid) return;
    try {
      await navigator.clipboard.writeText(txid);
      copied = 'txid';
    } catch {
      copied = '';
    }
  }

  async function copyHex(): Promise<void> {
    const hex = result?.replacement_tx_hex;
    if (!hex) return;
    try {
      await navigator.clipboard.writeText(hex);
      copied = 'hex';
    } catch {
      copied = '';
    }
  }
</script>

<div
  class="speedup-panel"
  class:contextual={!!context}
  data-testid="speedup-panel"
  data-mode={context ? 'contextual' : 'standalone'}
>
  <svelte:element this={context ? 'h3' : 'h2'} class="panel-title">Speed up transaction</svelte:element>
  {#if context}
    <p class="lede">
      Replace this unconfirmed {networkLabel} transaction with a higher-fee version (RBF fee bump).
      The vault rebuilds and re-signs it; your keys never leave it.
    </p>
  {:else}
    <p class="lede">
      Replace an unconfirmed Bitcoin or Litecoin transaction with a higher-fee version (RBF fee
      bump). The vault rebuilds and re-signs the transaction; your keys never leave it.
    </p>
  {/if}

  <p class="note" data-testid="speedup-rbf-note">{RBF_NOTE}</p>

  {#if context}
    <dl class="context-facts" data-testid="speedup-context">
      <div class="context-row">
        <dt>Network</dt>
        <dd data-testid="speedup-context-network">{networkLabel}</dd>
      </div>
      {#if context.accountLabel || context.from}
        <div class="context-row">
          <dt>Source account</dt>
          <dd data-testid="speedup-context-account">
            {context.accountLabel ?? ''}
            {#if context.from}
              <code class="mono address">{context.from}</code>
            {/if}
          </dd>
        </div>
      {/if}
      {#if context.txid}
        <div class="context-row">
          <dt>Original txid</dt>
          <dd><code class="mono address">{context.txid}</code></dd>
        </div>
      {/if}
    </dl>
  {/if}

  <div class="form">
    {#if !context}
      <div class="field">
        <label for="speedup-network">Network</label>
        <select id="speedup-network" data-testid="speedup-network" bind:value={network}>
          {#each RBF_NETWORKS as entry (entry.id)}
            <option value={entry.id}>{entry.label}</option>
          {/each}
        </select>
      </div>
    {/if}

    <div class="field">
      <label for="speedup-tx-hex">Transaction hex</label>
      <textarea
        id="speedup-tx-hex"
        data-testid="speedup-tx-hex"
        rows="4"
        bind:value={txHex}
        placeholder="020000000001…"
      ></textarea>
      <p class="helper">
        {#if context}
          Paste the signed raw transaction hex of this pending transaction.
        {:else}
          Signed raw transaction hex of the unconfirmed transaction to bump.
        {/if}
      </p>
    </div>

    <div class="field">
      <label for="speedup-fee-rate">Fee rate (sat/vB, optional)</label>
      <input
        id="speedup-fee-rate"
        type="text"
        inputmode="decimal"
        autocomplete="off"
        data-testid="speedup-fee-rate"
        bind:value={feeRate}
        placeholder="e.g. 12.5"
      />
      <p class="helper">{RBF_FEE_RATE_HELPER}</p>
    </div>

    <div class="field">
      <label class="checkbox-row">
        <input type="checkbox" data-testid="speedup-broadcast" bind:checked={broadcast} />
        <span>Broadcast replacement</span>
      </label>
      <p class="helper">{RBF_BROADCAST_NOTE}</p>
    </div>

    {#if !supportedNetwork}
      <p class="error" role="alert" data-testid="speedup-network-error">
        Only Bitcoin and Litecoin transactions can be bumped with RBF.
      </p>
    {/if}

    <div class="actions">
      <button
        type="button"
        class="btn primary"
        data-testid="speedup-submit"
        aria-busy={busy ? 'true' : undefined}
        disabled={busy || !txHex.trim() || !supportedNetwork}
        onclick={() => void submit()}
      >
        {busy ? 'Replacing…' : 'Speed up transaction'}
      </button>
    </div>
  </div>

  {#if busy}
    <p class="pending" role="status" data-testid="speedup-pending">{RBF_PENDING_TEXT}</p>
  {/if}

  {#if error}
    <p class="error" role="alert" data-testid="speedup-error">{error}</p>
  {/if}

  {#if result}
    <div class="result" data-testid="speedup-result">
      <div class="result-head">
        <span class="result-label">Replacement</span>
        <span class="chip" data-testid="speedup-broadcasted">
          {result.broadcasted ? 'Broadcast' : 'Not broadcast'}
        </span>
      </div>

      {#if result.broadcasted}
        <p class="result-note" data-testid="speedup-broadcast-note">
          The replacement transaction was broadcast to the network.
        </p>
      {:else}
        <p class="result-note" data-testid="speedup-broadcast-note">
          The replacement was not broadcast. Copy the replacement hex and broadcast it yourself.
        </p>
      {/if}

      {#if result.txid}
        <div class="result-block">
          <span class="result-label">Replacement txid</span>
          <div class="copy-row">
            <code class="result-value mono" data-testid="speedup-txid">{result.txid}</code>
            <button
              type="button"
              class="btn secondary"
              data-testid="speedup-copy-txid"
              onclick={() => void copyTxid()}
            >
              {copied === 'txid' ? 'Copied' : 'Copy'}
            </button>
          </div>
        </div>
      {/if}

      <div class="result-block">
        <span class="result-label">Replacement transaction hex</span>
        <div class="copy-row">
          <code class="result-value mono" data-testid="speedup-replacement-hex">
            {result.replacement_tx_hex}
          </code>
          <button
            type="button"
            class="btn secondary"
            data-testid="speedup-copy-hex"
            onclick={() => void copyHex()}
          >
            {copied === 'hex' ? 'Copied' : 'Copy'}
          </button>
        </div>
      </div>
    </div>
  {/if}
</div>

<style>
  .speedup-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    min-inline-size: 0;
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
  }
  .panel-title {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
  }
  .contextual .panel-title {
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  .lede {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .note {
    margin: 0;
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .context-facts {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    margin: 0;
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
  }
  .context-row {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .context-row dt {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  .context-row dd {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    min-inline-size: 0;
  }
  .address {
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-secondary);
    overflow-wrap: anywhere;
  }
  .form {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  label {
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-secondary);
  }
  input[type='text'] {
    block-size: var(--g-control-md);
    padding: 0 var(--g-space-12);
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  input[type='text']:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  select,
  textarea {
    padding: 0 var(--g-space-12);
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    font-size: var(--g-type-body-size);
    font-family: inherit;
  }
  select {
    block-size: var(--g-control-md);
  }
  textarea {
    padding: var(--g-space-8) var(--g-space-12);
    resize: vertical;
    font-family: var(--g-font-mono, monospace);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  select:focus-visible,
  textarea:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .checkbox-row {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-normal);
    cursor: pointer;
  }
  .checkbox-row input {
    accent-color: var(--g-accent);
  }
  .helper {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .actions {
    display: flex;
    gap: var(--g-space-8);
  }
  .btn {
    min-block-size: var(--g-control-md);
    padding-inline: var(--g-space-16);
    border-radius: var(--g-radius-input);
    border: none;
    font-family: var(--g-font-sans);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      border-color var(--g-dur-fast) var(--g-ease-std),
      opacity var(--g-dur-fast) var(--g-ease-std);
  }
  .btn:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }
  .btn.primary {
    background: var(--g-accent);
    color: var(--g-accent-text);
    font-weight: var(--g-weight-semibold);
  }
  .btn.primary:hover:not(:disabled) {
    background: var(--g-accent-hover);
  }
  .btn.primary:active:not(:disabled) {
    background: var(--g-accent-pressed);
    transform: translateY(1px);
  }
  .btn.secondary {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border: 1px solid var(--g-hairline);
    flex: none;
  }
  .btn.secondary:hover:not(:disabled) {
    background: var(--g-surface-hover);
  }
  .error {
    margin: 0;
    color: var(--g-critical);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .pending {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .result {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .result-head {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex-wrap: wrap;
  }
  .result-label {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  .chip {
    padding: var(--g-space-4) var(--g-space-8);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-chip);
    color: var(--g-text-primary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  .result-note {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .result-block {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .copy-row {
    display: flex;
    align-items: flex-start;
    gap: var(--g-space-8);
    min-inline-size: 0;
  }
  .result-value {
    flex: 1 1 auto;
    min-inline-size: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: var(--g-font-mono, monospace);
  }
  @media (max-width: 599px) {
    .btn {
      min-block-size: var(--g-control-lg);
    }
    .copy-row {
      flex-direction: column;
      align-items: stretch;
    }
  }
</style>
