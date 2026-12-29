<script lang="ts">
  /**
   * Read-only contract call card (Tools `/tools#contract`).
   *
   * Sends `vault.eth_call {network, to, data?}` (Open, read-only) and shows the
   * raw hex result in 32-byte word chunks with a best-effort Raw / UTF-8 /
   * uint256 decode toggle. Nothing is signed or broadcast. Mainnet calls are
   * pre-guarded with `guardMainnetAction` so the beta warning opens before the
   * backend's -32001 gate.
   */
  import { Button, Callout, Card, CopyButton, Field, Segmented, Select } from '$lib/ui';
  import { vault, ethCall } from '$lib/vault.svelte';
  import { guardMainnetAction } from '$lib/beta/betaGate.svelte';
  import type { NetworkSpec } from '$lib/types';
  import { isEvmNetwork, isValidEvmAddress } from './tokenModel';
  import {
    CONTRACT_CALL_DECODE_MODES,
    formatContractResult,
    formatHexWords,
    hexByteLength,
    hexWordCount,
    isValidContractCallData,
    type ContractCallDecodeMode,
  } from './contractCallModel';

  let network = $state('');
  let to = $state('');
  let data = $state('');
  let busy = $state(false);
  let error = $state('');
  let result = $state('');
  let decodeMode = $state('raw');

  let evmNetworks = $derived(
    vault.networks.filter((net: NetworkSpec) => isEvmNetwork(net.id)),
  );
  let networkOptions = $derived(
    evmNetworks.map((net: NetworkSpec) => ({ value: net.id, label: net.name ?? net.id })),
  );

  let callData = $derived(data.trim());
  let dataValid = $derived(!callData || isValidContractCallData(callData));
  let dataWords = $derived(callData && dataValid ? formatHexWords(callData) : []);
  let resultLines = $derived(
    result ? formatContractResult(result, decodeMode as ContractCallDecodeMode) : [],
  );
  let resultBytes = $derived(result ? hexByteLength(result) : 0);
  let resultWords = $derived(result ? hexWordCount(result) : 0);

  $effect(() => {
    if (!network && evmNetworks.length > 0) {
      network = evmNetworks[0].id;
    }
  });

  async function submit(): Promise<void> {
    if (busy) return;
    error = '';
    result = '';
    const net = network.trim();
    const target = to.trim();
    if (!net) {
      error = 'Choose an EVM network.';
      return;
    }
    if (!isValidEvmAddress(target)) {
      error = 'Enter a contract address (0x followed by 40 hex characters).';
      return;
    }
    const payload = data.trim();
    if (payload && !isValidContractCallData(payload)) {
      error = 'Call data must be 0x-prefixed hex.';
      return;
    }
    const allowed = await guardMainnetAction(net);
    if (!allowed) return;
    busy = true;
    try {
      result = await ethCall(net, target, payload);
      decodeMode = 'raw';
    } catch (e) {
      error = e instanceof Error ? e.message : String(e ?? 'Contract call failed.');
    } finally {
      busy = false;
    }
  }
</script>

<section class="contract-call" data-testid="contract-call-card" aria-label="Contract call">
  <Card
    title="Contract call"
    lede="Read-only call into a contract on an EVM network. Nothing is signed or broadcast; return data is chunked into 32-byte words."
  >
    <div class="form">
      <Select
        id="contract-call-network"
        label="Network"
        options={networkOptions}
        bind:value={network}
        helper="Any EVM network; mainnet calls ask for beta confirmation first."
      />
      <Field
        id="contract-call-to"
        label="Contract address"
        bind:value={to}
        placeholder="0x…"
        helper="40 hex characters after 0x."
      />
      <Field
        id="contract-call-data"
        label="Call data (hex, optional)"
        bind:value={data}
        placeholder="0x313ce567"
        helper="0x-prefixed calldata, for example a function selector."
      />

      {#if dataWords.length > 0}
        <div class="data-preview" data-testid="contract-call-data-preview">
          <span class="preview-label">
            Calldata · {hexByteLength(callData)} bytes · {hexWordCount(callData)} word(s)
          </span>
          <pre class="words mono" data-testid="contract-call-data-words">{#each dataWords as line, index (index)}<span
                class="word"
                data-testid="contract-call-data-word"
              >{line}</span>{/each}</pre>
        </div>
      {:else if callData && !dataValid}
        <p class="hint error" role="alert" data-testid="contract-call-data-error">
          Call data must be 0x-prefixed hex.
        </p>
      {/if}

      <div class="actions">
        <Button
          variant="primary"
          label={busy ? 'Calling…' : 'Call contract'}
          busy={busy}
          disabled={!network || !to.trim()}
          onclick={() => void submit()}
        />
      </div>
    </div>

    {#if error}
      <div data-testid="contract-call-error">
        <Callout tone="error">
          <p>{error}</p>
        </Callout>
      </div>
    {/if}

    {#if result}
      <div class="result" data-testid="contract-call-result-card">
        <div class="result-head">
          <div class="result-title">
            <span class="result-label">Return data</span>
            <span class="result-meta" data-testid="contract-call-result-meta">
              {resultBytes} bytes · {resultWords} word(s)
            </span>
          </div>
          <CopyButton value={result} label="Copy hex" ariaLabel="Copy return data" />
        </div>

        <Segmented
          options={[...CONTRACT_CALL_DECODE_MODES]}
          bind:value={decodeMode}
          ariaLabel="Return data view"
        />

        {#if resultLines.length > 0}
          <pre class="result-value mono" data-testid="contract-call-result">{#each resultLines as line, index (index)}<span
                class="word"
                data-testid="contract-call-result-line"
              >{line}</span>{/each}</pre>
        {:else}
          <p class="result-empty" data-testid="contract-call-result-empty">
            The contract returned no data.
          </p>
        {/if}
      </div>
    {/if}
  </Card>
</section>

<style>
  .contract-call {
    min-inline-size: 0;
  }
  .form {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .data-preview {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
  }
  .preview-label {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  .words {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    overflow-wrap: anywhere;
  }
  .word {
    display: block;
    white-space: pre-wrap;
  }
  .actions {
    display: flex;
    gap: var(--g-space-8);
  }
  .hint {
    margin: 0;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-tertiary);
  }
  .error {
    color: var(--g-critical);
  }
  .result {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    min-inline-size: 0;
  }
  .result-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--g-space-8);
    flex-wrap: wrap;
  }
  .result-title {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  .result-label {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  .result-meta {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-variant-numeric: tabular-nums;
  }
  .result-value {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    padding: var(--g-space-8);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    overflow-wrap: anywhere;
    max-block-size: 240px;
    overflow-y: auto;
  }
  .result-empty {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .mono {
    font-family: var(--g-font-mono);
  }
</style>
