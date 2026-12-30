<script lang="ts">
  import TrustChip from '$lib/trust/TrustChip.svelte';
  import { openEvidence } from '$lib/shell/inspector.svelte';
  import { chainLabel } from '$lib/capabilities/matrix';
  import type { ChainId } from '$lib/wallet/walletModel';
  import { sendChipFor } from '$lib/wallet/walletModel';
  import {
    CHAIN_NAME,
    CHAIN_SYMBOL,
    SEND_CHAIN_ORDER,
    sendSelectable,
  } from '../sendModel';
  import type { SendTokenOption } from '../sendFlow.svelte';

  let {
    currentChain = null,
    tokens = [],
    onselect,
    onselecttoken,
  }: {
    currentChain?: ChainId | null;
    tokens?: SendTokenOption[];
    onselect: (chain: ChainId) => void;
    onselecttoken: (token: SendTokenOption) => void;
  } = $props();
</script>

<section class="step-panel" data-testid="step-asset">
  <h2 class="question">Which asset are you sending?</h2>

  <ul class="asset-list" aria-label="Native assets">
    {#each SEND_CHAIN_ORDER as item (item)}
      {@const fact = sendChipFor(item)}
      {@const selectable = sendSelectable(fact)}
      <li
        class="asset-row"
        class:selected={currentChain === item && tokens.length === 0}
        data-testid="asset-row-{item}"
      >
        <button
          type="button"
          class="asset-select"
          data-testid="asset-{item}"
          disabled={!selectable}
          onclick={() => onselect(item)}
        >
          <span class="asset-name">{CHAIN_NAME[item]}</span>
          <span class="asset-symbol">{CHAIN_SYMBOL[item]}</span>
        </button>
        <TrustChip {fact} chain={chainLabel(item)} onopen={openEvidence} />
      </li>
    {/each}
  </ul>

  {#if tokens.length > 0}
    <div class="token-group" data-testid="token-asset-list">
      <h3 class="group-title">ERC-20 tokens</h3>
      <ul class="asset-list">
        {#each tokens as token (`${token.network}:${token.address.toLowerCase()}`)}
          <li class="asset-row" data-testid="token-asset-row-{token.address.toLowerCase()}">
            <button
              type="button"
              class="asset-select"
              data-testid="token-asset-{token.address.toLowerCase()}"
              onclick={() => onselecttoken(token)}
            >
              <span class="asset-name">{token.symbol}</span>
              <span class="asset-symbol">{token.name} · {token.network} · {token.address.slice(0, 6)}…{token.address.slice(-4)}</span>
            </button>
          </li>
        {/each}
      </ul>
    </div>
  {/if}
</section>

<style>
  .step-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .question {
    margin: 0;
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .asset-list {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
  }
  .asset-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-12);
    padding-block: var(--g-space-12);
    border-block-end: 1px solid var(--g-hairline);
  }
  .asset-row.selected {
    background: var(--g-surface-1);
  }
  .asset-select {
    display: flex;
    align-items: baseline;
    gap: var(--g-space-8);
    flex: 1;
    padding: 0;
    background: transparent;
    border: none;
    color: var(--g-text-primary);
    text-align: start;
    cursor: pointer;
  }
  .asset-select:disabled {
    color: var(--g-text-tertiary);
    cursor: not-allowed;
  }
  .asset-select:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .asset-name {
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-weight: var(--g-weight-medium);
  }
  .asset-symbol {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .token-group {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .group-title {
    margin: 0;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-secondary);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .link {
    color: var(--g-accent);
    font-weight: var(--g-weight-medium);
  }
  p {
    margin: 0;
  }
</style>
