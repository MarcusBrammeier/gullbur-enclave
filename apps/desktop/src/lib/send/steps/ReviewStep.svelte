<script lang="ts">
  import AddressBlock from '$lib/ui/AddressBlock.svelte';
  import TrustChip from '$lib/trust/TrustChip.svelte';
  import { openEvidence } from '$lib/shell/inspector.svelte';
  import { chainLabel } from '$lib/capabilities/matrix';
  import type { ChainId } from '$lib/wallet/walletModel';
  import { sendChipFor } from '$lib/wallet/walletModel';
  import { OFFLINE_BLOCK_TEXT } from '../sendModel';
  import './reviewStep.css';

  let {
    chain,
    network = '',
    from = '',
    to = '',
    amount = '',
    symbol = '',
    fee = '',
    feeSymbol = '',
    total = '',
    feeLevel = 'medium',
    assetKind = 'native',
    token = '',
    digestText = 'Bound at confirmation',
    offline = false,
    locked = false,
    watchOnly = false,
    hardware = false,
    testnetBlocked = false,
    onback,
    onsign,
  }: {
    chain: ChainId;
    network?: string;
    from?: string;
    to?: string;
    amount?: string;
    symbol?: string;
    fee?: string;
    feeSymbol?: string;
    total?: string;
    feeLevel?: string;
    assetKind?: 'native' | 'erc20';
    token?: string;
    digestText?: string;
    offline?: boolean;
    locked?: boolean;
    watchOnly?: boolean;
    hardware?: boolean;
    testnetBlocked?: boolean;
    onback: () => void;
    onsign: () => void;
  } = $props();

  let signDisabled = $derived(offline || locked || watchOnly || hardware || testnetBlocked);
  let feeUnit = $derived(feeSymbol || symbol);
</script>

<section class="review-step" data-testid="step-review">
  <h2 class="question">Review before you sign</h2>

  <div class="review-card" data-testid="review-card">
    <div class="review-chain">
      <span class="chain-label">{chainLabel(chain)}</span>
      <TrustChip fact={sendChipFor(chain)} chain={chainLabel(chain)} onopen={openEvidence} />
    </div>
    <div class="review-row">
      <span class="label">Network</span>
      <span class="review-value" data-testid="review-network">{network}</span>
    </div>
    <div class="review-row">
      <span class="label">Asset</span>
      <span class="review-value" data-testid="review-asset">
        {symbol}{#if assetKind === 'erc20' && token} <span class="mono token-address">{token}</span>{/if}
      </span>
    </div>
    <div class="review-row">
      <span class="label">From</span>
      <div class="address-wrap" data-testid="review-from">
        <AddressBlock address={from} />
      </div>
    </div>
    <div class="review-row">
      <span class="label">To</span>
      <div class="address-wrap" data-testid="review-to">
        <AddressBlock address={to} />
      </div>
    </div>
    <div class="review-row">
      <span class="label">Amount</span>
      <span class="review-value">
        <span data-testid="review-amount">{amount}</span>
        <span class="unit">{symbol}</span>
      </span>
    </div>
    <div class="review-row">
      <span class="label">Fee ({feeLevel})</span>
      <span class="review-value" data-testid="review-fee">{fee} {feeUnit}</span>
    </div>
    <div class="review-row">
      <span class="label">Total</span>
      <span class="review-value" data-testid="review-total">{total} {symbol}</span>
    </div>
    <div class="review-row">
      <span class="label">Digest</span>
      <span class="review-value mono" data-testid="review-digest">{digestText}</span>
    </div>
  </div>

  {#if offline}
    <p class="inline-error" role="alert" data-testid="offline-block">{OFFLINE_BLOCK_TEXT}</p>
  {/if}

  <div class="actions">
    <button
      type="button"
      class="btn secondary"
      data-testid="review-back"
      disabled={locked}
      onclick={onback}
    >
      Back
    </button>
    <button
      type="button"
      class="btn primary"
      data-testid="review-sign"
      disabled={signDisabled}
      onclick={onsign}
    >
      Review &amp; Sign
    </button>
  </div>
</section>
