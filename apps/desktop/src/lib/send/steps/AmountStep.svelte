<script lang="ts">
  import AmountText from '$lib/ui/AmountText.svelte';
  import Field from '$lib/ui/Field.svelte';
  import Skeleton from '$lib/ui/Skeleton.svelte';
  import { formatFiat } from '$lib/fiat';

  let {
    amount = '',
    error = '',
    balance = '0',
    symbol = '',
    fee = '',
    feeSymbol = '',
    feeError = '',
    isToken = false,
    tokenLoading = false,
    canContinue = false,
    amountFiat = null,
    fiatCurrency = 'usd',
    fiatProvenance = '',
    fiatStale = false,
    onchange,
    onmax,
    onback,
    oncontinue,
  }: {
    amount?: string;
    error?: string;
    balance?: string;
    symbol?: string;
    fee?: string;
    feeSymbol?: string;
    feeError?: string;
    isToken?: boolean;
    tokenLoading?: boolean;
    canContinue?: boolean;
    /** Optional opt-in fiat equivalent of the typed amount (null hides it). */
    amountFiat?: number | null;
    fiatCurrency?: string;
    fiatProvenance?: string;
    fiatStale?: boolean;
    onchange: (value: string) => void;
    onmax: () => void;
    onback: () => void;
    oncontinue: () => void;
  } = $props();
</script>

<section class="step-panel" data-testid="step-amount">
  <h2 class="question">How much are you sending?</h2>

  <div class="balance-line">
    <span class="label">Available</span>
    {#if tokenLoading}
      <span data-testid="token-loading"><Skeleton width="140px" height="20px" radius="chip" /></span>
    {:else}
      <AmountText value={balance} size={20} suffix={symbol} />
    {/if}
  </div>

  <Field
    id="send-amount"
    label="Amount"
    value={amount}
    error={error}
    placeholder="0.0"
    inputmode="decimal"
    autocomplete="off"
    oninput={(event) => onchange((event.currentTarget as HTMLInputElement).value)}
  />

  <div class="amount-tools">
    <button type="button" class="btn ghost" data-testid="amount-max" onclick={onmax}>Max</button>
  </div>

  {#if amountFiat !== null}
    <p class="amount-fiat" data-testid="amount-fiat">
      <span class="amount-fiat-value">≈ {formatFiat(amountFiat, fiatCurrency)}</span>
      {#if fiatProvenance}
        <span class="amount-fiat-source" data-testid="amount-fiat-provenance">
          {fiatProvenance}
        </span>
      {/if}
      {#if fiatStale}
        <span class="amount-fiat-stale" data-testid="amount-fiat-stale">Stale</span>
      {/if}
    </p>
  {/if}

  {#if fee}
    <p class="fee-preview" data-testid="amount-fee">{fee} {feeSymbol} fee</p>
  {/if}
  {#if feeError}
    <p class="inline-error" role="alert" data-testid="fee-error">{feeError}</p>
  {/if}
  {#if isToken}
    <p class="helper">Token transfers pay the network fee in {feeSymbol || 'the native coin'}.</p>
  {/if}

  <div class="actions">
    <button type="button" class="btn secondary" data-testid="amount-back" onclick={onback}>Back</button>
    <button
      type="button"
      class="btn primary"
      data-testid="amount-continue"
      disabled={!canContinue}
      onclick={oncontinue}
    >
      Continue
    </button>
  </div>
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
  .balance-line {
    display: flex;
    align-items: baseline;
    gap: var(--g-space-8);
  }
  .label {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .amount-tools {
    display: flex;
    justify-content: flex-end;
  }
  .amount-fiat {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    margin: 0;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-tertiary);
    font-variant-numeric: tabular-nums;
  }
  .amount-fiat-value {
    color: var(--g-text-secondary);
    font-weight: var(--g-weight-medium);
  }
  .amount-fiat-stale {
    color: var(--g-warn);
    font-weight: var(--g-weight-medium);
  }
  .fee-preview,
  .helper {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
    font-variant-numeric: tabular-nums;
  }
  .inline-error {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--g-space-8);
    margin-block-start: var(--g-space-8);
  }
  .btn {
    block-size: var(--g-control-md);
    padding-inline: var(--g-space-16);
    border-radius: var(--g-radius-button);
    border: 1px solid transparent;
    font-family: var(--g-font-sans);
    font-size: var(--g-type-small-size);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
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
  .btn.secondary {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border-color: var(--g-hairline);
  }
  .btn.ghost {
    background: transparent;
    color: var(--g-accent);
    padding-inline: var(--g-space-8);
  }
  @media (max-width: 599px) {
    .actions {
      flex-direction: column;
    }
    .actions .btn {
      inline-size: 100%;
    }
  }
</style>
