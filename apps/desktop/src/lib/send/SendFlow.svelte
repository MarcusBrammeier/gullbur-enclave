<script lang="ts">
  /**
   * SendFlow — six steps, one question each (U9, P1c):
   * Asset → Recipient → Amount → Fee → Review → Confirm.
   *
   * State, token handling and execution live in sendFlow.svelte.ts; each step
   * is its own component under steps/. Review freezes a SendIntent.
   * ConfirmWindow renders only that frozen intent plus the engine's pending
   * approval request and answers it only through the user's held Sign /
   * clicked Reject. Native sends call vault.sendTransaction; ERC-20 sends call
   * vault.sendToken through the same digest-bound confirm window.
   */
  import { onDestroy, onMount, untrack } from 'svelte';
  import OfflineBanner from '$lib/ui/OfflineBanner.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import BetaWarningDialog from '$lib/beta/BetaWarningDialog.svelte';
  import type { ChainId } from '$lib/wallet/walletModel';
  import type { FiatPricesResponse } from '$lib/types';
  import { vault } from '$lib/vault.svelte';
  import {
    canonicalFiatChain,
    enabledFiatPriceForChain,
    fiatProvenance,
    formatFiat,
    isFiatStale,
  } from '$lib/fiat';
  import { createSendFlow, type SendTokenOption } from './sendFlow.svelte';
  import {
    SEND_STEPS,
    STEP_LABELS,
    WAITING_TEXT,
    type FeeLevel,
    type SendStep,
  } from './sendModel';
  import ConfirmWindow from './ConfirmWindow.svelte';
  import AssetStep from './steps/AssetStep.svelte';
  import RecipientStep from './steps/RecipientStep.svelte';
  import AmountStep from './steps/AmountStep.svelte';
  import FeeStep from './steps/FeeStep.svelte';
  import ReviewStep from './steps/ReviewStep.svelte';
  import ResultStep from './steps/ResultStep.svelte';
  import './sendFlow.css';

  interface Props {
    demo?: boolean;
    demoStep?: SendStep | null;
    initialChain?: ChainId | null;
    initialNetwork?: string | null;
    initialTo?: string;
    initialAmount?: string;
    initialToken?: string;
    initialFrom?: string;
  }

  let {
    demo = false,
    demoStep = null,
    initialChain = null,
    initialNetwork = null,
    initialTo = '',
    initialAmount = '',
    initialToken = '',
    initialFrom = '',
  }: Props = $props();

  // Query params seed the flow once; they are not live inputs.
  const flow = untrack(() =>
    createSendFlow({
      demo,
      demoStep,
      initialChain,
      initialNetwork,
      initialTo,
      initialAmount,
      initialToken,
      initialFrom,
    }),
  );

  // Live fee estimate: one call per (network, asset, recipient, amount) change on Amount.
  $effect(() => {
    if (flow.syncFeeEffectKey()) void flow.refreshFeeEstimates();
  });

  // Opt-in fiat equivalent for the Amount step (native sends only). Uses the
  // snapshot already loaded by the store; hidden when off/unavailable. The
  // clock ticks so provenance/staleness never freeze at mount time.
  let fiatNowSeconds = $state(Math.floor(Date.now() / 1000));
  let fiatTimer: ReturnType<typeof setInterval> | null = null;
  let fiatSnapshot = $derived.by((): FiatPricesResponse | null => {
    if (vault.fiatEnabled !== true) return null;
    const snap = vault.fiatPrices ?? null;
    return snap && snap.enabled ? snap : null;
  });
  let amountFiat = $derived.by((): number | null => {
    if (!fiatSnapshot || flow.isToken) return null;
    // Match Home's per-network fiat guard: only canonical native mainnet
    // networks with a real fiat quote are priced; testnets and L2s
    // (Polygon/BNB/…) never borrow ETH/BTC's USD price.
    const spec = vault.networks.find((entry) => entry.id === flow.network);
    const priceChain = canonicalFiatChain(flow.network, spec?.is_testnet === true);
    if (!priceChain) return null;
    const price = enabledFiatPriceForChain(priceChain, fiatSnapshot);
    if (price === null) return null;
    const value = Number(flow.amount.trim());
    if (!Number.isFinite(value) || value <= 0) return null;
    return value * price;
  });
  let amountFiatProvenance = $derived(
    fiatSnapshot ? fiatProvenance(fiatSnapshot, fiatNowSeconds) : '',
  );
  let amountFiatStale = $derived(isFiatStale(fiatSnapshot, fiatNowSeconds));

  // Bind the pending engine request to the frozen intent (method-aware).
  $effect(() => {
    flow.syncApproval();
  });

  function onWindowKeydown(event: KeyboardEvent): void {
    if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
    // ConfirmWindow owns Esc (Reject) and Enter while it is mounted.
    if (flow.step === 'confirm') return;
    if (event.key === 'Escape') {
      event.preventDefault();
      flow.goBack();
      return;
    }
    if (event.key !== 'Enter') return;
    const target = event.target as HTMLElement | null;
    const tag = target?.tagName ?? '';
    if (tag === 'BUTTON' || tag === 'A' || tag === 'TEXTAREA') return;
    event.preventDefault();
    flow.advance();
  }

  onMount(() => {
    flow.onMountInit();
    fiatNowSeconds = Math.floor(Date.now() / 1000);
    fiatTimer = setInterval(() => {
      fiatNowSeconds = Math.floor(Date.now() / 1000);
    }, 15_000);
  });

  onDestroy(() => {
    if (fiatTimer) {
      clearInterval(fiatTimer);
      fiatTimer = null;
    }
    flow.destroy();
  });
</script>

<svelte:window onkeydown={onWindowKeydown} />

<div
  class="send-flow"
  data-testid="send-flow"
  data-step={flow.step}
  data-phase={flow.phase}
  data-locked={flow.locked ? 'true' : 'false'}
  data-asset={flow.isToken ? 'erc20' : 'native'}
>
  {#if flow.offline}
    <OfflineBanner />
  {/if}

  <header class="page-header" data-testid="page-header">
    <h1>Send</h1>
  </header>

  <ol class="steps" data-testid="step-indicator" aria-label="Send steps">
    {#each SEND_STEPS as item, index (item)}
      <li
        class="step-item"
        class:done={index < SEND_STEPS.indexOf(flow.step)}
        class:current={item === flow.step}
        data-step={item}
        aria-current={item === flow.step ? 'step' : undefined}
      >
        <span class="step-number">{index + 1}</span>
        <span class="step-label">{STEP_LABELS[item]}</span>
      </li>
    {/each}
  </ol>

  {#if flow.sourceBlockText}
    <p
      class="inline-error"
      role="alert"
      data-testid={flow.watchOnlySource ? 'watch-only-send-block' : 'hardware-send-block'}
    >
      {flow.sourceBlockText}
    </p>
  {/if}

  {#if flow.tokenError}
    <Callout tone="error" title="Token details unavailable">
      <p data-testid="token-error">{flow.tokenError}</p>
    </Callout>
  {/if}

  {#if flow.testnetBlockText}
    <Callout tone="warn">
      <p data-testid="testnet-only-block">
        {flow.testnetBlockText}
        <a class="link" href="/settings#networks">Open Networks settings</a>
      </p>
    </Callout>
  {/if}

  {#if flow.phase === 'success' && flow.tx}
    <ResultStep
      phase="success"
      txid={flow.tx.txid}
      amount={flow.intent?.amount ?? flow.amount}
      symbol={flow.intent?.symbol ?? flow.symbol}
      onanother={() => flow.resetFlow()}
      onback={() => flow.backToReview()}
    />
  {:else if flow.phase === 'expired'}
    <ResultStep
      phase="expired"
      onanother={() => flow.resetFlow()}
      onback={() => flow.backToReview()}
    />
  {:else if flow.phase === 'error'}
    <ResultStep
      phase="error"
      failure={flow.failure}
      failureDetails={flow.failureDetails}
      onanother={() => flow.resetFlow()}
      onback={() => flow.backToReview()}
    />
  {:else if flow.step === 'asset'}
    <AssetStep
      currentChain={flow.chain}
      tokens={flow.tokenOptions}
      onselect={(chain: ChainId) => void flow.selectAsset(chain)}
      onselecttoken={(token: SendTokenOption) => void flow.selectTokenAsset(token)}
    />
  {:else if flow.step === 'recipient'}
    <RecipientStep
      value={flow.to}
      error={flow.recipientError}
      validating={flow.validating}
      bookEntries={flow.addressBookEntries}
      similar={flow.similarAddress}
      poisonAcknowledged={flow.poisonAcknowledged}
      canSave={flow.canSaveRecipient}
      saveBusy={flow.saveBusy}
      saveError={flow.saveError}
      saveMessage={flow.saveMessage}
      onchange={(value: string) => flow.setTo(value)}
      onscanned={(payload: string) => flow.applyScannedCode(payload)}
      onpick={(address: string) => flow.setTo(address)}
      onsave={(name: string) => void flow.saveRecipientToBook(name)}
      onacknowledge={(checked: boolean) => flow.setPoisonAcknowledged(checked)}
      onback={() => flow.goBack()}
      oncontinue={() => void flow.continueRecipient()}
    />
  {:else if flow.step === 'amount'}
    <AmountStep
      amount={flow.amount}
      error={flow.amountError}
      balance={flow.fromBalance}
      symbol={flow.symbol}
      fee={flow.fee}
      feeSymbol={flow.feeSymbol}
      feeError={flow.feeError}
      isToken={flow.isToken}
      tokenLoading={flow.tokenLoading}
      canContinue={flow.canContinueAmount}
      amountFiat={amountFiat}
      fiatCurrency={fiatSnapshot?.currency ?? 'usd'}
      fiatProvenance={amountFiatProvenance}
      fiatStale={amountFiatStale}
      onchange={(value: string) => flow.setAmount(value)}
      onmax={() => void flow.setMax()}
      onback={() => flow.goBack()}
      oncontinue={() => flow.advance()}
    />
  {:else if flow.step === 'fee'}
    <FeeStep
      estimates={flow.feeEstimates}
      level={flow.feeLevel}
      loading={flow.feeLoading}
      error={flow.feeError}
      symbol={flow.feeSymbol}
      amount={flow.amount}
      isToken={flow.isToken}
      fee={flow.fee}
      onselect={(level: FeeLevel) => flow.setFeeLevel(level)}
      onretry={() => void flow.refreshFeeEstimates()}
      onback={() => flow.goBack()}
      oncontinue={() => flow.advance()}
    />
  {:else if flow.step === 'review' || flow.step === 'confirm'}
    {#if flow.chain}
      <ReviewStep
        chain={flow.chain}
        network={flow.network}
        from={flow.from}
        to={flow.to.trim()}
        amount={flow.amount.trim()}
        symbol={flow.symbol}
        fee={flow.fee}
        feeSymbol={flow.feeSymbol}
        total={flow.total}
        feeLevel={flow.feeLevel}
        assetKind={flow.isToken ? 'erc20' : 'native'}
        token={flow.tokenContract}
        digestText={flow.request?.digest ? `${flow.request.digest.slice(0, 8)}…${flow.request.digest.slice(-8)}` : 'Bound at confirmation'}
        offline={flow.offline}
        locked={flow.locked}
        watchOnly={flow.watchOnlySource}
        hardware={flow.hardwareSource}
        testnetBlocked={flow.testnetOnlyBlocked}
        onback={() => flow.goBack()}
        onsign={() => void flow.startSigning()}
      />
    {/if}

    {#if flow.step === 'confirm' && flow.intent && flow.request && flow.phase === 'confirm'}
      <ConfirmWindow
        intent={flow.intent}
        request={flow.request}
        busy={flow.busy}
        onsign={flow.handleSign}
        onreject={flow.handleReject}
      />
    {:else if flow.step === 'confirm' && flow.phase === 'awaiting'}
      <p class="waiting" role="status" data-testid="confirm-waiting">{WAITING_TEXT}</p>
    {/if}
  {/if}

  {#if flow.phase === 'broadcasting'}
    <p class="broadcasting" role="status" data-testid="broadcasting">
      {flow.broadcastingText(flow.broadcastSeconds)}
    </p>
  {/if}

  <BetaWarningDialog />
</div>
