<script lang="ts">
  /**
   * ConfirmWindow — the separate approval window (U9, P1c).
   *
   * Renders ONLY from the frozen SendIntent plus the engine's pending approval
   * request. It never reads the live vault store. Built on the shared Dialog
   * primitive (focus trap, inert background, Escape stack) with motion
   * explicitly disabled: nothing animates while the signing digest is under
   * inspection. The engine request's digest is shown first/last 8 and its
   * summary is cross-checked against the frozen intent before Sign can fire.
   * Sign is hold-to-sign (one second) through the shared Button primitive.
   */
  import { onMount } from 'svelte';
  import AddressBlock from '$lib/ui/AddressBlock.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Dialog from '$lib/ui/Dialog.svelte';
  import TrustChip from '$lib/trust/TrustChip.svelte';
  import { DEMO_BUILD } from '$lib/demo/env';
  import { openEvidence } from '$lib/shell/inspector.svelte';
  import { chainLabel } from '$lib/capabilities/matrix';
  import { sendChipFor } from '$lib/wallet/walletModel';
  import {
    EXPIRED_TEXT,
    MISMATCH_TEXT,
    MISSING_DIGEST_TEXT,
    approvalSummaryError,
    digestIsValid,
    digestShort,
    expirySecondsLeft,
    formatCountdown,
    type ConfirmRequest,
    type SendIntent,
  } from './sendModel';
  import './confirmWindow.css';

  interface Props {
    intent: SendIntent;
    request: ConfirmRequest;
    busy?: boolean;
    onsign?: () => void | Promise<void>;
    onreject?: () => void | Promise<void>;
  }

  let { intent, request, busy = false, onsign, onreject }: Props = $props();

  let rejectButton: HTMLButtonElement | undefined = $state();

  let nowMs = $state(Date.now());
  let answered = $state(false);

  // Reset the one-shot answer latch when a different approval request binds.
  $effect(() => {
    request.id;
    answered = false;
  });

  let secondsLeft = $derived(expirySecondsLeft(request.created_at, nowMs));
  let expired = $derived(secondsLeft <= 0);
  let digestValid = $derived(digestIsValid(request.digest));
  let mismatch = $derived(approvalSummaryError(intent, request) ? MISMATCH_TEXT : '');
  let digestError = $derived(digestValid ? '' : MISSING_DIGEST_TEXT);
  let signDisabled = $derived(
    Boolean(busy) || expired || mismatch !== '' || !digestValid || answered,
  );
  let rejectDisabled = $derived(Boolean(busy) || answered);
  let chip = $derived(sendChipFor(intent.chain));
  let feeUnit = $derived(intent.feeSymbol ?? intent.symbol);

  onMount(() => {
    // Focus starts on Reject: Sign needs an explicit Tab then a held Space/pointer.
    rejectButton?.focus();
    const timer = setInterval(() => {
      nowMs = Date.now();
    }, 1000);
    return () => clearInterval(timer);
  });

  async function sign(): Promise<void> {
    if (signDisabled) return;
    answered = true;
    try {
      await onsign?.();
    } catch {
      answered = false;
    }
  }

  async function reject(): Promise<void> {
    if (rejectDisabled) return;
    answered = true;
    try {
      await onreject?.();
    } catch {
      answered = false;
    }
  }

  function onWindowKeydown(event: KeyboardEvent): void {
    if (event.key !== 'Escape') return;
    event.preventDefault();
    void reject();
  }
</script>

<svelte:window onkeydown={onWindowKeydown} />

<Dialog open={true} title="Confirm send" size="md" dismissible={false}>
  <div class="confirm-window" data-testid="confirm-window" data-chain={intent.chain}>
    <div class="chain-line">
      <span class="chain-label" data-testid="confirm-chain">{chainLabel(intent.chain)}</span>
      <TrustChip fact={chip} chain={chainLabel(intent.chain)} onopen={openEvidence} />
    </div>

    <div class="amount-row">
      <span class="amount-value" data-testid="confirm-amount">{intent.amount}</span>
      <span class="amount-symbol">{intent.symbol}</span>
    </div>

    <div class="recipient-block">
      <span class="field-label">Recipient</span>
      <div class="recipient-address" data-testid="confirm-recipient">
        <AddressBlock address={intent.to} />
      </div>
    </div>

    <dl class="detail-rows">
      <div class="detail-row">
        <dt>Network</dt>
        <dd data-testid="confirm-network">{intent.network}</dd>
      </div>
      {#if intent.token}
        <div class="detail-row">
          <dt>Token</dt>
          <dd class="mono" data-testid="confirm-token">{intent.token}</dd>
        </div>
      {/if}
      <div class="detail-row">
        <dt>Fee</dt>
        <dd data-testid="confirm-fee">{intent.fee} {feeUnit}</dd>
      </div>
      <div class="detail-row">
        <dt>Total</dt>
        <dd data-testid="confirm-total">{intent.total} {intent.symbol}</dd>
      </div>
      <div class="detail-row">
        <dt>Digest</dt>
        <dd
          class="mono"
          data-testid="confirm-digest"
          title={digestValid ? request.digest : undefined}
        >{digestValid ? digestShort(request.digest) : '—'}</dd>
      </div>
    </dl>

    {#if expired}
      <p class="expired" role="alert" data-testid="confirm-expired">{EXPIRED_TEXT}</p>
    {:else}
      <p class="countdown" data-testid="confirm-countdown">{formatCountdown(secondsLeft)}</p>
    {/if}

    {#if mismatch}
      <p class="mismatch" role="alert" data-testid="confirm-mismatch">{mismatch}</p>
    {/if}

    {#if digestError}
      <p class="mismatch" role="alert" data-testid="confirm-digest-error">{digestError}</p>
    {/if}

    <div class="actions">
      <!-- svelte-ignore a11y_autofocus -->
      <button
        type="button"
        class="btn reject"
        data-testid="confirm-reject"
        autofocus
        bind:this={rejectButton}
        disabled={rejectDisabled}
        onclick={() => void reject()}
      >
        Reject
      </button>
      {#if DEMO_BUILD}
        <p class="demo-sign-note" data-testid="confirm-demo-sign-note">
          Signing is disabled in this demo build.
        </p>
      {:else}
        <Button
          variant="critical"
          hold={true}
          holdms={1000}
          disabled={signDisabled}
          label="Sign"
          onclick={() => void sign()}
        />
      {/if}
    </div>
  </div>
</Dialog>
