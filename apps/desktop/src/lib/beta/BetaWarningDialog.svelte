<script lang="ts">
  /**
   * Blocking beta warning shown before a mainnet operation. It is rendered
   * from the beta-gate state module so any screen can mount it once and call
   * `guardMainnetAction(network)` before the action.
   *
   * Built on the shared Dialog primitive so the modal gets a focus trap,
   * inert background, focus restoration and an Escape path (cancel) for free.
   */
  import { Button } from '../ui';
  import Dialog from '../ui/Dialog.svelte';
  import {
    betaDialog,
    betaGate,
    cancelBetaDialog,
    continueFromBetaDialog,
    DO_NOT_WARN_LABEL,
  } from './betaGate.svelte';
</script>

<Dialog
  open={betaDialog.open}
  title="Mainnet beta warning"
  size="md"
  onclose={cancelBetaDialog}
>
  <div class="beta-warning" data-testid="beta-warning-dialog">
    <p class="network" data-testid="beta-warning-network">Network: {betaDialog.network}</p>
    <p class="notice" data-testid="beta-warning-notice">{betaGate.notice}</p>
    <label class="checkbox-row">
      <input
        type="checkbox"
        bind:checked={betaDialog.doNotWarn}
        data-testid="beta-warning-do-not-warn"
      />
      <span>{DO_NOT_WARN_LABEL}</span>
    </label>
    <p class="hint" data-testid="beta-warning-hint">
      Ticking the box takes you to a separate confirmation page where you must click Confirm again
      to keep mainnet warnings off. Leaving it unticked lets this one operation proceed.
    </p>
    <div class="actions">
      <Button label="Cancel" variant="secondary" onclick={cancelBetaDialog} />
      <Button label="Continue" onclick={() => void continueFromBetaDialog()} />
    </div>
  </div>
</Dialog>

<style>
  .beta-warning {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    font-family: var(--g-font-sans);
    color: var(--g-text-primary);
  }
  .network {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .notice {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  .checkbox-row {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    color: var(--g-text-primary);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  .hint {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--g-space-8);
  }
</style>
