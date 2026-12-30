<script lang="ts">
  /**
   * Remove-token confirmation Dialog (Tier 2). Deleting a watched token is
   * explicit and never happens on a single row click.
   */
  import { Button, Dialog } from '$lib/ui';
  import { tokenNetworkLabel, type SavedToken } from './tokenModel';
  import { vault } from '$lib/vault.svelte';

  let {
    open = $bindable(false),
    token = null,
    onconfirm,
  }: {
    open?: boolean;
    token?: SavedToken | null;
    onconfirm?: () => void;
  } = $props();

  function confirm(): void {
    onconfirm?.();
    open = false;
  }
</script>

<Dialog
  bind:open
  title="Remove token?"
  description="This removes the watched token from this device. Your on-chain balance is unaffected."
  size="sm"
>
  <div class="remove-token" data-testid="token-remove-dialog">
    {#if token}
      <p class="line">
        <strong data-testid="token-remove-symbol">{token.symbol}</strong>
        <span class="sub">{token.name}</span>
      </p>
      <p class="meta">{tokenNetworkLabel(token.network, vault.networks)}</p>
      <p class="meta mono">{token.address}</p>
    {/if}
    <div class="actions">
      <Button variant="secondary" label="Cancel" onclick={() => (open = false)} />
      <Button variant="secondary" label="Remove token" onclick={confirm} />
    </div>
  </div>
</Dialog>

<style>
  .remove-token {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .line {
    display: flex;
    align-items: baseline;
    gap: var(--g-space-8);
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  .sub {
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .meta {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: var(--g-font-mono);
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    padding-block-start: var(--g-space-8);
    border-block-start: 1px solid var(--g-hairline);
  }
</style>
