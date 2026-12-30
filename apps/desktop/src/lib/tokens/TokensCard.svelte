<script lang="ts">
  /**
   * ERC-20 Tokens card (capabilities page) — slim watch-list summary.
   *
   * The inline token send form was deleted (decision #10): every ERC-20
   * transfer goes through the unified /send flow with digest binding,
   * countdown, focus trap and the beta gate. The full watch list with
   * per-account balances and remove/confirm lives on /tokens.
   */
  import { goto } from '$app/navigation';
  import { Button, Card } from '$lib/ui';
  import { vault } from '$lib/vault.svelte';
  import type { NetworkSpec } from '$lib/types';
  import { tokenNetworkLabel, type SavedToken } from './tokenModel';
  import { removeToken, tokenStore } from './tokenStore.svelte';
  import TokenAddDialog from './TokenAddDialog.svelte';
  import TokenRemoveDialog from './TokenRemoveDialog.svelte';

  let addOpen = $state(false);
  let removeOpen = $state(false);
  let removeTarget = $state<SavedToken | null>(null);

  function askRemove(token: SavedToken): void {
    removeTarget = token;
    removeOpen = true;
  }

  function confirmRemove(): void {
    if (!removeTarget) return;
    removeToken(removeTarget.network, removeTarget.address);
    removeTarget = null;
  }
</script>

<Card
  title="Tokens"
  lede="Track ERC-20 contracts on your EVM networks. Send transfers from the unified Send flow; balances live on the Tokens page."
>
  <div class="tokens-card" data-testid="tokens-card">
    <div class="list-head">
      <h3 class="sub-title">Your tokens</h3>
      <div class="actions">
        <Button variant="secondary" size="sm" label="Add token" icon="plus" onclick={() => (addOpen = true)} />
        <Button variant="ghost" size="sm" label="Manage tokens" onclick={() => void goto('/tokens')} />
      </div>
    </div>

    {#if tokenStore.tokens.length === 0}
      <p class="empty" data-testid="token-empty">No tokens added yet.</p>
    {:else}
      <ul class="token-list" data-testid="token-list">
        {#each tokenStore.tokens as token (`${token.network}:${token.address}`)}
          <li class="token-item" data-testid="token-item">
            <div class="token-meta">
              <span class="token-name" data-testid="token-symbol">{token.symbol}</span>
              <span class="token-full">
                {token.name} · {tokenNetworkLabel(token.network, vault.networks as NetworkSpec[])}
              </span>
              <span class="token-address mono">{token.address}</span>
            </div>
            <Button
              variant="ghost"
              size="sm"
              label="Remove"
              ariaLabel={`Remove ${token.symbol}`}
              onclick={() => askRemove(token)}
            />
          </li>
        {/each}
      </ul>
    {/if}
  </div>
</Card>

<TokenAddDialog bind:open={addOpen} />
<TokenRemoveDialog bind:open={removeOpen} token={removeTarget} onconfirm={confirmRemove} />

<style>
  .tokens-card {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .list-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-12);
    flex-wrap: wrap;
  }
  .sub-title {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-weight: var(--g-weight-medium);
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .empty {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .token-list {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .token-item {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--g-space-12);
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .token-meta {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .token-name {
    color: var(--g-text-primary);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-weight: var(--g-weight-medium);
  }
  .token-full {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .token-address {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: var(--g-font-mono);
  }
</style>
