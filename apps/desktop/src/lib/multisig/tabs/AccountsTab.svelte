<script lang="ts">
  /**
   * Multisig · Your multisigs tab — stored watch-only P2WSH accounts carrying
   * `multisig` metadata (hex strings from `account.multisig`), with quick
   * Build Spend / Refresh actions.
   */
  import { Badge, Button } from '$lib/ui';
  import { refreshAccounts, vault } from '$lib/vault.svelte';
  import type { Account } from '$lib/types';
  import {
    mOfN,
    multisigAccounts,
    multisigNetworkLabel,
    shortenAddress,
  } from '../multisigModel';

  let {
    onbuild,
    oncreate,
  }: {
    onbuild?: (accountKey: string) => void;
    oncreate?: () => void;
  } = $props();

  let accounts = $derived(multisigAccounts((vault.accounts ?? []) as Account[]));
  let refreshing = $state(false);

  function accountKey(account: Account): string {
    return `${account.network}:${account.address}`;
  }

  async function refreshList(): Promise<void> {
    if (refreshing) return;
    refreshing = true;
    try {
      await refreshAccounts();
    } catch {
      /* the store surfaces the error toast */
    } finally {
      refreshing = false;
    }
  }
</script>

<div class="ms-tab" data-testid="multisig-accounts-section">
  <div class="ms-section-head">
    <h3 class="ms-subtitle">Your multisig accounts</h3>
    <Button
      variant="secondary"
      size="sm"
      label={refreshing ? 'Refreshing…' : 'Refresh accounts'}
      busy={refreshing}
      onclick={() => void refreshList()}
    />
  </div>

  {#if accounts.length === 0}
    <p class="ms-empty" data-testid="multisig-list-empty">
      No multisig accounts yet. Create one first.
    </p>
    {#if oncreate}
      <div class="ms-actions">
        <Button variant="primary" label="Create multisig" onclick={oncreate} />
      </div>
    {/if}
  {:else}
    <ul class="ms-list" data-testid="multisig-list">
      {#each accounts as account (accountKey(account))}
        {@const info = account.multisig}
        <li class="ms-item" data-testid="multisig-account">
          <div class="ms-item-head">
            <span class="ms-item-label" data-testid="multisig-account-label">
              {account.label ?? 'Unlabelled multisig'}
            </span>
            {#if info}
              <span data-testid="multisig-account-mofn">
                <Badge tone="accent" label={mOfN(info.m, info.n)} />
              </span>
            {/if}
            <span data-testid="multisig-account-network">
              <Badge tone="neutral" label={multisigNetworkLabel(account.network)} />
            </span>
          </div>
          <code class="ms-address" data-testid="multisig-account-address">{account.address}</code>
          {#if info}
            <ul class="ms-pubkeys" data-testid="multisig-account-pubkeys">
              {#each info.pubkeys as pubkey (pubkey)}
                <li>{pubkey}</li>
              {/each}
            </ul>
            <details class="ms-details">
              <summary>Witness script</summary>
              <code class="ms-witness" data-testid="multisig-account-witness">
                {info.witness_script}
              </code>
            </details>
          {/if}
          <div class="ms-actions">
            <Button
              variant="secondary"
              size="sm"
              label="Build Spend"
              ariaLabel={`Build spend from ${account.label ?? shortenAddress(account.address)}`}
              onclick={() => onbuild?.(accountKey(account))}
            />
          </div>
        </li>
      {/each}
    </ul>
  {/if}
</div>
