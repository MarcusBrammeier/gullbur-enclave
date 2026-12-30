<script lang="ts">
  /**
   * Tokens route — /tokens (P2b).
   *
   * EVM ERC-20 watch list: add via Dialog (`vault.token_metadata`, beta-guarded
   * for mainnet), per-account balances (`vault.token_balance`, grouped by
   * account, filterable), refresh, Send deep link into /send
   * (`?token=&chain=&from=` — decision #10) and Remove behind a confirmation
   * Dialog. Watch list persistence stays in tokenStore.svelte.ts.
   */
  import { goto } from '$app/navigation';
  import { Badge, Button, CopyButton, EmptyState, Select, Skeleton } from '$lib/ui';
  import { tokenBalance, vault } from '$lib/vault.svelte';
  import { removeToken, tokenStore } from '$lib/tokens/tokenStore.svelte';
  import {
    accountsForToken,
    evmAccounts,
    fromBaseUnits,
    tokenKey,
    tokenNetworkLabel,
    tokenSendHref,
    type SavedToken,
  } from '$lib/tokens/tokenModel';
  import TokenAddDialog from '$lib/tokens/TokenAddDialog.svelte';
  import TokenRemoveDialog from '$lib/tokens/TokenRemoveDialog.svelte';
  import type { Account, NetworkSpec } from '$lib/types';

  type BalanceEntry = { raw?: string; loading?: boolean; error?: string };

  let addOpen = $state(false);
  let removeOpen = $state(false);
  let removeTarget = $state<SavedToken | null>(null);
  let addedMessage = $state('');
  let filterAccount = $state('');
  let balances = $state<Record<string, BalanceEntry>>({});
  let refreshing = $state(false);
  let refreshSeq = 0;
  let lastRefreshKey = '';

  let networks = $derived((vault.networks ?? []) as NetworkSpec[]);
  let evmAccountsList = $derived(evmAccounts((vault.accounts ?? []) as Account[]));
  let hasEvmAccounts = $derived(evmAccountsList.length > 0);

  let accountOptions = $derived([
    { value: '', label: 'All EVM accounts' },
    ...evmAccountsList.map((account) => ({
      value: account.id,
      label: `${account.label ?? shortAddress(account.address)} — ${tokenNetworkLabel(account.network, networks)}`,
    })),
  ]);

  let visibleAccounts = $derived(
    filterAccount
      ? evmAccountsList.filter((account) => account.id === filterAccount)
      : evmAccountsList,
  );

  function shortAddress(address: string): string {
    if (address.length <= 14) return address;
    return `${address.slice(0, 8)}…${address.slice(-6)}`;
  }

  function networkLabel(id: string): string {
    return tokenNetworkLabel(id, networks);
  }

  function balanceKey(token: SavedToken, account: Account): string {
    return `${tokenKey(token)}:${account.address.toLowerCase()}`;
  }

  async function refreshBalances(): Promise<void> {
    const seq = (refreshSeq += 1);
    refreshing = true;
    const work: Array<{ key: string; token: SavedToken; account: Account }> = [];
    for (const token of tokenStore.tokens) {
      for (const account of accountsForToken(evmAccountsList, token)) {
        work.push({ key: balanceKey(token, account), token, account });
      }
    }
    if (work.length === 0) {
      if (seq === refreshSeq) refreshing = false;
      return;
    }
    const pending: Record<string, BalanceEntry> = { ...balances };
    for (const item of work) {
      pending[item.key] = { ...pending[item.key], loading: true, error: undefined };
    }
    balances = pending;
    const results = await Promise.allSettled(
      work.map(async (item) => {
        const raw = await tokenBalance(item.token.network, item.token.address, item.account.address);
        return { key: item.key, raw };
      }),
    );
    if (seq !== refreshSeq) return;
    const updated: Record<string, BalanceEntry> = { ...balances };
    results.forEach((result, index) => {
      const key = work[index].key;
      if (result.status === 'fulfilled') {
        updated[key] = { raw: result.value.raw, loading: false };
      } else {
        const reason = result.reason;
        updated[key] = {
          loading: false,
          error: reason instanceof Error ? reason.message : String(reason ?? 'Balance failed'),
        };
      }
    });
    balances = updated;
    refreshing = false;
  }

  // Refresh once whenever the watch list or the EVM account set changes.
  $effect(() => {
    const accountsKey = evmAccountsList
      .map((account) => `${account.network}:${account.address}`)
      .join(',');
    const key = `${tokenStore.tokens.map((t) => tokenKey(t)).join(',')}|${accountsKey}`;
    if (!key || key === lastRefreshKey) return;
    lastRefreshKey = key;
    void refreshBalances();
  });

  function askRemove(token: SavedToken): void {
    addedMessage = '';
    removeTarget = token;
    removeOpen = true;
  }

  function confirmRemove(): void {
    if (!removeTarget) return;
    removeToken(removeTarget.network, removeTarget.address);
    removeTarget = null;
  }

  function handleAdded(token: SavedToken): void {
    addedMessage = `Added ${token.name} (${token.symbol}) on ${networkLabel(token.network)}.`;
  }
</script>

<div class="tokens-page" data-testid="tokens-page">
  <header class="page-header" data-testid="page-header">
    <div>
      <h1>Tokens</h1>
      <p class="lede">
        Watch ERC-20 contracts on your EVM networks and read balances across your accounts.
        Transfers use the unified Send flow.
      </p>
    </div>
    {#if hasEvmAccounts}
      <div class="header-actions">
        <Button
          variant="secondary"
          icon="refresh"
          label={refreshing ? 'Refreshing…' : 'Refresh balances'}
          busy={refreshing}
          disabled={tokenStore.tokens.length === 0}
          onclick={() => void refreshBalances()}
        />
        <Button variant="primary" icon="plus" label="Add token" onclick={() => (addOpen = true)} />
      </div>
    {/if}
  </header>

  {#if addedMessage}
    <p class="status" role="status" data-testid="token-added-status">{addedMessage}</p>
  {/if}

  {#if !hasEvmAccounts}
    <div data-testid="token-no-evm">
      <EmptyState
        icon="wallet"
        title="No EVM accounts yet"
        description="Create an EVM account from Home to track ERC-20 token balances."
      >
        <Button variant="primary" label="Go to Home" onclick={() => void goto('/')} />
      </EmptyState>
    </div>
  {:else if tokenStore.tokens.length === 0}
    <div data-testid="token-empty">
      <EmptyState
        icon="grid"
        title="No tokens yet"
        description="Add an ERC-20 contract to watch its balance across your EVM accounts."
      >
        <Button
          variant="primary"
          icon="plus"
          label="Add your first token"
          onclick={() => (addOpen = true)}
        />
      </EmptyState>
    </div>
  {:else}
    <div class="filter-bar">
      <Select
        id="token-account-filter"
        label="Account filter"
        options={accountOptions}
        bind:value={filterAccount}
      />
    </div>

    <ul class="token-list" data-testid="token-list">
      {#each tokenStore.tokens as token (`${token.network}:${token.address}`)}
        {@const tokenAccounts = accountsForToken(visibleAccounts, token)}
        <li class="token-item" data-testid="token-item">
          <div class="token-head">
            <div class="token-meta">
              <span class="token-symbol-row">
                <span class="token-name" data-testid="token-symbol">{token.symbol}</span>
                <span data-testid="token-network-badge">
                  <Badge tone="neutral" label={networkLabel(token.network)} />
                </span>
              </span>
              <span class="token-full">{token.name}</span>
              <span class="token-contract">
                <span class="mono">{shortAddress(token.address)}</span>
                <CopyButton
                  value={token.address}
                  iconOnly
                  ariaLabel={`Copy ${token.symbol} contract address`}
                />
              </span>
            </div>
            <div class="token-actions">
              <Button
                variant="ghost"
                size="sm"
                label="Remove"
                onclick={() => askRemove(token)}
              />
            </div>
          </div>

          {#if tokenAccounts.length === 0}
            <p class="empty" data-testid="token-no-accounts">
              No {networkLabel(token.network)} accounts to check.
            </p>
          {:else}
            <ul class="balance-list" data-testid="token-balances">
              {#each tokenAccounts as account (account.id)}
                {@const entry = balances[balanceKey(token, account)]}
                <li class="balance-row" data-testid="token-balance-row">
                  <div class="balance-account">
                    <span class="account-name">{account.label ?? shortAddress(account.address)}</span>
                    <span class="account-address mono">{shortAddress(account.address)}</span>
                  </div>
                  <div class="balance-side">
                    {#if entry?.error}
                      <span class="balance-error" role="alert" data-testid="token-balance-error">
                        {entry.error}
                      </span>
                    {:else if entry?.raw !== undefined}
                      <span class="balance-value" data-testid="token-balance-value">
                        {fromBaseUnits(entry.raw, token.decimals)} {token.symbol}
                      </span>
                    {:else}
                      <span data-testid="token-balance-loading" aria-busy="true">
                        <Skeleton width="88px" height="14px" radius="input" />
                      </span>
                    {/if}
                    <Button
                      variant="secondary"
                      size="sm"
                      label="Send"
                      onclick={() => void goto(tokenSendHref(token, account.address))}
                    />
                  </div>
                </li>
              {/each}
            </ul>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
</div>

<TokenAddDialog bind:open={addOpen} onadded={handleAdded} />
<TokenRemoveDialog bind:open={removeOpen} token={removeTarget} onconfirm={confirmRemove} />

<style>
  .tokens-page {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .page-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--g-space-12);
    flex-wrap: wrap;
  }
  h1 {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-heading-size);
    line-height: var(--g-type-heading-line);
    font-weight: var(--g-weight-semibold);
  }
  .lede {
    margin: var(--g-space-4) 0 0;
    max-inline-size: 640px;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .header-actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .status {
    margin: 0;
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .filter-bar {
    max-inline-size: 360px;
  }
  .token-list {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .token-item {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .token-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--g-space-12);
  }
  .token-meta {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .token-symbol-row {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex-wrap: wrap;
  }
  .token-name {
    color: var(--g-text-primary);
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
  }
  .token-full {
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .token-contract {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-8);
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .token-actions {
    display: flex;
    gap: var(--g-space-8);
  }
  .balance-list {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    border-block-start: 1px solid var(--g-hairline);
    padding-block-start: var(--g-space-8);
  }
  .balance-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-12);
    padding: var(--g-space-8) 0;
  }
  .balance-account {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .account-name {
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .account-address {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    overflow-wrap: anywhere;
  }
  .balance-side {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
    flex: none;
  }
  .balance-value {
    color: var(--g-text-primary);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-variant-numeric: tabular-nums;
  }
  .balance-error {
    color: var(--g-critical);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    max-inline-size: 220px;
    overflow-wrap: anywhere;
  }
  .empty {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .mono {
    font-family: var(--g-font-mono);
  }
  @media (max-width: 599px) {
    .balance-row {
      flex-direction: column;
      align-items: flex-start;
    }
  }
</style>
