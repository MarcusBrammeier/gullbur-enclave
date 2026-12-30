<script lang="ts">
  /**
   * Account detail route — /account?id=<encoded account id> (P1b).
   *
   * Resolves any account kind (derived, watch-only, multisig, Ledger hardware)
   * from `?id=` — see resolveAccount() for the accepted encodings — and shows
   * a header (Identicon, name, editable label, network + type badges, chunked
   * address + CopyButton, derivation path) with Overview / Tokens / Activity
   * tabs. Watch-only / hardware / multisig accounts are read-only: Send is
   * disabled with the explicit explanation callout and inline reason.
   */
  import { onDestroy, untrack } from 'svelte';
  import { goto } from '$app/navigation';
  import Badge from '$lib/ui/Badge.svelte';
  import Button from '$lib/ui/Button.svelte';
  import CopyButton from '$lib/ui/CopyButton.svelte';
  import Identicon from '$lib/ui/Identicon.svelte';
  import AddressBlock from '$lib/ui/AddressBlock.svelte';
  import AmountText from '$lib/ui/AmountText.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import Card from '$lib/ui/Card.svelte';
  import EmptyState from '$lib/ui/EmptyState.svelte';
  import Skeleton from '$lib/ui/Skeleton.svelte';
  import Field from '$lib/ui/Field.svelte';
  import TxRow from '$lib/wallet/TxRow.svelte';
  import {
    accountBalanceString,
    accountBadge,
    accountKind,
    accountName,
    accountReadOnlyNotice,
    activityItemFromTx,
    chainFamily,
    resolveAccount,
    type AccountQuery,
    type RecentActivityItem,
  } from '$lib/wallet/walletModel';
  import {
    getFiatPrices,
    getFiatSettings,
    getTransactionHistory,
    refreshBalances,
    refreshLabels,
    setAccountLabel,
    tokenBalance,
    vault,
  } from '$lib/vault.svelte';
  import { tokenStore } from '$lib/tokens/tokenStore.svelte';
  import { fromBaseUnits, type SavedToken } from '$lib/tokens/tokenModel';
  import { describeIpcError } from '$lib/errors';
  import { isTypingTarget } from '$lib/shortcuts';
  import { getNetworkSpec, truncateAddress } from '$lib/utils';
  import type { Account, FiatPricesResponse } from '$lib/types';
  import {
    canonicalFiatChain,
    enabledFiatPriceForChain,
    fiatProvenance,
    fiatValueForBalance,
    formatFiat,
    isFiatStale,
  } from '$lib/fiat';

  type TabId = 'overview' | 'tokens' | 'activity';

  const ALL_TABS: Array<{ id: TabId; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'tokens', label: 'Tokens' },
    { id: 'activity', label: 'Activity' },
  ];

  const initialQuery = typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null;
  const query: AccountQuery = {
    id: initialQuery?.get('id') ?? null,
    address: initialQuery?.get('address') ?? null,
    network: initialQuery?.get('network') ?? null,
    index: initialQuery?.get('index') ?? null,
  };

  let lastAccountId = '';
  let copiedAnnounce = $state('');
  let copyTimer: ReturnType<typeof setTimeout> | null = null;

  let ready = $derived(vault.connected || (vault.accounts?.length ?? 0) > 0);
  let account = $derived(ready ? resolveAccount(vault.accounts ?? [], query) : null);

  let spec = $derived(account ? getNetworkSpec(vault.networks ?? [], account.network) : undefined);
  let networkName = $derived(account ? spec?.name ?? account.network : '');
  let isTestnet = $derived(spec?.is_testnet === true);
  let unit = $derived(
    account
      ? account.balance?.unit ?? spec?.unit ?? spec?.symbol ?? account.network.toUpperCase()
      : '',
  );
  let kind = $derived(account ? accountKind(account) : 'derived');
  let badge = $derived(account ? accountBadge(account) : '');
  let typeLabel = $derived(badge || 'Derived');
  let notice = $derived(account ? accountReadOnlyNotice(account) : null);
  let canSend = $derived(account !== null && kind === 'derived');
  let chain = $derived(account ? chainFamily(account.network) : null);
  let sendHref = $derived(chain ? `/send?chain=${chain}` : '/send');
  let receiveHref = $derived(chain ? `/receive?chain=${chain}` : '/receive');
  let derivationPath = $derived(account ? account.path ?? account.hardware?.path ?? null : null);

  // ── Opt-in fiat equivalent (hidden unless enabled with a usable price) ────

  let nowSeconds = $state(Math.floor(Date.now() / 1000));
  let fiatSnapshot = $derived.by((): FiatPricesResponse | null => {
    if (!vault.fiatEnabled) return null;
    const snap = vault.fiatPrices ?? null;
    return snap && snap.enabled ? snap : null;
  });
  let accountFiat = $derived.by((): number | null => {
    if (!account || !fiatSnapshot) return null;
    // Same per-network guard as Home: testnets and L2s (Polygon/BNB/…) are
    // not priced with the family's mainnet ETH/BTC quote.
    const priceChain = canonicalFiatChain(account.network, isTestnet);
    if (!priceChain) return null;
    return fiatValueForBalance(
      accountBalanceString(account),
      enabledFiatPriceForChain(priceChain, fiatSnapshot),
    );
  });
  let fiatProvenanceText = $derived(
    fiatSnapshot ? fiatProvenance(fiatSnapshot, nowSeconds) : '',
  );
  let fiatStale = $derived(isFiatStale(fiatSnapshot, nowSeconds));

  async function loadFiat(): Promise<void> {
    try {
      const settings = await getFiatSettings();
      if (!settings.enabled) return;
      if (!vault.fiatPrices || !vault.fiatPrices.enabled) {
        await getFiatPrices(false);
      }
      nowSeconds = Math.floor(Date.now() / 1000);
    } catch {
      // Fiat display is opt-in and non-fatal; hide on failure.
    }
  }

  // ── Editable label (encrypted vault-store labels, account id keyed) ───────

  let labels = $derived(vault.labels ?? {});
  let labelOverride = $state<string | null>(null);
  let editingLabel = $state(false);
  let labelDraft = $state('');
  let labelError = $state('');
  let savingLabel = $state(false);

  let displayName = $derived.by(() => {
    if (!account) return '';
    if (labelOverride !== null) {
      return labelOverride;
    }
    return accountName(account, labels);
  });

  function startEditLabel(): void {
    if (!account) return;
    labelDraft = labels[account.id] ?? account.label ?? accountName(account);
    labelError = '';
    editingLabel = true;
  }

  async function saveLabel(): Promise<void> {
    if (!account || savingLabel) return;
    const value = labelDraft.trim();
    if ([...value].length > 64) {
      labelError = 'Label must be at most 64 characters.';
      return;
    }
    savingLabel = true;
    labelError = '';
    try {
      await setAccountLabel(account.id, value);
      labelOverride = value || null;
      editingLabel = false;
    } catch (e) {
      labelError = describeIpcError(e).message;
    } finally {
      savingLabel = false;
    }
  }

  function cancelEditLabel(): void {
    editingLabel = false;
    labelError = '';
  }

  // ── Tabs ───────────────────────────────────────────────────────────────────

  let tab = $state<TabId>('overview');
  let tabs = $derived(
    ALL_TABS.filter((entry) => entry.id !== 'tokens' || (account !== null && chain === 'evm')),
  );
  let currentTab = $derived(tabs.some((entry) => entry.id === tab) ? tab : 'overview');

  function selectTab(next: TabId): void {
    tab = next;
  }

  function onTabKeydown(event: KeyboardEvent, index: number): void {
    const last = tabs.length - 1;
    let next = index;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') next = index === last ? 0 : index + 1;
    else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') next = index === 0 ? last : index - 1;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = last;
    else return;
    event.preventDefault();
    const target = tabs[next];
    if (!target) return;
    tab = target.id;
    queueMicrotask(() => {
      document.getElementById(`account-tab-${target.id}`)?.focus();
    });
  }

  // ── Tokens tab ─────────────────────────────────────────────────────────────

  interface TokenBalanceRow {
    token: SavedToken;
    balance: string;
    error: string | null;
  }

  let tokensLoading = $state(false);
  let tokenRows = $state<TokenBalanceRow[]>([]);

  async function loadTokensFor(acc: Account): Promise<void> {
    const accountId = acc.id;
    tokensLoading = true;
    const watched = tokenStore.tokens.filter((token) => token.network === acc.network);
    try {
      const rows = await Promise.all(
        watched.map(async (token): Promise<TokenBalanceRow> => {
          try {
            const raw = await tokenBalance(token.network, token.address, acc.address);
            return { token, balance: fromBaseUnits(raw, token.decimals), error: null };
          } catch (e) {
            return { token, balance: '', error: describeIpcError(e).message };
          }
        }),
      );
      if (lastAccountId !== accountId) return;
      tokenRows = rows;
    } catch {
      if (lastAccountId === accountId) tokenRows = [];
    } finally {
      if (lastAccountId === accountId) tokensLoading = false;
    }
  }

  // ── Activity tab ───────────────────────────────────────────────────────────

  let historyLoading = $state(false);
  let historyLoadedFor = $state('');
  let historyRows = $state<RecentActivityItem[]>([]);

  async function loadHistoryFor(acc: Account): Promise<void> {
    const accountId = acc.id;
    historyLoading = true;
    try {
      const transactions = await getTransactionHistory(acc.address, acc.network, 50);
      if (lastAccountId !== accountId) return;
      historyRows = transactions.map((tx) => activityItemFromTx(tx, acc));
    } catch {
      if (lastAccountId === accountId) historyRows = [];
    } finally {
      if (lastAccountId === accountId) {
        historyLoading = false;
        historyLoadedFor = accountId;
      }
    }
  }

  // ── Account switch reset + tab data loading ────────────────────────────────

  $effect(() => {
    const id = account?.id ?? '';
    if (id === lastAccountId) return;
    lastAccountId = id;
    labelOverride = null;
    editingLabel = false;
    labelError = '';
    tab = 'overview';
    tokensLoading = false;
    tokenRows = [];
    historyLoading = false;
    historyLoadedFor = '';
    historyRows = [];
    copiedAnnounce = '';
  });

  $effect(() => {
    const acc = account;
    const active = currentTab;
    if (!ready || !acc) return;
    if (active === 'tokens') {
      untrack(() => void loadTokensFor(acc));
    } else if (active === 'activity' && historyLoadedFor !== acc.id) {
      untrack(() => void loadHistoryFor(acc));
    }
  });

  // Load the encrypted label map on mount so a deep-linked account shows its
  // saved name even when the route is entered without a Home visit.
  $effect(() => {
    if (!ready) return;
    untrack(() => void refreshLabels());
  });

  // Load the opt-in fiat settings/snapshot when deep-linked without a Home visit.
  $effect(() => {
    if (!ready) return;
    untrack(() => void loadFiat());
  });

  // ── Refresh ────────────────────────────────────────────────────────────────

  let busy = $state(false);

  async function handleRefresh(): Promise<void> {
    if (busy || !account) return;
    busy = true;
    try {
      await refreshBalances();
      if (currentTab === 'activity') await loadHistoryFor(account);
      if (currentTab === 'tokens') await loadTokensFor(account);
    } catch {
      // Balance errors surface per-account through balanceError.
    } finally {
      busy = false;
    }
  }

  // ── Keyboard: C copies the address (ignored while typing) ──────────────────

  function announceCopy(message: string): void {
    copiedAnnounce = message;
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copiedAnnounce = '';
      copyTimer = null;
    }, 2000);
  }

  async function copyAddressShortcut(): Promise<void> {
    if (!account) return;
    try {
      if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
        throw new Error('Clipboard unavailable');
      }
      await navigator.clipboard.writeText(account.address);
      announceCopy('Address copied to clipboard');
    } catch {
      announceCopy('Could not copy address');
    }
  }

  function onWindowKeydown(event: KeyboardEvent): void {
    if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
    if (event.key.toLowerCase() !== 'c') return;
    if (isTypingTarget(event.target)) return;
    if (!account) return;
    event.preventDefault();
    void copyAddressShortcut();
  }

  onDestroy(() => {
    if (copyTimer) clearTimeout(copyTimer);
  });
</script>

<svelte:window onkeydown={onWindowKeydown} />

<div class="account-page" data-testid="account-page">
  <span class="sr" aria-live="polite">{copiedAnnounce}</span>

  {#if !ready}
    <h1 class="sr">Account</h1>
    <div class="loading-state" data-testid="account-loading" aria-busy="true">
      <Skeleton width="180px" height="14px" radius="chip" />
      <div class="loading-head">
        <Skeleton width="40px" height="40px" radius="chip" />
        <div class="loading-text">
          <Skeleton width="220px" height="28px" radius="input" />
          <Skeleton width="160px" height="14px" radius="chip" />
        </div>
      </div>
      <div class="loading-card">
        <Skeleton width="100%" height="16px" radius="chip" />
        <Skeleton width="80%" height="16px" radius="chip" />
        <Skeleton width="45%" height="40px" radius="input" />
      </div>
    </div>
  {:else if !account}
    <div class="not-found" data-testid="account-not-found">
      <h1>Account not found</h1>
      <Card padding="md">
        <EmptyState
          icon="wallet"
          title="We couldn't find that account"
          description="This account isn't in your vault — it may have been added on another device or the link may be incomplete."
        >
          <Button variant="primary" label="Back to Home" onclick={() => void goto('/')} />
        </EmptyState>
      </Card>
    </div>
  {:else}
    <nav class="breadcrumb" aria-label="Breadcrumb">
      <a
        class="crumb-link"
        href="/"
        onclick={(event) => {
          event.preventDefault();
          void goto('/');
        }}
      >
        Home
      </a>
      <span class="crumb-sep" aria-hidden="true">/</span>
      <span class="crumb-current">{networkName} · {displayName}</span>
    </nav>

    <header class="account-header">
      <div class="identity">
        <Identicon address={account.address} size={40} shape="rounded" />
        <div class="identity-text">
          {#if editingLabel}
            <form
              class="label-form"
              onsubmit={(event) => {
                event.preventDefault();
                void saveLabel();
              }}
            >
              <Field id="account-label" label="Account label" bind:value={labelDraft} error={labelError} maxlength={64} />
              <span data-testid="label-save">
                <Button type="submit" size="sm" label="Save" busy={savingLabel} disabled={savingLabel} />
              </span>
              <Button type="button" size="sm" variant="ghost" label="Cancel" onclick={cancelEditLabel} />
            </form>
          {:else}
            <div class="name-row">
              <h1>{displayName}</h1>
              <span data-testid="label-edit">
                <Button size="sm" variant="ghost" label="Edit label" onclick={startEditLabel} />
              </span>
            </div>
          {/if}
          <div class="badges">
            <Badge tone="neutral" label={networkName} />
            {#if isTestnet}
              <Badge tone="warn" label="Testnet" />
            {/if}
            <Badge tone={badge ? 'readonly' : 'accent'} label={typeLabel} />
          </div>
        </div>
      </div>
      <div class="header-actions">
        <span data-testid="account-refresh">
          <Button variant="secondary" size="sm" icon="refresh" label="Refresh" busy={busy} onclick={() => void handleRefresh()} />
        </span>
      </div>
    </header>

    <div class="address-card">
      <div class="address-row">
        <AddressBlock address={account.address} />
        <CopyButton value={account.address} label="Copy Address" />
      </div>
      {#if derivationPath}
        <p class="path-line">
          Derivation path <code class="path-mono">{derivationPath}</code>
        </p>
      {/if}
    </div>

    <div class="tablist" role="tablist" aria-label="Account sections">
      {#each tabs as entry, index (entry.id)}
        <button
          type="button"
          role="tab"
          id={`account-tab-${entry.id}`}
          class="tab"
          class:active={currentTab === entry.id}
          aria-selected={currentTab === entry.id ? 'true' : 'false'}
          tabindex={currentTab === entry.id ? 0 : -1}
          aria-controls={`account-panel-${entry.id}`}
          data-testid={`tab-${entry.id}`}
          onclick={() => selectTab(entry.id)}
          onkeydown={(event) => onTabKeydown(event, index)}
        >
          {entry.label}
        </button>
      {/each}
    </div>

    {#if currentTab === 'overview'}
      <div
        class="panel"
        role="tabpanel"
        id="account-panel-overview"
        aria-labelledby="account-tab-overview"
        data-testid="panel-overview"
      >
        {#if notice}
          <div data-testid="readonly-notice">
            <Callout tone={kind === 'hardware' ? 'info' : 'warn'} title="Read-only account">{notice}</Callout>
          </div>
        {/if}
        <Card padding="md">
          <div class="balance-block">
            <p class="balance-label">Balance</p>
            <AmountText value={accountBalanceString(account)} size={40} suffix={unit} />
            {#if accountFiat !== null && fiatSnapshot}
              <p class="balance-fiat" data-testid="account-fiat">
                <span class="balance-fiat-value">
                  ≈ {formatFiat(accountFiat, fiatSnapshot.currency)}
                </span>
                {#if fiatProvenanceText}
                  <span class="balance-fiat-source" data-testid="account-fiat-provenance">
                    {fiatProvenanceText}
                  </span>
                {/if}
                {#if fiatStale}
                  <Badge tone="warn" label="Stale" />
                {/if}
              </p>
            {/if}
            {#if account.balanceError}
              <div data-testid="balance-error">
                <Callout tone="error" title="Couldn't read balance">{account.balanceError}</Callout>
              </div>
            {/if}
          </div>
          <div class="overview-actions">
            {#if canSend}
              <Button variant="primary" icon="send" label="Send" onclick={() => void goto(sendHref)} />
            {:else}
              <span data-testid="send-disabled">
                <Button variant="primary" icon="send" label="Send" disabled />
              </span>
            {/if}
            <Button variant="secondary" icon="receive" label="Receive" onclick={() => void goto(receiveHref)} />
            <CopyButton value={account.address} label="Copy Address" variant="secondary" />
          </div>
          {#if !canSend && notice}
            <p class="send-reason" data-testid="send-disabled-reason">Send is disabled — {notice}</p>
          {/if}
        </Card>
      </div>
    {:else if currentTab === 'tokens'}
      <div
        class="panel"
        role="tabpanel"
        id="account-panel-tokens"
        aria-labelledby="account-tab-tokens"
        data-testid="panel-tokens"
      >
        <Card padding="md">
          <div class="panel-head">
            <h2>Tokens</h2>
            <span class="panel-sub">{networkName} · ERC-20 watch list</span>
          </div>
          {#if tokensLoading}
            <div class="tokens-loading" data-testid="tokens-loading" aria-busy="true">
              {#each [0, 1] as slot (slot)}
                <div class="token-row">
                  <Skeleton width="140px" height="16px" radius="input" />
                  <Skeleton width="90px" height="16px" radius="input" />
                </div>
              {/each}
            </div>
          {:else if tokenRows.length === 0}
            <div data-testid="tokens-empty">
              <EmptyState
                icon="grid"
                title="No watched tokens"
                description="Add an ERC-20 contract on the Tokens page to track its balance for this account."
              />
            </div>
          {:else}
            <ul class="token-list" data-testid="token-list">
              {#each tokenRows as row (row.token.address)}
                <li class="token-row" data-testid="token-row">
                  <div class="token-main">
                    <span class="token-symbol">{row.token.symbol}</span>
                    <span class="token-name">{row.token.name}</span>
                    <span class="token-contract">{truncateAddress(row.token.address)}</span>
                  </div>
                  {#if row.error}
                    <span class="token-error">{row.error}</span>
                  {:else}
                    <AmountText value={row.balance} size={20} suffix={row.token.symbol} />
                  {/if}
                  {#if canSend}
                    <Button
                      size="sm"
                      variant="secondary"
                      label="Send"
                      onclick={() =>
                        void goto(`/send?chain=${account.network}&token=${row.token.address}`)}
                    />
                  {:else}
                    <Button size="sm" variant="secondary" label="Send" disabled />
                  {/if}
                </li>
              {/each}
            </ul>
          {/if}
        </Card>
      </div>
    {:else}
      <div
        class="panel"
        role="tabpanel"
        id="account-panel-activity"
        aria-labelledby="account-tab-activity"
        data-testid="panel-activity"
      >
        <Card padding="md">
          <div class="panel-head">
            <h2>Activity</h2>
            <a class="view-all" href="/activity">Open full activity →</a>
          </div>
          {#if historyLoading}
            <div class="history-loading" data-testid="history-loading" aria-busy="true">
              {#each [0, 1, 2] as slot (slot)}
                <div class="history-skeleton">
                  <Skeleton width="32px" height="32px" radius="chip" />
                  <Skeleton width="60%" height="12px" radius="chip" />
                </div>
              {/each}
            </div>
          {:else if historyRows.length === 0}
            <div data-testid="history-empty">
              <EmptyState
                icon="activity"
                title="No transactions yet"
                description="Activity for this account appears once it has on-chain history."
              />
            </div>
          {:else}
            <ul class="history-list" data-testid="history-list">
              {#each historyRows as item (item.key)}
                <TxRow {item} showNetwork />
              {/each}
            </ul>
          {/if}
        </Card>
      </div>
    {/if}
  {/if}
</div>

<style>
  .account-page {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .sr {
    position: absolute;
    inline-size: 1px;
    block-size: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }
  .breadcrumb {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-tertiary);
  }
  .crumb-link {
    color: var(--g-text-secondary);
    text-decoration: none;
    border-radius: var(--g-radius-input);
  }
  .crumb-link:hover {
    color: var(--g-text-primary);
  }
  .crumb-link:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .crumb-sep {
    color: var(--g-text-tertiary);
  }
  .crumb-current {
    color: var(--g-text-secondary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .account-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--g-space-16);
  }
  .identity {
    display: flex;
    align-items: flex-start;
    gap: var(--g-space-12);
    min-inline-size: 0;
  }
  .identity-text {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    min-inline-size: 0;
  }
  .name-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  h1 {
    margin: 0;
    font-size: var(--g-type-heading-size);
    line-height: var(--g-type-heading-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .badges {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .label-form {
    display: flex;
    align-items: flex-end;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .header-actions {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
  }
  .address-card {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    padding: var(--g-space-12) var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .address-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--g-space-12);
  }
  .path-line {
    margin: 0;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-tertiary);
  }
  .path-mono {
    font-family: var(--g-font-mono);
    color: var(--g-text-secondary);
  }
  .tablist {
    display: flex;
    align-items: center;
    gap: var(--g-space-4);
    border-block-end: 1px solid var(--g-hairline);
  }
  .tab {
    position: relative;
    padding: var(--g-space-8) var(--g-space-12);
    background: transparent;
    border: none;
    border-block-end: 2px solid transparent;
    color: var(--g-text-secondary);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
    transition:
      color var(--g-dur-fast) var(--g-ease-std),
      border-color var(--g-dur-fast) var(--g-ease-std);
  }
  .tab:hover {
    color: var(--g-text-primary);
  }
  .tab.active {
    color: var(--g-text-primary);
    border-block-end-color: var(--g-accent);
  }
  .tab:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .balance-block {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .balance-fiat {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    margin: var(--g-space-4) 0 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-variant-numeric: tabular-nums;
  }
  .balance-fiat-value {
    color: var(--g-text-secondary);
    font-weight: var(--g-weight-medium);
  }
  .balance-fiat-source {
    color: var(--g-text-tertiary);
  }
  .balance-label {
    margin: 0;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--g-text-tertiary);
  }
  .overview-actions {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .send-reason {
    margin: 0;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-secondary);
  }
  .panel-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .panel-head h2 {
    margin: 0;
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .panel-sub {
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-tertiary);
  }
  .view-all {
    color: var(--g-accent);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    text-decoration: none;
  }
  .view-all:hover {
    color: var(--g-accent-hover);
  }
  .view-all:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .token-list,
  .history-list {
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .token-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--g-space-12);
    padding-block: var(--g-space-12);
    border-block-end: 1px solid var(--g-hairline);
  }
  .token-row:last-child {
    border-block-end: none;
  }
  .token-main {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .token-symbol {
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .token-name {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .token-contract {
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-tertiary);
  }
  .token-error {
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-critical);
  }
  .tokens-loading,
  .history-loading {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .history-skeleton {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
  }
  .loading-state {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .loading-head {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
  }
  .loading-text {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .loading-card {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .not-found {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  @media (max-width: 599px) {
    .account-header {
      flex-direction: column;
      align-items: stretch;
    }
    .address-row {
      align-items: flex-start;
    }
  }
</style>
