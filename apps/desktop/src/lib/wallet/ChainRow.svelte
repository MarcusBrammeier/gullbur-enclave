<script lang="ts">
  /**
   * ChainRow (P1b) — one chain group card on Home: header with chain name,
   * trust chip, optional testnet badge and total balance (NumberTween), then
   * one row per account (Identicon + name + truncated address + account-type
   * badge + balance + row actions).
   *
   * Read-only accounts (watch-only, hardware, multisig) never show Send; the
   * badge carries the explicit explanation as a tooltip. No single-key
   * keyboard shortcuts live on the rows — they are real links with the global
   * shortcut registry as the only keyboard path.
   */
  import { goto } from '$app/navigation';
  import Card from '$lib/ui/Card.svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Identicon from '$lib/ui/Identicon.svelte';
  import AmountText from '$lib/ui/AmountText.svelte';
  import Skeleton from '$lib/ui/Skeleton.svelte';
  import TrustChip from '$lib/trust/TrustChip.svelte';
  import { chainLabel } from '$lib/capabilities/matrix';
  import { openEvidence } from '$lib/shell/inspector.svelte';
  import { truncateAddress } from '$lib/utils';
  import NumberTween from './NumberTween.svelte';
  import { enabledFiatPriceForChain, fiatValueForBalance, formatFiat } from '$lib/fiat';
  import type { FiatPricesResponse } from '$lib/types';
  import {
    BALANCE_ERROR_TEXT,
    accountHref,
    sendChipFor,
    type ChainGroup,
  } from './walletModel';

  let {
    group,
    testnetOnly = true,
    onretry,
    fiatPrice = null,
    fiatCurrency = 'usd',
    fiat = null,
  }: {
    group: ChainGroup;
    testnetOnly?: boolean;
    onretry?: (chain: string) => void;
    /** Optional opt-in fiat price for this chain (null hides the fiat line). */
    fiatPrice?: number | null;
    fiatCurrency?: string;
    /** Opt-in fiat snapshot used for per-network breakdown lines. */
    fiat?: FiatPricesResponse | null;
  } = $props();

  let chip = $derived(sendChipFor(group.chain));
  let showSendColumn = $derived(group.send !== 'read_only');
  let chainFiat = $derived(fiatValueForBalance(group.balance, fiatPrice));

  function follow(href: string, event: MouseEvent): void {
    event.preventDefault();
    void goto(href);
  }
</script>

<Card padding="md">
  {#snippet header()}
    <div class="chain-head">
      <div class="chain-title-row">
        <h2 class="chain-name">{group.name}</h2>
        <TrustChip
          fact={chip}
          chain={chainLabel(group.chain)}
          context="broadcast"
          onopen={openEvidence}
        />
        {#if testnetOnly}
          <Badge tone="warn" label="Testnet" />
        {/if}
      </div>
      <div class="chain-total">
        {#if group.state === 'error'}
          <span class="error-text">{BALANCE_ERROR_TEXT}</span>
          <Button size="sm" variant="secondary" onclick={() => onretry?.(group.chain)}>
            Retry
          </Button>
        {:else if group.state === 'loading'}
          <Skeleton width="120px" height="24px" radius="input" />
        {:else}
          <span class="chain-total-values">
            <NumberTween value={group.balance} suffix={group.unit} size={20} />
            {#if chainFiat !== null}
              <span class="chain-fiat" data-testid="chain-fiat">≈ {formatFiat(chainFiat, fiatCurrency)}</span>
            {/if}
          </span>
        {/if}
      </div>
    </div>
  {/snippet}

  {#if group.accounts.length === 0}
    <p class="chain-empty" data-testid="chain-empty">
      {group.state === 'error'
        ? 'Balance unavailable — retry to load this chain.'
        : 'No accounts on this chain yet.'}
    </p>
  {:else}
    {#if group.networks.length > 1 || group.networks.some((net) => net.isTestnet)}
      <ul class="network-breakdown" data-testid="network-breakdown">
        {#each group.networks as net (net.network)}
          {@const netPrice = net.priceChain ? enabledFiatPriceForChain(net.priceChain, fiat) : null}
          {@const netFiat = fiatValueForBalance(net.balance, netPrice)}
          <li class="network-row" data-testid={`network-row-${net.network}`} data-network={net.network}>
            <span class="network-name">
              {net.name}
              {#if net.isTestnet}
                <Badge tone="warn" label="Testnet" />
              {/if}
            </span>
            <span class="network-values">
              {#if net.state === 'error'}
                <span class="error-text">{BALANCE_ERROR_TEXT}</span>
              {:else}
                <AmountText value={net.balance} size={14} suffix={net.unit} />
              {/if}
              {#if netFiat !== null}
                <span class="network-fiat" data-testid={`network-fiat-${net.network}`}>
                  ≈ {formatFiat(netFiat, fiatCurrency)}
                </span>
              {/if}
            </span>
          </li>
        {/each}
      </ul>
    {/if}
    <ul class="account-list">
      {#each group.accounts as account (account.id)}
        <li
          class="account-row"
          data-testid="account-row"
          data-account-id={account.id}
          data-kind={account.kind}
          data-readonly={account.readOnly ? 'true' : 'false'}
          title={account.notice ?? undefined}
        >
          <a
            class="account-id"
            href={accountHref(account)}
            onclick={(event) => follow(accountHref(account), event)}
            aria-label={`Open ${account.name}`}
          >
            <Identicon address={account.address} size={20} />
            <span class="account-text">
              <span class="account-name">{account.name}</span>
              <span class="account-address">{truncateAddress(account.address)}</span>
            </span>
          </a>

          <span class="account-badges">
            {#if account.badge}
              <span title={account.notice ?? undefined}>
                <Badge
                  tone={account.kind === 'hardware' ? 'neutral' : 'readonly'}
                  label={account.badge}
                />
              </span>
            {/if}
          </span>

          <span class="account-balance">
            {#if account.balanceError}
              <span class="account-balance-error" title={account.balanceError}>—</span>
            {:else}
              <AmountText value={account.balance} size={20} suffix={account.unit} />
            {/if}
          </span>

          <span class="account-actions">
            {#if showSendColumn && account.canSend}
              <a
                class="row-action"
                data-action="send"
                href={`/send?chain=${group.chain}`}
                onclick={(event) => follow(`/send?chain=${group.chain}`, event)}
              >
                Send
              </a>
            {/if}
            <a
              class="row-action"
              data-action="receive"
              href={`/receive?chain=${group.chain}`}
              onclick={(event) => follow(`/receive?chain=${group.chain}`, event)}
            >
              Receive
            </a>
          </span>
        </li>
      {/each}
    </ul>
  {/if}
</Card>

<style>
  .chain-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--g-space-12);
    inline-size: 100%;
  }
  .chain-title-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    min-inline-size: 0;
  }
  .chain-name {
    margin: 0;
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .chain-total {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
  }
  .chain-total-values {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: var(--g-space-4);
  }
  .chain-fiat {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-variant-numeric: tabular-nums;
  }
  .error-text {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .chain-empty {
    margin: 0;
    padding-block: var(--g-space-4);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-tertiary);
  }
  .network-breakdown {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    padding-block-end: var(--g-space-8);
    border-block-end: 1px solid var(--g-hairline);
  }
  .network-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-12);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .network-name {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-8);
    color: var(--g-text-secondary);
  }
  .network-values {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-8);
    font-variant-numeric: tabular-nums;
  }
  .network-fiat {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .account-list {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
  }
  .account-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto auto auto;
    align-items: center;
    column-gap: var(--g-space-12);
    row-gap: var(--g-space-8);
    padding-block: var(--g-space-12);
    border-block-end: 1px solid var(--g-hairline);
    transition: background-color var(--g-dur-fast) var(--g-ease-std);
  }
  .account-row:last-child {
    border-block-end: none;
  }
  .account-row:hover {
    background: var(--g-surface-2);
  }
  .account-id {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
    min-inline-size: 0;
    color: inherit;
    text-decoration: none;
    border-radius: var(--g-radius-input);
  }
  .account-id:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .account-text {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .account-name {
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .account-address {
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-secondary);
  }
  .account-badges {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-4);
  }
  .account-balance {
    text-align: end;
    font-variant-numeric: tabular-nums;
  }
  .account-balance-error {
    color: var(--g-text-tertiary);
  }
  .account-actions {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
  }
  .row-action {
    display: inline-flex;
    align-items: center;
    padding: 0;
    background: transparent;
    border: none;
    color: var(--g-text-secondary);
    font-family: inherit;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    text-decoration: none;
    cursor: pointer;
  }
  .row-action:hover {
    color: var(--g-text-primary);
  }
  .row-action:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  @media (max-width: 599px) {
    .account-row {
      grid-template-columns: minmax(0, 1fr) auto;
    }
    .account-badges {
      grid-column: 2;
    }
    .account-balance {
      grid-column: 1;
      text-align: start;
    }
    .account-actions {
      grid-column: 2;
      justify-content: flex-end;
    }
  }
</style>
