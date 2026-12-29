<script lang="ts">
  import { untrack } from 'svelte';
  import TrustChip from '$lib/trust/TrustChip.svelte';
  import AddressBlock from '$lib/ui/AddressBlock.svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import Button from '$lib/ui/Button.svelte';
  import CopyButton from '$lib/ui/CopyButton.svelte';
  import Field from '$lib/ui/Field.svelte';
  import Identicon from '$lib/ui/Identicon.svelte';
  import OfflineBanner from '$lib/ui/OfflineBanner.svelte';
  import Select from '$lib/ui/Select.svelte';
  import { openEvidence } from '$lib/shell/inspector.svelte';
  import { chainLabel } from '$lib/capabilities/matrix';
  import { layoutModeForWidth } from '$lib/shell/layout';
  import { viewport } from '$lib/shell/viewport.svelte';
  import { sendChipFor, type ChainId } from '$lib/wallet/walletModel';
  import QrCode from './QrCode.svelte';
  import { downloadQrPng, qrPngFilename } from './qrPng';
  import {
    ADDRESS_ERROR_TEXT,
    RECEIVE_CHAIN_ORDER,
    adjacentChain,
    networkDisplayName,
    qrPayload,
    selectAccountForChain,
    type ReceiveAccount,
    type ReceiveState,
  } from './receiveModel';
  import './receiveView.css';

  let {
    chain,
    address = '',
    accounts = [],
    selectedAccountId = '',
    state: viewState = 'ok',
    offline = false,
    lastUpdated = '',
    initialAmount = '',
    onchainchange,
    onaccountchange,
  }: {
    chain: ChainId;
    address?: string;
    accounts?: ReceiveAccount[];
    selectedAccountId?: string;
    state?: ReceiveState;
    offline?: boolean;
    lastUpdated?: string;
    initialAmount?: string;
    onchainchange?: (chain: ChainId) => void;
    onaccountchange?: (accountId: string) => void;
  } = $props();

  let copyWrap: HTMLSpanElement | undefined = $state();
  let requestAmount = $state(untrack(() => initialAmount));

  let isPhone = $derived(layoutModeForWidth(viewport.width) === 'phone');
  let qrSize = $derived<240 | 200>(isPhone ? 200 : 240);
  let chip = $derived(sendChipFor(chain));
  let canCopy = $derived(viewState === 'ok' && address.length > 0);
  let selectedAccount = $derived(
    viewState === 'ok' ? selectAccountForChain(accounts, chain, selectedAccountId) : null,
  );
  let showPicker = $derived(viewState === 'ok' && accounts.length > 1);
  let accountOptions = $derived(
    accounts.map((account) => ({
      value: account.id,
      label: `${networkDisplayName(account.network)} · #${account.index ?? 0} · ${account.address.slice(0, 8)}…${account.address.slice(-4)}`,
    })),
  );
  let accountBadge = $derived.by(() => {
    const account = selectedAccount;
    if (!account) return '';
    if (account.watch_only) return 'Watch-only';
    if (account.hardware) return 'Hardware · Read-only';
    if (account.multisig) return `${account.multisig.m}-of-${account.multisig.n} Multisig`;
    return '';
  });
  let qrValue = $derived(
    viewState === 'ok' && address
      ? qrPayload(chain, address, requestAmount, selectedAccount?.network)
      : address,
  );

  function setChain(next: ChainId) {
    if (next === chain) return;
    onchainchange?.(next);
  }

  function copy() {
    if (!canCopy || viewState !== 'ok' || !address) return;
    copyWrap?.querySelector<HTMLButtonElement>('button')?.click();
  }

  function download() {
    if (!canCopy || viewState !== 'ok' || !address) return;
    downloadQrPng(qrValue, qrPngFilename(chain, address));
  }

  function onKeydown(event: KeyboardEvent) {
    if (event.metaKey || event.ctrlKey || event.altKey) return;
    const target = event.target as HTMLElement | null;
    if (
      target &&
      (target.tagName === 'INPUT' ||
        target.tagName === 'TEXTAREA' ||
        target.tagName === 'SELECT' ||
        target.isContentEditable)
    ) {
      return;
    }
    if (event.key === 'ArrowLeft') {
      event.preventDefault();
      setChain(adjacentChain(chain, -1));
      return;
    }
    if (event.key === 'ArrowRight') {
      event.preventDefault();
      setChain(adjacentChain(chain, 1));
      return;
    }
    if ((event.key === 'c' || event.key === 'C') && !event.repeat) {
      event.preventDefault();
      copy();
    }
  }
</script>

<svelte:window onkeydown={onKeydown} />

<div class="receive-view" data-testid="receive-view" data-chain={chain} data-state={viewState}>
  {#if offline}
    <OfflineBanner {lastUpdated} />
  {/if}

  <header class="page-header" data-testid="page-header">
    <h1>Receive</h1>
  </header>

  <div class="segmented" role="group" aria-label="Chain" data-testid="chain-segment">
    {#each RECEIVE_CHAIN_ORDER as item (item)}
      <button
        type="button"
        class="segment"
        aria-pressed={item === chain}
        data-testid="chain-{item}"
        onclick={() => setChain(item)}
      >
        {chainLabel(item)}
      </button>
    {/each}
  </div>

  {#if showPicker}
    <div class="account-picker" data-testid="receive-account-picker">
      <Select
        id="receive-account"
        label="Account"
        value={selectedAccount?.id ?? selectedAccountId}
        options={accountOptions}
        onchange={(value) => onaccountchange?.(value)}
      />
    </div>
  {/if}

  <div class="trust-row" data-testid="receive-trust-row">
    <TrustChip fact={chip} chain={chainLabel(chain)} context="send" onopen={openEvidence} />
    {#if accountBadge}
      <span data-testid="receive-account-badge">
        <Badge tone="readonly" label={accountBadge} />
      </span>
    {/if}
  </div>

  <section class="receive-card">
    {#if viewState === 'loading'}
      <div
        class="qr-placeholder"
        data-testid="qr-loading"
        role="status"
        aria-label="Loading address"
        style="--qr-size: {qrSize}px"
      ></div>
    {:else if viewState === 'error'}
      <p class="error" role="alert" data-testid="receive-error">{ADDRESS_ERROR_TEXT}</p>
    {:else}
      <QrCode value={qrValue} size={qrSize} />

      {#if selectedAccount}
        <div class="account-meta" data-testid="receive-account-meta">
          <Identicon address={address} size={20} />
          <span class="account-name">
            {networkDisplayName(selectedAccount.network)}{#if selectedAccount.label} · {selectedAccount.label}{/if}
            · Account #{selectedAccount.index ?? 0}
          </span>
        </div>
      {/if}

      <div class="address-row">
        <div class="address-wrap" data-testid="receive-address">
          <AddressBlock {address} />
        </div>
        <span class="copy-slot" bind:this={copyWrap} data-testid="receive-copy">
          <CopyButton value={address} label="Copy" copiedLabel="Copied" />
        </span>
        <Button
          variant="secondary"
          label="Download PNG"
          size="sm"
          disabled={!canCopy}
          onclick={download}
        />
      </div>

      <details class="amount-builder" data-testid="receive-amount-builder" open={Boolean(initialAmount)}>
        <summary>Request specific amount</summary>
        <div class="amount-field">
          <Field
            id="receive-amount"
            label="Request amount (optional)"
            value={requestAmount}
            placeholder="0.0"
            inputmode="decimal"
            autocomplete="off"
            helper="Encoded into the QR as a payment URI (BIP-21 / EIP-681 / monero:)."
            oninput={(event) => (requestAmount = (event.currentTarget as HTMLInputElement).value)}
          />
        </div>
      </details>
    {/if}
  </section>
</div>
