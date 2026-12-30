<script lang="ts">
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import ReceiveView from '$lib/receive/ReceiveView.svelte';
  import { sampleAddress } from '$lib/receive/qr';
  import {
    RECEIVE_CHAIN_ORDER,
    accountsForChain,
    formatUpdatedAt,
    selectAccountForChain,
    type ReceiveAccount,
  } from '$lib/receive/receiveModel';
  import { capabilitiesSeen } from '$lib/onboarding/onboardingModel';
  import { vault } from '$lib/vault.svelte';
  import { DEMO_BUILD } from '$lib/demo/env';
  import { chainFamily, type ChainId } from '$lib/wallet/walletModel';

  // Screenshot / demo helper (`?demo=1`, `?state=loading|error`). Gated to dev
  // or the compile-time demo build; `?chain=`, `?account=` and `?amount=` stay
  // real deep links.
  const HARNESS = import.meta.env.DEV || DEMO_BUILD;
  const query =
    typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null;
  const rawChain = query?.get('chain') ?? '';
  const initialChain: ChainId = RECEIVE_CHAIN_ORDER.includes(rawChain as ChainId)
    ? (rawChain as ChainId)
    : (chainFamily(rawChain) ?? 'btc');
  const initialAccount = query?.get('account') ?? '';
  const initialAmount = query?.get('amount') ?? '';
  const demo = HARNESS && query?.get('demo') === '1';
  const rawState = HARNESS ? (query?.get('state') ?? '') : '';
  const forcedState: 'loading' | 'error' | '' =
    rawState === 'loading' || rawState === 'error' ? rawState : '';

  let chain = $state<ChainId>(initialChain);
  let accountId = $state(initialAccount);
  let seen = $state(false);
  let lastUpdated = $state('');
  let stampKey = '';

  onMount(() => {
    seen = capabilitiesSeen();
    if (!seen) {
      void goto('/onboarding');
    }
  });

  let chainAccounts = $derived(
    accountsForChain(vault.accounts as ReceiveAccount[], chain),
  );
  let selectedAccount = $derived(
    demo ? null : selectAccountForChain(vault.accounts as ReceiveAccount[], chain, accountId),
  );

  let resolved = $derived.by(() => {
    if (!seen) return { state: 'loading' as const, address: '' };
    if (forcedState === 'loading') return { state: 'loading' as const, address: '' };
    if (forcedState === 'error') return { state: 'error' as const, address: '' };
    if (demo) return { state: 'ok' as const, address: sampleAddress(chain) };
    if (!vault.initialized) return { state: 'loading' as const, address: '' };
    if (selectedAccount) return { state: 'ok' as const, address: selectedAccount.address };
    return { state: 'error' as const, address: '' };
  });

  let offline = $derived(!demo && !vault.connected && resolved.state === 'ok');

  // Honest "last updated" for the offline banner: refresh whenever the
  // underlying account/balance data changes.
  $effect(() => {
    if (resolved.state !== 'ok') return;
    const key = `${chain}:${resolved.address}:${vault.accounts
      .map((account: { id?: string; network: string; address: string; balance?: { confirmed?: string } | null }) => `${account.id ?? account.address}:${account.network}:${account.balance?.confirmed ?? ''}`)
      .join('|')}`;
    if (key === stampKey) return;
    stampKey = key;
    lastUpdated = formatUpdatedAt(new Date());
  });

  function changeChain(next: ChainId) {
    chain = next;
    accountId = '';
  }

  function changeAccount(next: string) {
    accountId = next;
  }
</script>

<div class="receive-page" data-testid="receive-page">
  {#if seen}
    <ReceiveView
      {chain}
      address={resolved.address}
      accounts={chainAccounts}
      selectedAccountId={selectedAccount?.id ?? accountId}
      state={resolved.state}
      {offline}
      {lastUpdated}
      {initialAmount}
      onchainchange={changeChain}
      onaccountchange={changeAccount}
    />
  {/if}
</div>

<style>
  .receive-page {
    display: flex;
    flex-direction: column;
  }
</style>
