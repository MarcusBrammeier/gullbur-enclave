<script lang="ts">
  import SendFlow from '$lib/send/SendFlow.svelte';
  import { SEND_STEPS, type SendStep } from '$lib/send/sendModel';
  import { DEMO_BUILD } from '$lib/demo/env';
  import { chainFamily, type ChainId } from '$lib/wallet/walletModel';

  // Route query params: chain (family or network id), to, amount, token, from
  // (deep links from Wallet/Tokens/Receive). `?demo=1&step=...` is the
  // screenshot/demo helper only — gated to dev or the compile-time demo build.
  const HARNESS = import.meta.env.DEV || DEMO_BUILD;
  const query =
    typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null;
  const CHAIN_IDS: readonly ChainId[] = ['btc', 'evm', 'ltc', 'xmr'];
  const rawChain = query?.get('chain') ?? '';
  let initialChain: ChainId | null = null;
  let initialNetwork: string | null = null;
  if (CHAIN_IDS.includes(rawChain as ChainId)) {
    initialChain = rawChain as ChainId;
  } else if (rawChain) {
    const family = chainFamily(rawChain);
    if (family) {
      initialChain = family;
      initialNetwork = rawChain;
    }
  }
  const initialToken = query?.get('token') ?? '';
  if (!initialChain && initialToken) initialChain = 'evm';
  const initialTo = query?.get('to') ?? '';
  const initialAmount = query?.get('amount') ?? '';
  const initialFrom = query?.get('from') ?? '';
  const demo = HARNESS && query?.get('demo') === '1';
  const rawStep = HARNESS ? (query?.get('step') ?? '') : '';
  const demoStep: SendStep | null =
    demo && SEND_STEPS.includes(rawStep as SendStep) ? (rawStep as SendStep) : null;
</script>

<div class="send-page" data-testid="send-page">
  <SendFlow
    {demo}
    {demoStep}
    {initialChain}
    {initialNetwork}
    {initialTo}
    {initialAmount}
    {initialToken}
    {initialFrom}
  />
</div>

<style>
  .send-page {
    display: flex;
    flex-direction: column;
  }
</style>
