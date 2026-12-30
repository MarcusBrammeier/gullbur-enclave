<script lang="ts">
  /**
   * Demo-build replacement for TrustChip.svelte (aliased in vite.demo.config.ts).
   *
   * Renders the real chip with the shared Demo fact, so every chip in the demo
   * bundle shows the unverified state regardless of what the caller passed.
   */
  import RealTrustChip from '../trust/TrustChip.svelte';
  import type { TrustChipContext, TrustFact } from '../trust/types';
  import { demoTrustFact } from './trustDemo';

  interface Props {
    fact: TrustFact;
    chain: string;
    rowBar?: boolean;
    context?: TrustChipContext;
    onopen?: (fact: TrustFact) => void;
  }

  let { chain, rowBar = false, context = 'send', onopen }: Props = $props();

  const demoFact = demoTrustFact();
</script>

<RealTrustChip fact={demoFact} {chain} {rowBar} {context} {onopen} />
