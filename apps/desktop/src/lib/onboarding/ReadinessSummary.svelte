<script lang="ts">
  import Icon from '$lib/ui/Icon.svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import { MATRIX } from '$lib/capabilities/matrix';
  import type { IconName } from '$lib/ui/icons';

  const CHAINS: readonly {
    id: string;
    code: string;
    name: string;
    icon: IconName;
  }[] = [
    { id: 'btc', code: 'BTC', name: 'Bitcoin', icon: 'wallet' },
    { id: 'ltc', code: 'LTC', name: 'Litecoin', icon: 'bolt' },
    { id: 'evm', code: 'EVM', name: 'Ethereum', icon: 'globe' },
    { id: 'xmr', code: 'XMR', name: 'Monero', icon: 'shield' },
  ];

  let total = $derived(MATRIX.capabilities.length);
  let rows = $derived(
    CHAINS.map((chain) => {
      const supported = MATRIX.cells.filter(
        (cell) => cell.chain === chain.id && cell.state === 'supported',
      ).length;
      return { ...chain, supported };
    }),
  );
</script>

<div class="readiness" data-testid="readiness-summary">
  <p class="intro">
    Four chains, {total} capabilities each — evidence comes from the CI capability matrix.
  </p>
  <ul class="chain-list">
    {#each rows as row (row.id)}
      <li class="chain-row" data-testid="readiness-chain-{row.id}">
        <span class="chain-icon" aria-hidden="true"><Icon name={row.icon} size={18} /></span>
        <span class="chain-name">
          <span class="chain-code">{row.code}</span>
          <span class="chain-label">{row.name}</span>
        </span>
        <Badge tone="verified" label="{row.supported}/{total} verified" />
      </li>
    {/each}
  </ul>
  <a class="matrix-link" href="/capabilities" data-testid="readiness-link">
    Inspect full capability matrix
    <Icon name="chevronRight" size={14} />
  </a>
</div>

<style>
  .readiness {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .intro {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .chain-list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .chain-row {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
  }
  .chain-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex: none;
    inline-size: var(--g-control-sm);
    block-size: var(--g-control-sm);
    color: var(--g-accent);
    background: var(--g-accent-subtle);
    border-radius: var(--g-radius-chip);
  }
  .chain-name {
    display: flex;
    align-items: baseline;
    gap: var(--g-space-8);
    flex: 1;
    min-inline-size: 0;
  }
  .chain-code {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
    font-family: var(--g-font-mono);
  }
  .chain-label {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .matrix-link {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-4);
    align-self: flex-start;
    color: var(--g-accent-hover);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    text-decoration: underline;
  }
  .matrix-link:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
</style>
