<script lang="ts">
  let { lastUpdated = '' }: { lastUpdated?: string } = $props();
</script>

<div class="offline" role="status">
  Offline — balances may be stale.{#if lastUpdated}{' '}Last updated {lastUpdated}.{/if}
</div>

<style>
  .offline {
    height: 32px;
    display: flex;
    align-items: center;
    padding-inline: var(--g-space-12);
    background: var(--g-surface-1);
    border-block-start: 2px solid var(--g-warn);
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-family: var(--g-font-sans);
  }
</style>
