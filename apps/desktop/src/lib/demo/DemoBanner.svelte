<script lang="ts">
  /**
   * Fixed demo notice. Always rendered by +layout.demo.svelte; there is no
   * close control and no local state, so it cannot be dismissed.
   */
</script>

<div class="demo-banner" role="status" data-testid="demo-banner">
  Demo build — sample data only. No wallet, no keys, no network.
</div>

<style>
  .demo-banner {
    position: fixed;
    inset-block-start: 0;
    inset-inline: 0;
    z-index: 200;
    box-sizing: border-box;
    display: flex;
    align-items: center;
    justify-content: center;
    min-block-size: 32px;
    padding-inline: var(--g-space-16);
    background: var(--g-surface-2);
    border-block-end: 1px solid var(--g-warn);
    color: var(--g-text-primary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: 590;
    text-align: center;
  }
</style>
