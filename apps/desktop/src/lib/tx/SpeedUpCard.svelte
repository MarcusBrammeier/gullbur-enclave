<script lang="ts">
  /**
   * Standalone fee-bump / speed-up card (capabilities page until /tools P2d).
   *
   * Thin card wrapper around `SpeedUpPanel`; the contextual Activity surface
   * mounts the same panel with a pending-transaction context.
   */
  import SpeedUpPanel from './SpeedUpPanel.svelte';
</script>

<section class="speedup-card" data-testid="speedup-card" aria-label="Fee bump / speed up">
  <SpeedUpPanel />
</section>

<style>
  .speedup-card {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    margin-block-start: var(--g-space-24);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    box-shadow: var(--g-shadow-sm);
  }
</style>
