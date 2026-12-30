<script lang="ts">
  /**
   * ApprovalHost — global approval surface (M6a), mounted once from the root
   * layout. Starts the approval watcher on mount and shows the oldest pending
   * request that is not claimed by the send flow. Other pending requests wait
   * their turn; the count is shown when more than one is waiting.
   */
  import { onDestroy, onMount } from 'svelte';
  import { approvalWatch, isClaimed } from './approvalWatch.svelte';
  import GenericApprovalWindow from './GenericApprovalWindow.svelte';

  let unclaimed = $derived(
    approvalWatch.pending
      .filter((request) => !isClaimed(request.id))
      .slice()
      .sort((a, b) => a.created_at - b.created_at),
  );
  let active = $derived(unclaimed[0] ?? null);
  let moreCount = $derived(Math.max(0, unclaimed.length - 1));

  onMount(() => {
    approvalWatch.start();
  });

  onDestroy(() => {
    approvalWatch.stop();
  });
</script>

{#if active}
  {#key active.id}
    <GenericApprovalWindow request={active} />
  {/key}
  {#if moreCount > 0}
    <p class="more-pending" role="status" data-testid="approval-more-pending">
      {moreCount} more pending
    </p>
  {/if}
{/if}

<style>
  .more-pending {
    position: fixed;
    inset-block-end: var(--g-space-16);
    inset-inline: 0;
    z-index: var(--g-z-approval-badge);
    margin: 0 auto;
    inline-size: fit-content;
    padding: var(--g-space-4) var(--g-space-12);
    background: var(--g-surface-2);
    color: var(--g-text-secondary);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-chip);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
</style>
