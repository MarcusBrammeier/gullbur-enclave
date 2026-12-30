<script lang="ts">
  let {
    value,
    size = 20,
    suffix = '',
  }: { value: string; size?: 20 | 28 | 40; suffix?: string } = $props();
</script>

<span class="amount size-{size}">
  {value}{#if suffix}<span class="suffix">{suffix}</span>{/if}
</span>

<style>
  .amount {
    font-variant-numeric: tabular-nums;
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .size-20 { font-size: var(--g-type-title-size); line-height: var(--g-type-title-line); }
  .size-28 { font-size: var(--g-type-heading-size); line-height: var(--g-type-heading-line); }
  .size-40 { font-size: var(--g-type-display-size); line-height: var(--g-type-display-line); font-weight: var(--g-weight-semibold); }
  .suffix { margin-inline-start: var(--g-space-4); font-size: var(--g-type-small-size); font-weight: var(--g-weight-normal); color: var(--g-text-secondary); }
</style>
