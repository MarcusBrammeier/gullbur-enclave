<script lang="ts">
  import { hashAddress, identiconCells } from './identicon';

  let {
    address,
    size = 20,
    shape = 'rounded' as 'rounded' | 'circle' | 'square',
    label = '',
  }: {
    address: string;
    size?: number;
    shape?: 'rounded' | 'circle' | 'square';
    /** Provide a label to expose the identicon as an image; omit for decorative. */
    label?: string;
  } = $props();

  const cells = $derived(identiconCells(address));
  const hash = $derived(hashAddress(address));
</script>

<svg
  class="identicon {shape}"
  width={size}
  height={size}
  viewBox="0 0 7 7"
  role={label ? 'img' : undefined}
  aria-label={label || undefined}
  aria-hidden={label ? undefined : 'true'}
  data-hash={hash}
>
  <rect class="bg" x="0" y="0" width="7" height="7" />
  <g transform="translate(1 1)">
    {#each cells as on, i}
      {#if on}
        <rect class="cell" x={i % 5} y={Math.floor(i / 5)} width="1" height="1" />
      {/if}
    {/each}
  </g>
</svg>

<style>
  .identicon {
    display: inline-block;
    flex: none;
    vertical-align: middle;
    overflow: hidden;
  }
  .rounded {
    border-radius: var(--g-radius-chip);
  }
  .circle {
    border-radius: 50%;
  }
  .square {
    border-radius: 0;
  }
  .bg {
    fill: var(--g-surface-2);
  }
  .cell {
    fill: var(--g-accent);
  }
</style>
