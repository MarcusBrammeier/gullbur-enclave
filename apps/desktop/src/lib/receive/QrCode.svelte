<script lang="ts">
  import { qrMatrix, qrModulesAttr, qrPath } from './qr';

  let { value, size = 240 }: { value: string; size?: 240 | 200 } = $props();

  let matrix = $derived(qrMatrix(value));
  let path = $derived(qrPath(matrix));
  let rows = $derived(qrModulesAttr(matrix));
</script>

<div
  class="qr-tile"
  data-testid="qr"
  data-size={size}
  data-modules-size={matrix.size}
  data-modules={rows}
  style="--qr-size: {size}px"
>
  <svg
    viewBox="0 0 {matrix.size} {matrix.size}"
    width="100%"
    height="100%"
    role="img"
    aria-label="Address QR code"
    shape-rendering="crispEdges"
    focusable="false"
  >
    <path d={path} />
  </svg>
</div>

<style>
  .qr-tile {
    box-sizing: border-box;
    inline-size: var(--qr-size);
    block-size: var(--qr-size);
    padding: var(--g-space-16);
    background: var(--g-text-primary);
    border-radius: var(--g-radius-card);
  }
  svg {
    display: block;
  }
  path {
    fill: var(--g-canvas);
  }
</style>
