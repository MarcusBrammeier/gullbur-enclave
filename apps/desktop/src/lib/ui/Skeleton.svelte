<script lang="ts">
  let {
    width = '100%',
    height = '1em',
    radius = 'input' as 'chip' | 'input' | 'card' | 'xl',
    count = 1,
  }: {
    width?: string;
    height?: string;
    radius?: 'chip' | 'input' | 'card' | 'xl';
    /** Render several stacked lines (takes precedence over a single bar). */
    count?: number;
  } = $props();
</script>

{#if count > 1}
  <span class="stack" aria-hidden="true">
    {#each Array.from({ length: count }) as _, i}
      <span
        class="skeleton line radius-{radius}"
        style={`inline-size: ${i === count - 1 ? '60%' : width}; block-size: ${height};`}
      ></span>
    {/each}
  </span>
{:else}
  <span
    class="skeleton radius-{radius}"
    aria-hidden="true"
    style={`inline-size: ${width}; block-size: ${height};`}
  ></span>
{/if}

<style>
  .skeleton {
    display: block;
    background: var(--g-surface-3);
    animation: skeleton-pulse var(--g-dur-pulse) var(--g-ease-std) infinite alternate;
  }
  .radius-chip {
    border-radius: var(--g-radius-chip);
  }
  .radius-input {
    border-radius: var(--g-radius-input);
  }
  .radius-card {
    border-radius: var(--g-radius-card);
  }
  .radius-xl {
    border-radius: var(--g-radius-xl);
  }
  .stack {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    inline-size: 100%;
  }
  @keyframes skeleton-pulse {
    from {
      opacity: 0.55;
    }
    to {
      opacity: 1;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    .skeleton {
      animation: none;
      opacity: 0.8;
    }
  }
  :global([data-motion='reduced']) .skeleton {
    animation: none;
    opacity: 0.8;
  }
</style>
