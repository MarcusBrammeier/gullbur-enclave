<script lang="ts">
  let {
    size = 16,
    label = '',
  }: {
    size?: number;
    /** When set the spinner exposes role="status"; otherwise it is decorative. */
    label?: string;
  } = $props();
</script>

<span
  class="spinner"
  role={label ? 'status' : undefined}
  aria-label={label || undefined}
  aria-hidden={label ? undefined : 'true'}
>
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
    <circle class="track" cx="12" cy="12" r="9" stroke="currentColor" stroke-width="2.5" />
    <path
      class="arc"
      d="M21 12a9 9 0 0 0-9-9"
      stroke="currentColor"
      stroke-width="2.5"
      stroke-linecap="round"
    />
  </svg>
</span>

<style>
  .spinner {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: currentColor;
  }
  .track {
    opacity: 0.25;
  }
  svg {
    animation: spin var(--g-dur-spin) var(--g-ease-std) infinite;
  }
  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }
  @media (prefers-reduced-motion: reduce) {
    svg {
      animation: none;
    }
  }
  :global([data-motion='reduced']) svg {
    animation: none;
  }
</style>
