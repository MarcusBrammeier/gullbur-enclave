<script lang="ts">
  let { message, tone = 'status' as 'status' | 'alert' }: { message: string; tone?: 'status' | 'alert' } = $props();
</script>

<div class="toast" role={tone} aria-live={tone === 'alert' ? 'assertive' : 'polite'}>
  {message}
</div>

<style>
  .toast {
    background: var(--g-surface-3);
    color: var(--g-text-primary);
    border-radius: var(--g-radius-card);
    padding: var(--g-space-12) var(--g-space-16);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
</style>
