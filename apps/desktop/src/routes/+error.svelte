<script lang="ts">
  /**
   * Friendly error boundary (+error.svelte, P0c): 404 and runtime errors get
   * human copy, a recovery CTA back to Home and a Copy Diagnostics action.
   */
  import { page } from '$app/state';
  import { goto } from '$app/navigation';
  import Button from '$lib/ui/Button.svelte';
  import Icon from '$lib/ui/Icon.svelte';
  import { pushError, pushInfo } from '$lib/toasts.svelte';

  const status = $derived(typeof page.status === 'number' ? page.status : 500);
  const isNotFound = $derived(status === 404);
  const rawMessage = $derived(
    (page.error as { message?: string } | null | undefined)?.message ?? '',
  );
  const title = $derived(isNotFound ? 'Page not found' : 'Something went wrong');
  const message = $derived(
    rawMessage ||
      (isNotFound
        ? 'That screen does not exist in this build. Head back to the wallet home.'
        : 'The screen could not be loaded. Your vault and funds are unaffected.'),
  );

  async function copyDiagnostics(): Promise<void> {
    const report = {
      status,
      title,
      message,
      path: page.url?.pathname ?? '',
      capturedAt: new Date().toISOString(),
    };
    try {
      await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
      pushInfo('Diagnostics copied to clipboard');
    } catch {
      pushError('Could not copy diagnostics to the clipboard');
    }
  }
</script>

<div class="error-page" data-testid="error-page">
  <div class="error-card">
    <span class="glyph" aria-hidden="true">
      <Icon name={isNotFound ? 'search' : 'alertTriangle'} size={24} />
    </span>
    <p class="status" data-testid="error-status">{status}</p>
    <h1 data-testid="error-title">{title}</h1>
    <p class="detail" data-testid="error-message">{message}</p>
    <div class="actions">
      <Button label="Back to Home" icon="home" onclick={() => void goto('/')} />
      <Button
        label="Copy diagnostics"
        variant="secondary"
        icon="copy"
        onclick={() => void copyDiagnostics()}
      />
    </div>
  </div>
</div>

<style>
  .error-page {
    display: flex;
    align-items: center;
    justify-content: center;
    min-block-size: 60vh;
    padding-block: var(--g-space-32);
  }
  .error-card {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--g-space-12);
    inline-size: 100%;
    max-inline-size: 480px;
    padding: var(--g-space-32);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    text-align: center;
  }
  .glyph {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    inline-size: 44px;
    block-size: 44px;
    border-radius: var(--g-radius-card);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    color: var(--g-text-secondary);
  }
  .status {
    margin: 0;
    color: var(--g-text-tertiary);
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    font-variant-numeric: tabular-nums;
  }
  h1 {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
  }
  .detail {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: center;
    gap: var(--g-space-8);
    margin-block-start: var(--g-space-8);
  }
</style>
