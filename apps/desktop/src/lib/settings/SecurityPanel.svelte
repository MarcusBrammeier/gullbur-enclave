<script lang="ts">
  /**
   * Security &amp; Backup panel.
   *
   * Reuses `BackupCard` unchanged in its security invariants (1.5 s hold to
   * reveal, 30 s auto-hide, clipboard clear, Esc-to-hide, 3-word verification)
   * and adds the session card with the engine-managed auto-lock note and the
   * Lock Vault Now action (shared `lockVault` session helper).
   */
  import BackupCard from '$lib/security/BackupCard.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Card from '$lib/ui/Card.svelte';
  import { lockVault } from '$lib/shell/session';
  import { AUTO_LOCK_NOTE } from './settingsModel';

  let locking = $state(false);
  let lockError = $state('');

  async function lockNow(): Promise<void> {
    if (locking) return;
    locking = true;
    lockError = '';
    try {
      await lockVault();
    } catch (e) {
      lockError = e instanceof Error ? e.message : String(e);
    } finally {
      locking = false;
    }
  }
</script>

<div class="security-panel" data-testid="security-panel">
  <BackupCard />

  <Card title="Session & auto-lock" lede="Locking ends the unlocked window and cancels pending approvals.">
    <p class="note" data-testid="security-autolock-note">{AUTO_LOCK_NOTE}</p>
    <div class="actions">
      <Button
        variant="secondary"
        label="Lock Vault Now"
        icon="lock"
        busy={locking}
        onclick={() => void lockNow()}
      />
    </div>
    {#if lockError}
      <p class="error" role="alert" data-testid="security-lock-error">{lockError}</p>
    {/if}
  </Card>
</div>

<style>
  .security-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .note {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .actions {
    display: flex;
    gap: var(--g-space-8);
  }
  .error {
    margin: 0;
    color: var(--g-critical);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
</style>
