<script lang="ts">
  /**
   * Backup & export card.
   *
   * Hold-to-reveal (1.5 s) asks the vault for the recovery phrase + seed hex
   * (`vault.export_seed`, requires an unlocked vault). The secret is held only
   * in this component's local state, auto-hides after 30 s, and the Copy
   * button clears the clipboard after 30 s (best-effort).
   */
  import { onDestroy } from 'svelte';
  import Button from '$lib/ui/Button.svelte';
  import { exportSeed, vault } from '$lib/vault.svelte';
  import { pickVerifyChallenges, type VerifyChallenge } from '$lib/onboarding/onboardingModel';
  import { registerEscape } from '$lib/shortcuts';
  import type { VaultExportSeedResponse } from '$lib/types';
  import {
    BACKUP_AUTO_HIDE_MS,
    BACKUP_AUTO_HIDE_TEXT,
    BACKUP_HOLD_MS,
    BACKUP_INTRO_TEXT,
    BACKUP_WARNING_TEXT,
    UNLOCK_NEEDED_TEXT,
    backupClipboardText,
    isUnlockRequiredError,
  } from './securityModel';

  let revealed = $state<VaultExportSeedResponse | null>(null);
  let secretVisible = $state(false);
  let busy = $state(false);
  let copied = $state(false);
  let error = $state('');

  // Backup verification — challenges derive from the revealed phrase and are
  // cleared the moment the reveal is hidden. The mnemonic is never persisted.
  let verifying = $state(false);
  let challenges = $state<VerifyChallenge[]>([]);
  let answers = $state<Record<number, string>>({});
  let verifyError = $state('');
  let verified = $state(false);

  let hideTimer: ReturnType<typeof setTimeout> | null = null;
  let clipboardTimer: ReturnType<typeof setTimeout> | null = null;

  function clearHideTimer() {
    if (hideTimer) {
      clearTimeout(hideTimer);
      hideTimer = null;
    }
  }

  function clearClipboard() {
    if (clipboardTimer) {
      clearTimeout(clipboardTimer);
      clipboardTimer = null;
    }
    try {
      void navigator.clipboard?.writeText('').catch(() => {});
    } catch {
      /* best-effort clipboard clear */
    }
  }

  function resetVerify() {
    verifying = false;
    challenges = [];
    answers = {};
    verifyError = '';
    verified = false;
  }

  function hide() {
    clearHideTimer();
    revealed = null;
    secretVisible = false;
    copied = false;
    resetVerify();
  }

  /** Escape hides the seed immediately while it is on screen. */
  $effect(() => {
    if (!revealed) return;
    return registerEscape(() => {
      if (!revealed) return false;
      hideNow();
      return true;
    }, 50);
  });

  /** Auto-lock (Tauri security-lock → unauthenticated) hides + clears clipboard. */
  $effect(() => {
    if (vault.authStatus === 'unauthenticated' && revealed) hideNow();
  });

  function startVerify(): void {
    const phrase = revealed?.mnemonic;
    if (!phrase) return;
    const words = phrase.trim().split(/\s+/).filter(Boolean);
    if (words.length < 3) return;
    // Hide the plaintext secret while the verification quiz is active; the
    // user must explicitly reveal it again afterwards.
    secretVisible = false;
    challenges = pickVerifyChallenges(words, 3);
    answers = {};
    verifyError = '';
    verified = false;
    verifying = true;
  }

  function chooseWord(index: number, word: string): void {
    answers = { ...answers, [index]: word };
  }

  function cancelVerify(): void {
    verifying = false;
    challenges = [];
    answers = {};
    verifyError = '';
  }

  function submitVerify(): void {
    if (challenges.length === 0) return;
    const allAnswered = challenges.every((challenge) => typeof answers[challenge.index] === 'string');
    if (!allAnswered) {
      verifyError = 'Choose a word for each position.';
      return;
    }
    const wrong = challenges.some((challenge) => answers[challenge.index] !== challenge.answer);
    if (wrong) {
      verifyError = 'One or more words are incorrect. Check your written backup and try again.';
      return;
    }
    verifying = false;
    challenges = [];
    answers = {};
    verifyError = '';
    verified = true;
  }

  function hideNow() {
    hide();
    clearClipboard();
  }

  async function reveal(): Promise<void> {
    if (busy) return;
    busy = true;
    error = '';
    try {
      const result = await exportSeed();
      revealed = result;
      secretVisible = true;
      copied = false;
      clearHideTimer();
      hideTimer = setTimeout(() => {
        hideTimer = null;
        hide();
        clearClipboard();
      }, BACKUP_AUTO_HIDE_MS);
    } catch (e) {
      revealed = null;
      const message = e instanceof Error ? e.message : String(e ?? '');
      error = !message || isUnlockRequiredError(message) ? UNLOCK_NEEDED_TEXT : message;
    } finally {
      busy = false;
    }
  }

  async function copy(): Promise<void> {
    if (!revealed) return;
    try {
      await navigator.clipboard.writeText(backupClipboardText(revealed));
      copied = true;
      if (clipboardTimer) clearTimeout(clipboardTimer);
      clipboardTimer = setTimeout(() => {
        clipboardTimer = null;
        try {
          void navigator.clipboard?.writeText('').catch(() => {});
        } catch {
          /* best-effort clipboard clear */
        }
      }, BACKUP_AUTO_HIDE_MS);
    } catch {
      copied = false;
    }
  }

  onDestroy(() => {
    clearHideTimer();
    // Never clear a pending clipboard timer without also wiping the clipboard.
    if (clipboardTimer) clearClipboard();
    revealed = null;
    resetVerify();
  });
</script>

<section class="backup-card" data-testid="backup-card" aria-label="Backup and export">
  <h2 class="card-title">Backup &amp; export</h2>
  <p class="warning" role="note" data-testid="backup-warning">{BACKUP_WARNING_TEXT}</p>

  {#if !revealed}
    <p class="lede" data-testid="backup-intro">{BACKUP_INTRO_TEXT}</p>
    <div class="actions">
      <Button
        label={busy ? 'Revealing…' : 'Hold to reveal'}
        variant="secondary"
        hold={true}
        holdms={BACKUP_HOLD_MS}
        disabled={busy}
        onclick={() => void reveal()}
      />
    </div>
  {:else}
    {#if secretVisible}
      <div class="secret-block" data-testid="backup-secret">
        <div class="secret-row">
          <span class="label">Recovery phrase</span>
          <p class="mono" data-testid="backup-mnemonic">
            {revealed.mnemonic ?? 'No recovery phrase stored for this vault.'}
          </p>
        </div>
        <div class="secret-row">
          <span class="label">Seed (hex)</span>
          <p class="mono" data-testid="backup-seed-hex">{revealed.seed_hex}</p>
        </div>
      </div>
      <div class="actions">
        <button
          type="button"
          class="btn secondary"
          data-testid="backup-copy"
          onclick={() => void copy()}
        >
          {copied ? 'Copied' : 'Copy'}
        </button>
        <button type="button" class="btn ghost" data-testid="backup-hide" onclick={hideNow}>
          Hide
        </button>
      </div>
    {:else if !verifying}
      <div class="actions">
        <button
          type="button"
          class="btn secondary"
          data-testid="backup-reveal"
          onclick={() => {
            secretVisible = true;
          }}
        >
          Reveal secret
        </button>
        <button type="button" class="btn ghost" data-testid="backup-hide" onclick={hideNow}>
          Hide
        </button>
      </div>
    {:else}
      <div class="actions">
        <button type="button" class="btn ghost" data-testid="backup-hide" onclick={hideNow}>
          Hide
        </button>
      </div>
    {/if}

    {#if revealed.mnemonic}
      <div class="verify" data-testid="backup-verify">
        {#if verified}
          <p class="verified" role="status" data-testid="backup-verified">
            Backup verified — all 3 checked words matched.
          </p>
        {:else if !verifying}
          <Button variant="secondary" label="Verify backup" onclick={startVerify} />
        {:else}
          <p class="verify-title">Verify your backup</p>
          <p class="lede">
            Pick the correct word for each position from the phrase you wrote down. The phrase is
            not stored.
          </p>
          {#each challenges as challenge (challenge.index)}
            <div class="challenge" data-testid={`verify-challenge-${challenge.index}`}>
              <p class="challenge-label">Word #{challenge.index + 1}</p>
              <div class="choices" role="radiogroup" aria-label={`Word #${challenge.index + 1}`}>
                {#each challenge.choices as choice (choice)}
                  <button
                    type="button"
                    role="radio"
                    class="choice"
                    class:selected={answers[challenge.index] === choice}
                    aria-checked={answers[challenge.index] === choice ? 'true' : 'false'}
                    onclick={() => chooseWord(challenge.index, choice)}
                  >
                    {choice}
                  </button>
                {/each}
              </div>
            </div>
          {/each}
          {#if verifyError}
            <p class="error" role="alert" data-testid="backup-verify-error">{verifyError}</p>
          {/if}
          <div class="actions">
            <Button variant="secondary" label="Cancel" onclick={cancelVerify} />
            <Button variant="primary" label="Check answers" onclick={submitVerify} />
          </div>
        {/if}
      </div>
    {/if}

    <p class="lede" data-testid="backup-auto-hide">{BACKUP_AUTO_HIDE_TEXT}</p>
  {/if}

  {#if error}
    <p class="error" role="alert" data-testid="backup-error">{error}</p>
  {/if}
</section>

<style>
  .backup-card {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    margin-block-start: var(--g-space-24);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .card-title {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
  }
  .warning {
    margin: 0;
    color: var(--g-critical);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-semibold);
  }
  .lede {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .secret-block {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .secret-row {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  .label {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .mono {
    margin: 0;
    color: var(--g-text-primary);
    font-family: var(--g-font-mono, monospace);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    overflow-wrap: anywhere;
  }
  .actions {
    display: flex;
    gap: var(--g-space-8);
  }
  .btn {
    height: 36px;
    padding-inline: var(--g-space-16);
    border-radius: var(--g-radius-input);
    border: none;
    font-size: var(--g-type-small-size);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
  }
  .btn:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .btn.secondary {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
  }
  .btn.ghost {
    background: transparent;
    color: var(--g-accent);
  }
  .error {
    margin: 0;
    color: var(--g-critical);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .verify {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .verify-title {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  .challenge {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .challenge-label {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .choices {
    display: flex;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .choice {
    block-size: var(--g-control-sm);
    padding-inline: var(--g-space-12);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-chip);
    background: var(--g-surface-1);
    color: var(--g-text-primary);
    font-family: var(--g-font-mono, monospace);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-normal);
    cursor: pointer;
  }
  .choice:hover {
    background: var(--g-surface-hover);
  }
  .choice.selected {
    border-color: var(--g-accent);
    background: var(--g-accent-subtle);
  }
  .choice:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .verified {
    margin: 0;
    color: var(--g-trust-verified);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  @media (max-width: 599px) {
    .btn {
      height: 44px;
    }
  }
</style>
