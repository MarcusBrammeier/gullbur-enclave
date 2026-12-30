<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { goto } from '$app/navigation';
  import AmbientField from '$lib/ambient/Field.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Field from '$lib/ui/Field.svelte';
  import Icon from '$lib/ui/Icon.svelte';
  import { describeIpcError, errorMessage } from '$lib/errors';
  import { safeNextPath } from '$lib/onboarding/safeNext';
  import { biometricUnlockVault } from '$lib/platform';
  import { completeUnlock, vault } from '../../lib/vault.svelte.ts';
  import {
    MAX_ATTEMPTS,
    RATE_LIMIT_SECONDS,
    attemptCounterText,
    detectBiometricSupport,
    isRateLimitMessage,
  } from './lockModel';

  const query = typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null;
  const nextPath = safeNextPath(query?.get('next'));
  const restoreHref =
    nextPath !== '/'
      ? `/onboarding?mode=restore&next=${encodeURIComponent(nextPath)}`
      : '/onboarding?mode=restore';

  let password = $state('');
  let showPassphrase = $state(false);
  let busy = $state(false);
  let errorMsg = $state<string | null>(null);
  let countdown = $state(0);
  let failedAttempts = $state(0);
  let biometricAvailable = $state(false);
  let biometricBusy = $state(false);
  let timer: ReturnType<typeof setInterval> | null = null;

  let attemptsLeft = $derived(attemptCounterText(failedAttempts, MAX_ATTEMPTS));
  let fieldError = $derived(errorMsg ?? '');

  function inputEl(): HTMLInputElement | null {
    if (typeof document === 'undefined') return null;
    return document.getElementById('lock-passphrase') as HTMLInputElement | null;
  }

  function stopTimer() {
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
  }

  function startCountdown(seconds = RATE_LIMIT_SECONDS) {
    stopTimer();
    failedAttempts = 0;
    countdown = seconds;
    timer = setInterval(() => {
      countdown = Math.max(0, countdown - 1);
      if (countdown === 0) {
        stopTimer();
        failedAttempts = 0;
        void tick().then(() => inputEl()?.focus());
      }
    }, 1000);
  }

  async function unlockWithPassphrase(): Promise<void> {
    if (busy || countdown > 0) return;
    if (!password) {
      inputEl()?.focus();
      return;
    }
    busy = true;
    errorMsg = null;
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      const status = await invoke<{ capability?: string }>('password_unlock_vault', {
        passphrase: password,
      });
      vault.capability = status?.capability ?? null;
      vault.authStatus = 'password_unlocked';
      failedAttempts = 0;
      password = '';
      await completeUnlock();
      await goto(nextPath);
      return;
    } catch (e) {
      const raw = errorMessage(e);
      errorMsg = describeIpcError(e).message;
      if (isRateLimitMessage(raw)) {
        startCountdown();
      } else {
        failedAttempts += 1;
        if (failedAttempts >= MAX_ATTEMPTS) startCountdown();
      }
    } finally {
      busy = false;
    }
    await tick();
    if (countdown === 0) {
      const el = inputEl();
      el?.focus();
      el?.select();
    }
  }

  async function unlockWithBiometrics(): Promise<void> {
    if (busy || countdown > 0) return;
    biometricBusy = true;
    errorMsg = null;
    try {
      const status = await biometricUnlockVault();
      if (!status?.capability) {
        errorMsg = 'Biometric unlock is not available on this device. Use your passphrase.';
        return;
      }
      vault.capability = status.capability;
      vault.authStatus = 'biometric_unlocked';
      failedAttempts = 0;
      await completeUnlock();
      await goto(nextPath);
      return;
    } catch (e) {
      errorMsg = describeIpcError(e).message;
    } finally {
      biometricBusy = false;
    }
    await tick();
    inputEl()?.focus();
  }

  function handleSubmit(event: SubmitEvent) {
    event.preventDefault();
    void unlockWithPassphrase();
  }

  function clearError() {
    if (errorMsg) errorMsg = null;
  }

  function toggleVisibility() {
    showPassphrase = !showPassphrase;
    void tick().then(() => inputEl()?.focus());
  }

  onMount(() => {
    inputEl()?.focus();
    void detectBiometricSupport().then((available) => {
      biometricAvailable = available;
    });
    return () => stopTimer();
  });
</script>

{#snippet passphraseSuffix()}
  <button
    type="button"
    class="toggle"
    aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
    aria-pressed={showPassphrase ? 'true' : 'false'}
    data-testid="passphrase-visibility"
    onclick={toggleVisibility}
  >
    <Icon name={showPassphrase ? 'eyeOff' : 'eye'} size={16} />
  </button>
{/snippet}

<div class="lock-page" data-testid="lock-page">
  <AmbientField />
  <section class="lock-column" data-testid="lock-column" aria-labelledby="lock-heading">
    <div class="mark" aria-hidden="true">
      <Icon name="lock" size={20} />
    </div>
    <div class="heading">
      <h1 id="lock-heading">Unlock Gullbúr</h1>
      <p class="lede">Enter your vault passphrase to unlock the vault on this device.</p>
    </div>
    <form class="lock-form" onsubmit={handleSubmit} novalidate>
      <Field
        id="lock-passphrase"
        name="passphrase"
        label="Vault Passphrase"
        type={showPassphrase ? 'text' : 'password'}
        autocomplete="current-password"
        bind:value={password}
        error={fieldError}
        disabled={busy || countdown > 0}
        oninput={clearError}
        suffix={passphraseSuffix}
      />
      {#if failedAttempts > 0 && countdown === 0}
        <p class="attempts" data-testid="lock-attempts">{attemptsLeft}</p>
      {/if}
      {#if countdown > 0}
        <p class="countdown" role="status" data-testid="lock-countdown">
          Try again in {countdown}s
        </p>
      {/if}
      <Button
        type="submit"
        variant="primary"
        size="lg"
        busy={busy}
        label={busy ? 'Unlocking…' : 'Unlock'}
        disabled={busy || countdown > 0}
        fullWidth
      />
      {#if biometricAvailable}
        <div class="divider" aria-hidden="true">
          <span class="line"></span>
          <span class="or">or</span>
          <span class="line"></span>
        </div>
        <Button
          variant="secondary"
          size="lg"
          icon="fingerprint"
          busy={biometricBusy}
          label={biometricBusy ? 'Waiting for biometrics…' : 'Unlock with Biometrics'}
          disabled={busy || countdown > 0}
          onclick={() => void unlockWithBiometrics()}
          fullWidth
        />
      {/if}
      <a class="restore" href={restoreHref}>Restore from recovery phrase</a>
    </form>
  </section>
</div>

<style>
  .lock-page {
    display: flex;
    align-items: center;
    justify-content: center;
    min-block-size: calc(100vh - 160px);
    padding-block: var(--g-space-32);
  }
  .lock-column {
    inline-size: 100%;
    max-inline-size: 380px;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
    padding: var(--g-space-32);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    box-shadow: var(--g-shadow-sm);
  }
  .mark {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    inline-size: var(--g-control-lg);
    block-size: var(--g-control-lg);
    background: var(--g-accent-subtle);
    color: var(--g-accent);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .heading {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  h1 {
    margin: 0;
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .lede {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-normal);
    color: var(--g-text-secondary);
  }
  .lock-form {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .attempts {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .countdown {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-warn);
  }
  .divider {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
  }
  .divider .line {
    flex: 1;
    block-size: 1px;
    background: var(--g-hairline);
  }
  .divider .or {
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-tertiary);
  }
  .toggle {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    block-size: 100%;
    padding-inline: var(--g-space-8);
    border: none;
    background: transparent;
    color: var(--g-text-secondary);
    cursor: pointer;
    border-start-end-radius: var(--g-radius-input);
    border-end-end-radius: var(--g-radius-input);
    transition: color var(--g-dur-fast) var(--g-ease-std);
  }
  .toggle:hover {
    color: var(--g-text-primary);
  }
  .toggle:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .restore {
    color: var(--g-accent-hover);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    text-align: center;
    text-decoration: underline;
  }
  .restore:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
</style>
