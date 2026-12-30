<script lang="ts">
  import { onDestroy, tick } from 'svelte';
  import { goto } from '$app/navigation';
  import { DEMO_BUILD } from '$lib/demo/env';
  import { layoutModeForWidth } from '$lib/shell/layout';
  import { viewport } from '$lib/shell/viewport.svelte';
  import { describeIpcError } from '$lib/errors';
  import {
    clearStagedMnemonic,
    completeUnlock,
    generateMnemonic,
    initialize,
    initializeFromStaged,
    vault,
  } from '$lib/vault.svelte';
  import {
    markCapabilitiesSeen,
    pickVerifyChallenges,
    REHEARSAL_SEED_PHRASE,
    validateRestoreWords,
    type VerifyChallenge,
  } from '$lib/onboarding/onboardingModel';
  import { safeNextPath } from '$lib/onboarding/safeNext';
  import OnboardingShell from '$lib/onboarding/OnboardingShell.svelte';
  import StepWelcome from '$lib/onboarding/StepWelcome.svelte';
  import StepRestore from '$lib/onboarding/StepRestore.svelte';
  import StepPassphrase from '$lib/onboarding/StepPassphrase.svelte';
  import StepSeed from '$lib/onboarding/StepSeed.svelte';
  import StepVerify from '$lib/onboarding/StepVerify.svelte';
  import StepReady from '$lib/onboarding/StepReady.svelte';

  type Step = 'welcome' | 'restore' | 'passphrase' | 'seed' | 'verify' | 'ready';
  type Flow = 'create' | 'restore';

  const CREATE_STEPS: readonly Step[] = ['welcome', 'passphrase', 'seed', 'verify', 'ready'];
  const RESTORE_STEPS: readonly Step[] = ['welcome', 'restore', 'passphrase', 'ready'];
  const ALL_STEPS: readonly Step[] = ['welcome', 'restore', 'passphrase', 'seed', 'verify', 'ready'];
  const STEP_ALIASES: Record<string, Step> = {
    password: 'passphrase',
    capabilities: 'ready',
    done: 'ready',
  };

  // Screenshot / rehearsal helper (`?step=seed&rehearsal=1`). Never used in the
  // product flow; gated to dev or the compile-time demo build.
  const HARNESS = import.meta.env.DEV || DEMO_BUILD;
  const query = typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null;
  const rehearsal = HARNESS && query?.get('rehearsal') === '1';
  const modeRestore = query?.get('mode') === 'restore';
  const rawStep = query?.get('step') ?? '';
  const normalizedStep = (STEP_ALIASES[rawStep] ?? rawStep) as Step;
  const requestedStep =
    HARNESS && ALL_STEPS.includes(normalizedStep) ? normalizedStep : null;
  const initialStep: Step =
    rehearsal && requestedStep ? requestedStep : modeRestore ? 'restore' : 'welcome';
  const nextPath = safeNextPath(query?.get('next'));
  const rehearsalSeedStep =
    rehearsal && initialStep !== 'welcome' && initialStep !== 'restore';

  let step = $state<Step>(initialStep);
  let direction = $state<'forward' | 'back'>('forward');
  let flow = $state<Flow | null>(
    rehearsal && initialStep !== 'welcome'
      ? initialStep === 'restore'
        ? 'restore'
        : 'create'
      : modeRestore
        ? 'restore'
        : null,
  );

  let phrase = $state(rehearsalSeedStep ? REHEARSAL_SEED_PHRASE : '');
  let password = $state(rehearsalSeedStep ? 'RehearsalPassw0rd!' : '');
  let confirmPassword = $state(rehearsalSeedStep ? 'RehearsalPassw0rd!' : '');
  let passwordError = $state<string | null>(null);
  let restoreInput = $state('');

  let seedBusy = $state(false);
  let seedError = $state<string | null>(null);
  let revealed = $state(
    rehearsal && initialStep === 'seed' ? query?.get('revealed') !== '0' : false,
  );
  let seedWritten = $state(false);

  let verifyChallenges = $state<VerifyChallenge[]>(
    rehearsal && ['verify', 'ready'].includes(initialStep)
      ? pickVerifyChallenges(REHEARSAL_SEED_PHRASE.split(' '))
      : [],
  );
  let verifyIndex = $state(0);
  let verifyError = $state<string | null>(null);
  let verifyDone = $state(false);

  let readyBusy = $state(false);
  let readyError = $state<string | null>(null);
  let readyDone = $state(false);
  let initStarted = false;
  let walletInitialized = false;

  let seedWords = $derived(phrase.trim() ? phrase.trim().split(/\s+/) : []);
  let isPhone = $derived(layoutModeForWidth(viewport.width) === 'phone');
  let stepList = $derived(flow === 'restore' ? RESTORE_STEPS : CREATE_STEPS);
  let stepTotal = $derived(stepList.length);
  let stepIndex = $derived(Math.max(1, stepList.indexOf(step) + 1));
  let currentChallenge = $derived(
    verifyIndex < verifyChallenges.length ? verifyChallenges[verifyIndex] : null,
  );

  $effect(() => {
    if (step === 'ready') startInitialize();
  });

  // Ergonomic focus: each step's <h1 tabindex="-1"> receives focus on transition.
  $effect(() => {
    const current = step;
    if (!current) return;
    void tick().then(() => {
      if (typeof document === 'undefined') return;
      const heading = document.getElementById('onboarding-heading');
      if (heading) heading.focus();
    });
  });

  function clearSensitiveState(): void {
    phrase = '';
    password = '';
    confirmPassword = '';
    restoreInput = '';
    verifyChallenges = [];
    verifyError = null;
  }

  onDestroy(() => {
    clearSensitiveState();
    if (flow === 'create' && !walletInitialized && !rehearsal) {
      void clearStagedMnemonic().catch(() => {});
    }
  });

  function go(next: Step, dir: 'forward' | 'back' = 'forward') {
    direction = dir;
    step = next;
  }

  function startInitialize() {
    if (initStarted) return;
    initStarted = true;
    void initializeWallet();
  }

  async function initializeWallet(): Promise<void> {
    if (readyBusy) return;
    readyBusy = true;
    readyError = null;
    readyDone = false;
    if (rehearsal) {
      // Harness only: never exercises the IPC backend with a fixture phrase.
      readyBusy = false;
      readyDone = true;
      return;
    }
    try {
      // vault.svelte.ts returns the mnemonic (string) or null on success and
      // throws on failure; a resolved call means initialization succeeded.
      if (!walletInitialized) {
        if (flow === 'create') {
          await initializeFromStaged(password);
        } else if (flow === 'restore') {
          await initialize(phrase, password);
        } else {
          throw new Error('Choose create or restore before finishing.');
        }
        walletInitialized = true;
      }
      // vault.initialize does not unlock — mint the session capability with
      // the passphrase still in memory so the user lands unlocked on /.
      const { invoke } = await import('@tauri-apps/api/core');
      const status = await invoke<{ capability?: string }>('password_unlock_vault', {
        passphrase: password,
      });
      vault.capability = status?.capability ?? null;
      vault.authStatus = 'password_unlocked';
      await completeUnlock();
      // The engine owns the unlocked session now — drop plaintext secrets
      // (phrase, passphrase, confirm) from page state immediately.
      clearSensitiveState();
      readyDone = true;
    } catch (e) {
      readyError = describeIpcError(e).message || 'Could not finish setting up the wallet.';
    } finally {
      readyBusy = false;
    }
  }

  function retryInitialize() {
    if (!readyBusy) void initializeWallet();
  }

  function chooseCreate() {
    if (seedBusy) return;
    seedError = null;
    if (rehearsal) {
      flow = 'create';
      phrase = REHEARSAL_SEED_PHRASE;
      password = 'RehearsalPassw0rd!';
      confirmPassword = 'RehearsalPassw0rd!';
      go('passphrase');
      return;
    }
    seedBusy = true;
    void (async () => {
      try {
        const generated = await generateMnemonic();
        if (!generated || !generated.trim()) {
          throw new Error('Could not generate a recovery phrase.');
        }
        phrase = generated;
        flow = 'create';
        password = '';
        confirmPassword = '';
        passwordError = null;
        revealed = false;
        seedWritten = false;
        go('passphrase');
      } catch (e) {
        seedError = describeIpcError(e).message;
      } finally {
        seedBusy = false;
      }
    })();
  }

  function chooseRestore() {
    seedError = null;
    flow = 'restore';
    restoreInput = '';
    go('restore');
  }

  function backToWelcome() {
    flow = null;
    phrase = '';
    restoreInput = '';
    password = '';
    confirmPassword = '';
    passwordError = null;
    seedError = null;
    go('welcome', 'back');
  }

  function restoreContinue() {
    const check = validateRestoreWords(restoreInput);
    if (check.invalid.length > 0 || !check.countOk) return;
    phrase = check.words.join(' ');
    password = '';
    confirmPassword = '';
    passwordError = null;
    go('passphrase');
  }

  function backFromPassword() {
    passwordError = null;
    password = '';
    confirmPassword = '';
    if (flow === 'restore') {
      go('restore', 'back');
      return;
    }
    if (flow === 'create' && !walletInitialized && !rehearsal) {
      // Leaving the create flow before Ready leaves a staged phrase in Rust.
      void clearStagedMnemonic().catch(() => {});
    }
    phrase = '';
    flow = null;
    go('welcome', 'back');
  }

  function submitPassword() {
    passwordError = null;
    if (password !== confirmPassword) {
      passwordError = 'Passwords do not match.';
      return;
    }
    if (password.length < 8) {
      passwordError = 'Passphrase must be at least 8 characters.';
      return;
    }
    if (flow === 'create') {
      revealed = false;
      seedWritten = false;
      seedError = null;
      go('seed');
    } else if (flow === 'restore') {
      go('ready');
    }
  }

  function backFromSeed() {
    go('passphrase', 'back');
  }

  function continueFromSeed() {
    if (!revealed || !seedWritten) return;
    verifyChallenges = pickVerifyChallenges(seedWords);
    verifyIndex = 0;
    verifyError = null;
    verifyDone = false;
    go('verify');
  }

  function pickChoice(choiceIndex: number) {
    const challenge = currentChallenge;
    if (!challenge || verifyDone) return;
    if (choiceIndex < 0 || choiceIndex >= challenge.choices.length) return;
    if (challenge.choices[choiceIndex] === challenge.answer) {
      verifyError = null;
      verifyIndex += 1;
      if (verifyIndex >= verifyChallenges.length) verifyDone = true;
    } else {
      verifyError = `That is not word #${challenge.index + 1} — try again`;
    }
  }

  function onKeydown(event: KeyboardEvent) {
    if (step !== 'verify' || verifyDone) return;
    if (event.key.length === 1 && event.key >= '1' && event.key <= '4') {
      event.preventDefault();
      pickChoice(Number(event.key) - 1);
    }
  }

  function backFromVerify() {
    go('seed', 'back');
  }

  function continueFromVerify() {
    if (!verifyDone) return;
    go('ready');
  }

  function finish() {
    markCapabilitiesSeen();
    void goto(nextPath);
  }
</script>

<svelte:window onkeydown={onKeydown} />

<OnboardingShell {step} index={stepIndex} total={stepTotal} {direction}>
  {#if step === 'welcome'}
    <StepWelcome
      busy={seedBusy}
      error={seedError ?? ''}
      oncreate={chooseCreate}
      onrestore={chooseRestore}
    />
  {:else if step === 'restore'}
    <StepRestore bind:value={restoreInput} onback={backToWelcome} oncontinue={restoreContinue} />
  {:else if step === 'passphrase'}
    <StepPassphrase
      bind:password
      bind:confirm={confirmPassword}
      error={passwordError ?? ''}
      onclearerror={() => (passwordError = null)}
      onback={backFromPassword}
      oncontinue={submitPassword}
    />
  {:else if step === 'seed'}
    <StepSeed
      words={seedWords}
      bind:revealed
      bind:written={seedWritten}
      phone={isPhone}
      onback={backFromSeed}
      oncontinue={continueFromSeed}
    />
  {:else if step === 'verify'}
    <StepVerify
      challenges={verifyChallenges}
      index={verifyIndex}
      error={verifyError ?? ''}
      done={verifyDone}
      onpick={pickChoice}
      onback={backFromVerify}
      oncontinue={continueFromVerify}
    />
  {:else if step === 'ready'}
    <StepReady
      busy={readyBusy}
      error={readyError ?? ''}
      ready={readyDone}
      onretry={retryInitialize}
      onfinish={finish}
    />
  {/if}
</OnboardingShell>
