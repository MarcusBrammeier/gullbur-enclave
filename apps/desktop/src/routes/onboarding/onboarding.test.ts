import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';

import OnboardingPage from './+page.svelte';
import pageSource from './+page.svelte?raw';
import seedSource from '$lib/onboarding/StepSeed.svelte?raw';
import { viewport } from '$lib/shell/viewport.svelte';
import {
  CAPABILITIES_SEEN_KEY,
  REHEARSAL_SEED_PHRASE,
  REHEARSAL_WORDS,
} from '$lib/onboarding/onboardingModel';

const vaultMocks = vi.hoisted(() => ({
  generateMnemonic: vi.fn(),
  clearStagedMnemonic: vi.fn(),
  initializeFromStaged: vi.fn(),
  initialize: vi.fn(),
  completeUnlock: vi.fn(async () => {}),
  invoke: vi.fn(),
  vault: { capability: null as string | null, authStatus: 'unauthenticated' as string },
}));

vi.mock('$lib/vault.svelte', () => ({
  generateMnemonic: vaultMocks.generateMnemonic,
  clearStagedMnemonic: vaultMocks.clearStagedMnemonic,
  initializeFromStaged: vaultMocks.initializeFromStaged,
  initialize: vaultMocks.initialize,
  completeUnlock: vaultMocks.completeUnlock,
  vault: vaultMocks.vault,
}));

vi.mock('@tauri-apps/api/core', () => ({ invoke: vaultMocks.invoke }));

const gotoMock = vi.mocked(goto);

const TWENTY_FOUR = [...REHEARSAL_WORDS];
const TWELVE = TWENTY_FOUR.slice(0, 12);
const PASSWORD = 'StrongPassw0rd!!';

let originalClipboard: PropertyDescriptor | undefined;

beforeEach(() => {
  vaultMocks.generateMnemonic.mockReset();
  vaultMocks.clearStagedMnemonic.mockReset();
  vaultMocks.initializeFromStaged.mockReset();
  vaultMocks.initialize.mockReset();
  vaultMocks.invoke.mockReset();
  vaultMocks.generateMnemonic.mockResolvedValue(REHEARSAL_SEED_PHRASE);
  vaultMocks.clearStagedMnemonic.mockResolvedValue(undefined);
  vaultMocks.initializeFromStaged.mockResolvedValue('mnemonic');
  vaultMocks.initialize.mockResolvedValue('mnemonic');
  vaultMocks.invoke.mockResolvedValue({ capability: 'cap-onboard' });
  vaultMocks.vault.capability = null;
  vaultMocks.vault.authStatus = 'unauthenticated';
  gotoMock.mockClear();
  localStorage.clear();
  viewport.width = 1440;
  window.history.replaceState({}, '', '/onboarding');
  originalClipboard = Object.getOwnPropertyDescriptor(window.navigator, 'clipboard');
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  viewport.width = 1440;
  localStorage.clear();
  window.history.replaceState({}, '', '/');
  if (originalClipboard) {
    Object.defineProperty(window.navigator, 'clipboard', originalClipboard);
  } else {
    Reflect.deleteProperty(window.navigator, 'clipboard');
  }
});

async function settled(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 16; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

type Utils = ReturnType<typeof render>;

async function renderAt(path: string): Promise<Utils> {
  window.history.replaceState({}, '', path);
  const utils = render(OnboardingPage);
  await settled();
  return utils;
}

async function clickButton(utils: Utils, name: string | RegExp): Promise<void> {
  await fireEvent.click(utils.getByRole('button', { name }));
  await settled();
}

function headingEl(utils: Utils): HTMLElement {
  return utils.container.querySelector('#onboarding-heading') as HTMLElement;
}

async function fillPasswords(utils: Utils, pw = PASSWORD, confirm = pw): Promise<void> {
  await fireEvent.input(utils.getByLabelText('Vault Passphrase (BIP-39)'), {
    target: { value: pw },
  });
  await fireEvent.input(utils.getByLabelText('Confirm vault passphrase'), {
    target: { value: confirm },
  });
  await tick();
}

async function createToPassphrase(utils: Utils): Promise<void> {
  await clickButton(utils, 'Create a new wallet');
  expect(utils.getByTestId('password-step')).toBeInTheDocument();
}

async function createToSeed(utils: Utils): Promise<void> {
  await createToPassphrase(utils);
  await fillPasswords(utils);
  await clickButton(utils, 'Continue');
  expect(utils.getByTestId('seed-step')).toBeInTheDocument();
}

async function holdToReveal(utils: Utils): Promise<void> {
  vi.useFakeTimers();
  const button = utils.getByRole('button', { name: /hold to reveal/i });
  await fireEvent.pointerDown(button);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1000);
  });
  await tick();
  vi.useRealTimers();
  await settled();
}

async function checkWritten(utils: Utils): Promise<void> {
  await fireEvent.click(utils.getByLabelText('I have written down all 24 words'));
  await tick();
}

async function revealAndContinueToVerify(utils: Utils): Promise<void> {
  await holdToReveal(utils);
  await checkWritten(utils);
  await clickButton(utils, 'Continue');
  expect(utils.getByTestId('verify-step')).toBeInTheDocument();
}

function promptIndex(utils: Utils): number {
  const text = utils.getByTestId('verify-prompt').textContent ?? '';
  const match = /Word #(\d+)/.exec(text);
  if (!match) throw new Error(`Unexpected verify prompt: ${text}`);
  return Number(match[1]) - 1;
}

function choiceWord(utils: Utils, position: number): string {
  const button = utils.getByTestId(`verify-choice-${position}`);
  return button.querySelector('.choice-word')?.textContent?.trim() ?? '';
}

function answerPosition(utils: Utils): number {
  const index = promptIndex(utils);
  const answer = TWENTY_FOUR[index];
  for (let position = 0; position < 4; position += 1) {
    if (choiceWord(utils, position) === answer) return position;
  }
  throw new Error(`No choice matched word #${index + 1} (${answer})`);
}

async function clickCorrect(utils: Utils): Promise<void> {
  const position = answerPosition(utils);
  await fireEvent.click(utils.getByTestId(`verify-choice-${position}`));
  await settled();
}

async function solveAllThree(utils: Utils): Promise<void> {
  for (let n = 0; n < 3; n += 1) {
    await clickCorrect(utils);
  }
  expect(utils.getByTestId('verify-complete')).toBeInTheDocument();
  await clickButton(utils, 'Continue');
}

async function createToVerify(utils: Utils): Promise<void> {
  await createToSeed(utils);
  await revealAndContinueToVerify(utils);
}

async function createToReady(utils: Utils): Promise<void> {
  await createToVerify(utils);
  await solveAllThree(utils);
  expect(utils.getByTestId('ready-step')).toBeInTheDocument();
}

async function restoreToReady(utils: Utils, words = TWELVE): Promise<void> {
  const textarea = utils.getByTestId('restore-phrase');
  await fireEvent.input(textarea, { target: { value: words.join(' ') } });
  await tick();
  await clickButton(utils, 'Continue');
  expect(utils.getByTestId('password-step')).toBeInTheDocument();
  await fillPasswords(utils);
  await clickButton(utils, 'Continue');
  expect(utils.getByTestId('ready-step')).toBeInTheDocument();
}

function dispatchClipboardEvent(target: EventTarget, type: 'copy' | 'cut'): Event {
  const event =
    typeof ClipboardEvent === 'function'
      ? new ClipboardEvent(type, { bubbles: true, cancelable: true })
      : new Event(type, { bubbles: true, cancelable: true });
  target.dispatchEvent(event);
  return event;
}

describe('Onboarding — welcome and restore', () => {
  it('renders the welcome step with create/restore cards, testnet note and progress', async () => {
    const utils = await renderAt('/onboarding');
    expect(utils.getByTestId('welcome-step')).toBeInTheDocument();
    expect(utils.getByRole('heading', { name: 'Welcome' })).toBeInTheDocument();
    expect(utils.getByRole('button', { name: 'Create a new wallet' })).toBeInTheDocument();
    expect(utils.getByRole('button', { name: 'Restore from seed' })).toBeInTheDocument();
    expect(utils.getByTestId('testnet-note')).toHaveTextContent(/Testnet-Only/i);
    expect(utils.getByTestId('step-progress')).toHaveTextContent('Step 1 of 5');
    const bar = utils.getByTestId('progress-bar');
    expect(bar).toHaveAttribute('role', 'progressbar');
    expect(bar).toHaveAttribute('aria-valuenow', '1');
    expect(bar).toHaveAttribute('aria-valuemax', '5');
    expect(document.activeElement).toBe(headingEl(utils));
  });

  it('moves focus to each step heading and advances the progress bar', async () => {
    const utils = await renderAt('/onboarding');
    await clickButton(utils, 'Create a new wallet');
    expect(utils.getByTestId('step-progress')).toHaveTextContent('Step 2 of 5');
    expect(utils.getByTestId('progress-bar')).toHaveAttribute('aria-valuenow', '2');
    expect(document.activeElement).toBe(headingEl(utils));
    expect(headingEl(utils).textContent).toContain('Vault Passphrase');

    await fillPasswords(utils);
    await clickButton(utils, 'Continue');
    expect(utils.getByTestId('step-progress')).toHaveTextContent('Step 3 of 5');
    expect(document.activeElement).toBe(headingEl(utils));
    expect(headingEl(utils).textContent).toContain('recovery phrase');

    await holdToReveal(utils);
    await checkWritten(utils);
    await clickButton(utils, 'Continue');
    expect(utils.getByTestId('step-progress')).toHaveTextContent('Step 4 of 5');
    expect(document.activeElement).toBe(headingEl(utils));
    expect(headingEl(utils).textContent).toContain('Verify');

    await solveAllThree(utils);
    expect(utils.getByTestId('step-progress')).toHaveTextContent('Step 5 of 5');
    expect(utils.getByTestId('progress-bar')).toHaveAttribute('aria-valuenow', '5');
    expect(document.activeElement).toBe(headingEl(utils));
  });

  it('flags invalid restore words inline with the critical border marker and blocks Continue', async () => {
    const utils = await renderAt('/onboarding');
    await clickButton(utils, 'Restore from seed');
    const textarea = utils.getByTestId('restore-phrase');

    const words = [...TWELVE];
    words[2] = 'notaword';
    await fireEvent.input(textarea, { target: { value: words.join(' ') } });
    await tick();

    const error = utils.getByTestId('restore-error');
    expect(error).toHaveTextContent('Not in word list');
    expect(error).toHaveTextContent('Word 3');
    expect(utils.getByTestId('restore-word-count')).toHaveTextContent('12 words entered');
    expect(textarea).toHaveAttribute('aria-invalid', 'true');
    const invalidWord = utils.getAllByTestId('restore-word')[2];
    expect(invalidWord).toHaveAttribute('data-invalid', 'true');
    expect(invalidWord.className).toContain('invalid');
    expect(utils.getByRole('button', { name: 'Continue' })).toBeDisabled();

    await fireEvent.input(textarea, { target: { value: TWELVE.slice(0, 10).join(' ') } });
    await tick();
    expect(utils.getByTestId('restore-count-error')).toHaveTextContent('12 or 24');
    expect(utils.getByRole('button', { name: 'Continue' })).toBeDisabled();
  });

  it('restore flow skips seed/verify, calls initialize with phrase + password and auto-unlocks', async () => {
    const utils = await renderAt('/onboarding');
    await clickButton(utils, 'Restore from seed');
    expect(utils.getByTestId('step-progress')).toHaveTextContent('Step 2 of 4');
    await restoreToReady(utils);

    expect(utils.queryByTestId('seed-step')).toBeNull();
    expect(utils.queryByTestId('verify-step')).toBeNull();
    expect(vaultMocks.initialize).toHaveBeenCalledWith(TWELVE.join(' '), PASSWORD);
    expect(vaultMocks.initializeFromStaged).not.toHaveBeenCalled();
    expect(vaultMocks.invoke).toHaveBeenCalledWith('password_unlock_vault', {
      passphrase: PASSWORD,
    });
    expect(vaultMocks.vault.capability).toBe('cap-onboard');
    expect(vaultMocks.vault.authStatus).toBe('password_unlocked');
    expect(utils.getByTestId('ready-note')).toHaveTextContent(
      'Your wallet is ready. You can now receive funds.',
    );
    expect(localStorage.getItem(CAPABILITIES_SEEN_KEY)).toBeNull();

    await clickButton(utils, 'Continue to wallet');
    expect(localStorage.getItem(CAPABILITIES_SEEN_KEY)).toBe('1');
    expect(gotoMock).toHaveBeenCalledWith('/');
  });

  it('jumps straight to Restore when arrived with ?mode=restore', async () => {
    const utils = await renderAt('/onboarding?mode=restore');
    expect(utils.getByTestId('restore-step')).toBeInTheDocument();
    expect(utils.queryByTestId('welcome-step')).toBeNull();
    expect(utils.getByTestId('step-progress')).toHaveTextContent('Step 2 of 4');
    expect(document.activeElement).toBe(headingEl(utils));
  });

  it('returns to Welcome from Restore with Back', async () => {
    const utils = await renderAt('/onboarding?mode=restore');
    await clickButton(utils, 'Back');
    expect(utils.getByTestId('welcome-step')).toBeInTheDocument();
    expect(utils.getByTestId('progress-bar')).toHaveAttribute('aria-valuenow', '1');
  });
});

describe('Onboarding — passphrase step', () => {
  it('labels the field Vault Passphrase (BIP-39) with honest helper copy', async () => {
    const utils = await renderAt('/onboarding');
    await createToPassphrase(utils);

    const input = utils.getByLabelText('Vault Passphrase (BIP-39)');
    expect(input).toBeInTheDocument();
    const helper = utils.getByText(/Derives your recovery seed/);
    expect(helper).toHaveTextContent(/cannot be changed later/i);
    expect(helper).toHaveTextContent(/at least 8 characters/i);
    expect(utils.getByLabelText('Confirm vault passphrase')).toBeInTheDocument();
  });

  it('shows an inline error and blocks Continue for a passphrase shorter than 8 characters', async () => {
    const utils = await renderAt('/onboarding');
    await createToPassphrase(utils);
    await fillPasswords(utils, 'short', 'short');
    await clickButton(utils, 'Continue');

    expect(utils.getByTestId('password-error')).toHaveTextContent(
      'Passphrase must be at least 8 characters.',
    );
    expect(utils.getByTestId('password-step')).toBeInTheDocument();
  });

  it('shows a strength meter with text and four segments', async () => {
    const utils = await renderAt('/onboarding');
    await createToPassphrase(utils);

    const meter = utils.getByTestId('strength-meter');
    expect(meter).toHaveTextContent('Strength: Weak');
    expect(meter.querySelectorAll('.bar')).toHaveLength(4);

    await fireEvent.input(utils.getByLabelText('Vault Passphrase (BIP-39)'), {
      target: { value: 'LongEnough123' },
    });
    await tick();
    expect(meter).toHaveTextContent('Strength: Fair');
    await fireEvent.input(utils.getByLabelText('Vault Passphrase (BIP-39)'), {
      target: { value: PASSWORD },
    });
    await tick();
    expect(meter).toHaveTextContent('Strength: Strong');
    expect(meter.querySelectorAll('.bar.on')).toHaveLength(4);
  });

  it('shows an inline mismatch error and stays on the step', async () => {
    const utils = await renderAt('/onboarding');
    await createToPassphrase(utils);
    await fillPasswords(utils, PASSWORD, 'DifferentPassw0rd!');
    await clickButton(utils, 'Continue');

    expect(utils.getByTestId('password-error')).toHaveTextContent('Passwords do not match.');
    expect(utils.getByTestId('password-step')).toBeInTheDocument();
  });

  it('toggles show/hide on both passphrase fields with aria state', async () => {
    const utils = await renderAt('/onboarding');
    await createToPassphrase(utils);

    const input = utils.getByLabelText('Vault Passphrase (BIP-39)') as HTMLInputElement;
    const confirm = utils.getByLabelText('Confirm vault passphrase') as HTMLInputElement;
    expect(input.type).toBe('password');
    expect(confirm.type).toBe('password');

    await fireEvent.click(utils.getByTestId('password-visibility'));
    await tick();
    expect(input.type).toBe('text');
    expect(utils.getByTestId('password-visibility')).toHaveAttribute('aria-pressed', 'true');
    expect(utils.getByLabelText('Hide vault passphrase')).toBeInTheDocument();

    await fireEvent.click(utils.getByTestId('confirm-visibility'));
    await tick();
    expect(confirm.type).toBe('text');
    expect(utils.getByTestId('confirm-visibility')).toHaveAttribute('aria-pressed', 'true');
    expect(utils.getByLabelText('Hide confirmation passphrase')).toBeInTheDocument();
  });
});

describe('Onboarding — seed step (gate)', () => {
  it('hides all 24 words behind masked placeholders until hold-to-reveal, with no dummy tabindex', async () => {
    const utils = await renderAt('/onboarding');
    await createToSeed(utils);

    const grid = utils.getByTestId('seed-grid');
    expect(grid).toHaveAttribute('data-revealed', 'false');
    const cells = utils.getAllByTestId('seed-word-text');
    expect(cells).toHaveLength(24);
    for (const cell of cells) expect(cell.textContent?.trim()).toBe('••••••');
    for (const cell of utils.getAllByTestId('seed-word')) {
      expect(cell.hasAttribute('tabindex')).toBe(false);
    }
    expect(seedSource).not.toMatch(/tabindex="0"/);

    const stepText = utils.getByTestId('seed-step').textContent ?? '';
    const tokens = stepText.toLowerCase().match(/[a-z]+/g) ?? [];
    for (const word of TWENTY_FOUR) expect(tokens).not.toContain(word);

    await holdToReveal(utils);
    expect(grid).toHaveAttribute('data-revealed', 'true');
    const revealed = utils.getAllByTestId('seed-word-text').map((el) => el.textContent?.trim());
    expect(revealed).toEqual(TWENTY_FOUR);
    const indexed = utils
      .getAllByTestId('seed-word')
      .map((el) => el.querySelector('.seed-index')?.textContent?.trim());
    expect(indexed).toEqual(TWENTY_FOUR.map((_, i) => String(i + 1)));
  });

  it('requires the written-down checkbox before Continue is enabled', async () => {
    const utils = await renderAt('/onboarding');
    await createToSeed(utils);
    expect(utils.getByRole('button', { name: 'Continue' })).toBeDisabled();
    await holdToReveal(utils);
    expect(utils.getByRole('button', { name: 'Continue' })).toBeDisabled();
    await checkWritten(utils);
    expect(utils.getByRole('button', { name: 'Continue' })).not.toBeDisabled();
  });

  it('blocks copy/cut at the container and offers no copy handler or affordance', async () => {
    const writeText = vi.fn(async () => {});
    Object.defineProperty(window.navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const utils = await renderAt('/onboarding');
    await createToSeed(utils);
    await holdToReveal(utils);

    const seedStep = utils.getByTestId('seed-step');
    expect(seedStep.textContent ?? '').not.toMatch(/copy/i);
    for (const el of [seedStep, ...seedStep.querySelectorAll<HTMLElement>('*')]) {
      expect(el.getAttribute('aria-label') ?? '').not.toMatch(/copy/i);
      expect(el.getAttribute('title') ?? '').not.toMatch(/copy/i);
      expect(el.getAttribute('data-copy')).toBeNull();
      expect(el.getAttribute('oncopy')).toBeNull();
      expect(el.getAttribute('oncut')).toBeNull();
      expect(el.getAttribute('onclick') ?? '').not.toMatch(/copy/i);
    }
    const controls = [...seedStep.querySelectorAll<HTMLElement>('button, a')];
    expect(controls.length).toBeGreaterThan(0);
    for (const el of controls) {
      const label = `${el.textContent ?? ''} ${el.getAttribute('aria-label') ?? ''}`;
      expect(label).not.toMatch(/copy/i);
    }

    expect(pageSource).not.toMatch(/navigator\.clipboard|writeText|execCommand|['"`]Copy['"`]/);
    expect(seedSource).not.toMatch(/navigator\.clipboard|writeText|execCommand|['"`]Copy['"`]/);

    for (const card of utils.getAllByTestId('seed-word')) {
      await fireEvent.click(card);
    }
    await tick();
    expect(writeText).not.toHaveBeenCalled();

    for (const type of ['copy', 'cut'] as const) {
      const containerEvent = dispatchClipboardEvent(seedStep, type);
      expect(containerEvent.defaultPrevented).toBe(true);
      const cardEvent = dispatchClipboardEvent(utils.getAllByTestId('seed-word')[3], type);
      expect(cardEvent.defaultPrevented).toBe(true);
    }
  });

  it('uses two columns on a phone viewport', async () => {
    viewport.width = 390;
    const utils = await renderAt('/onboarding');
    await createToSeed(utils);
    expect(utils.getByTestId('seed-grid').className).toContain('phone');
    viewport.width = 1440;
    await tick();
    expect(utils.getByTestId('seed-grid').className).not.toContain('phone');
  });

  it('returns to the passphrase step with Back without clearing the staged phrase', async () => {
    const utils = await renderAt('/onboarding');
    await createToSeed(utils);
    await clickButton(utils, 'Back');
    expect(utils.getByTestId('password-step')).toBeInTheDocument();
    expect(vaultMocks.clearStagedMnemonic).not.toHaveBeenCalled();
  });
});

describe('Onboarding — verify step', () => {
  it('shows an inline mismatch error on a wrong choice and allows retry; 3 correct picks advance', async () => {
    const utils = await renderAt('/onboarding');
    await createToVerify(utils);

    for (let n = 0; n < 3; n += 1) {
      const index = promptIndex(utils);
      const correct = answerPosition(utils);
      const wrong = (correct + 1) % 4;
      await fireEvent.click(utils.getByTestId(`verify-choice-${wrong}`));
      await settled();
      expect(utils.getByTestId('verify-error')).toHaveTextContent(
        `That is not word #${index + 1} — try again`,
      );
      expect(promptIndex(utils)).toBe(index);
      await clickCorrect(utils);
    }

    expect(utils.getByTestId('verify-complete')).toBeInTheDocument();
    expect(utils.getByRole('button', { name: 'Continue' })).not.toBeDisabled();
    await clickButton(utils, 'Continue');
    expect(utils.getByTestId('ready-step')).toBeInTheDocument();
  });

  it('picks a choice with number keys 1-4', async () => {
    const utils = await renderAt('/onboarding');
    await createToVerify(utils);

    const firstIndex = promptIndex(utils);
    const position = answerPosition(utils);
    await fireEvent.keyDown(window, { key: String(position + 1) });
    await settled();
    expect(promptIndex(utils)).not.toBe(firstIndex);

    const activeIndex = promptIndex(utils);
    const wrongKey = ((answerPosition(utils) + 1) % 4) + 1;
    await fireEvent.keyDown(window, { key: String(wrongKey) });
    await settled();
    expect(utils.getByTestId('verify-error')).toHaveTextContent(
      `That is not word #${activeIndex + 1} — try again`,
    );
  });

  it('returns to the seed step with Back', async () => {
    const utils = await renderAt('/onboarding');
    await createToVerify(utils);
    await clickButton(utils, 'Back');
    expect(utils.getByTestId('seed-step')).toBeInTheDocument();
  });
});

describe('Onboarding — ready step and readiness summary', () => {
  it('replaces the 24-cell matrix with a 4-chain readiness summary and link', async () => {
    const utils = await renderAt('/onboarding');
    await createToReady(utils);

    expect(utils.queryByTestId('capability-matrix')).toBeNull();
    expect(utils.queryByTestId('matrix-header')).toBeNull();
    expect(pageSource).not.toMatch(/CapabilityMatrix/);

    const summary = utils.getByTestId('readiness-summary');
    expect(summary).toBeInTheDocument();
    const chainIds = [...summary.querySelectorAll<HTMLElement>('[data-testid^="readiness-chain-"]')].map(
      (el) => el.dataset.testid,
    );
    expect(chainIds).toEqual([
      'readiness-chain-btc',
      'readiness-chain-ltc',
      'readiness-chain-evm',
      'readiness-chain-xmr',
    ]);
    for (const id of ['btc', 'ltc', 'evm', 'xmr']) {
      expect(utils.getByTestId(`readiness-chain-${id}`)).toHaveTextContent(/6\/6 verified/);
    }
    const link = utils.getByTestId('readiness-link');
    expect(link).toHaveAttribute('href', '/capabilities');
    expect(utils.getByTestId('ready-testnet-note')).toHaveTextContent(/Testnet-Only/i);
  });

  it('create flow generates a mnemonic, calls initializeFromStaged and auto-unlocks with the passphrase', async () => {
    const utils = await renderAt('/onboarding');
    await clickButton(utils, 'Create a new wallet');
    expect(vaultMocks.generateMnemonic).toHaveBeenCalledTimes(1);
    expect(utils.getByTestId('password-step')).toBeInTheDocument();

    await fillPasswords(utils);
    await clickButton(utils, 'Continue');
    expect(utils.getByTestId('seed-step')).toBeInTheDocument();
    await revealAndContinueToVerify(utils);
    await solveAllThree(utils);

    expect(utils.getByTestId('ready-step')).toBeInTheDocument();
    expect(vaultMocks.initializeFromStaged).toHaveBeenCalledWith(PASSWORD);
    expect(vaultMocks.initialize).not.toHaveBeenCalled();
    expect(vaultMocks.invoke).toHaveBeenCalledWith('password_unlock_vault', {
      passphrase: PASSWORD,
    });
    expect(vaultMocks.vault.capability).toBe('cap-onboard');
    expect(vaultMocks.vault.authStatus).toBe('password_unlocked');
    expect(utils.getByText('Your wallet is ready. You can now receive funds.')).toBeInTheDocument();

    await clickButton(utils, 'Continue to wallet');
    expect(gotoMock).toHaveBeenCalledWith('/');
    expect(localStorage.getItem(CAPABILITIES_SEEN_KEY)).toBe('1');
  });

  it('honours a safe ?next= target after onboarding finishes', async () => {
    const utils = await renderAt('/onboarding?mode=restore&next=%2Fsettings%23security');
    await restoreToReady(utils);
    await clickButton(utils, 'Continue to wallet');
    expect(gotoMock).toHaveBeenCalledWith('/settings#security');
  });

  it('falls back to / when ?next= is not a safe internal path', async () => {
    const utils = await renderAt('/onboarding?mode=restore&next=https%3A%2F%2Fevil.example%2F');
    await restoreToReady(utils);
    await clickButton(utils, 'Continue to wallet');
    expect(gotoMock).toHaveBeenCalledWith('/');
  });

  it('shows a calm inline error when initialization fails and allows retry', async () => {
    vaultMocks.initializeFromStaged.mockRejectedValueOnce(new Error('vault unavailable'));
    const utils = await renderAt('/onboarding');
    await createToReady(utils);

    expect(utils.getByTestId('ready-error')).toHaveTextContent(/vault unavailable/i);
    expect(utils.queryByRole('button', { name: 'Continue to wallet' })).toBeNull();

    await clickButton(utils, 'Try again');
    expect(utils.getByTestId('ready-note')).toBeInTheDocument();
    expect(vaultMocks.initializeFromStaged).toHaveBeenCalledTimes(2);
  });

  it('retries only the unlock when initialization succeeded but auto-unlock failed', async () => {
    vaultMocks.invoke.mockRejectedValueOnce(new Error('Unlock failed: locked'));
    const utils = await renderAt('/onboarding?mode=restore');
    await restoreToReady(utils);

    expect(utils.getByTestId('ready-error')).toHaveTextContent(/unlock failed/i);
    expect(vaultMocks.initialize).toHaveBeenCalledTimes(1);

    await clickButton(utils, 'Try again');
    expect(utils.getByTestId('ready-note')).toBeInTheDocument();
    expect(vaultMocks.initialize).toHaveBeenCalledTimes(1);
    expect(vaultMocks.invoke).toHaveBeenCalledTimes(2);
    expect(vaultMocks.vault.capability).toBe('cap-onboard');
  });

  it('shows a busy status while initialization is in flight', async () => {
    let resolveInit: (value: string) => void = () => {};
    vaultMocks.initializeFromStaged.mockReturnValueOnce(
      new Promise<string>((resolve) => {
        resolveInit = resolve;
      }),
    );
    const utils = await renderAt('/onboarding');
    await createToVerify(utils);
    for (let n = 0; n < 3; n += 1) await clickCorrect(utils);
    await clickButton(utils, 'Continue');

    expect(utils.getByTestId('ready-busy')).toHaveTextContent('Setting up your wallet…');
    expect(utils.queryByRole('button', { name: 'Continue to wallet' })).toBeNull();

    resolveInit('mnemonic');
    await settled();
    expect(utils.getByTestId('ready-note')).toBeInTheDocument();
  });
});

describe('Onboarding — staged phrase hygiene', () => {
  it('clears the staged phrase when backing out of the create flow', async () => {
    const utils = await renderAt('/onboarding');
    await createToPassphrase(utils);
    await clickButton(utils, 'Back');
    expect(vaultMocks.clearStagedMnemonic).toHaveBeenCalledTimes(1);
    expect(utils.getByTestId('welcome-step')).toBeInTheDocument();
  });

  it('clears the staged phrase when unmounting mid-create', async () => {
    const utils = await renderAt('/onboarding');
    await createToPassphrase(utils);
    cleanup();
    expect(vaultMocks.clearStagedMnemonic).toHaveBeenCalledTimes(1);
  });

  it('clears plaintext phrase and password state after init and on destroy', () => {
    expect(pageSource).toMatch(/function clearSensitiveState/);
    expect(pageSource).toMatch(/clearSensitiveState\(\);/);
    expect(pageSource).toMatch(/password = ''/);
    expect(pageSource).toMatch(/confirmPassword = ''/);
    expect(pageSource).toMatch(/phrase = ''/);
    expect(pageSource).toMatch(/onDestroy\(\(\) => \{[\s\S]*clearSensitiveState\(\)/);
  });
});
