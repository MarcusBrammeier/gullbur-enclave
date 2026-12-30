import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';
import { invoke } from '@tauri-apps/api/core';

import LockPage from './+page.svelte';
import pageSource from './+page.svelte?raw';
import { safeNextPath } from '$lib/onboarding/safeNext';
import { vault } from '../../lib/vault.svelte.ts';

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }));

const invokeMock = vi.mocked(invoke);
const gotoMock = vi.mocked(goto);

const originalMatchMedia = Object.getOwnPropertyDescriptor(window, 'matchMedia');

function stubReducedMotion(matches: boolean): void {
  const query = {
    matches,
    media: '(prefers-reduced-motion: reduce)',
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
  };
  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    writable: true,
    value: vi.fn(() => query),
  });
}

function setTauriEnv(): void {
  (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
}

function setLocation(url: string): void {
  window.history.replaceState({}, '', url);
}

beforeEach(() => {
  invokeMock.mockReset();
  gotoMock.mockClear();
  vault.authStatus = 'unauthenticated';
  vault.capability = null;
  setLocation('/lock');
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  setLocation('/');
  Reflect.deleteProperty(window, '__TAURI_INTERNALS__');
  Reflect.deleteProperty(window, '__TAURI__');
  if (originalMatchMedia) Object.defineProperty(window, 'matchMedia', originalMatchMedia);
  else Reflect.deleteProperty(window, 'matchMedia');
});

async function settled(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

async function setup() {
  const utils = render(LockPage);
  await settled();
  const input = utils.getByLabelText('Vault Passphrase') as HTMLInputElement;
  const form = utils.container.querySelector('form') as HTMLFormElement;
  const submit = utils.getByRole('button', { name: 'Unlock' }) as HTMLButtonElement;
  const column = utils.getByTestId('lock-column');
  return { ...utils, input, form, submit, column };
}

async function typeAndSubmit(
  input: HTMLInputElement,
  form: HTMLFormElement,
  value: string,
): Promise<void> {
  await fireEvent.input(input, { target: { value } });
  await fireEvent.submit(form);
  await settled();
}

describe('Lock route', () => {
  it('renders the centred 380px column with a focused passphrase field and submit button', async () => {
    const { container, input, submit, column, queryByRole } = await setup();

    expect(column).toBeInTheDocument();
    expect(queryByRole('heading', { name: 'Unlock Gullbúr' })).toBeInTheDocument();
    expect(pageSource).toContain('max-inline-size: 380px');
    expect(pageSource).toContain('inline-size: 100%');

    expect(input.type).toBe('password');
    expect(input.getAttribute('autocomplete')).toBe('current-password');
    expect(document.activeElement).toBe(input);

    expect(submit).toBeInTheDocument();
    expect(submit.type).toBe('submit');
    expect(container.querySelector('.field')).not.toBeNull();
  });

  it('uses a single form submit path for Enter and the submit button', async () => {
    const { form, submit } = await setup();
    expect(form).toBeInTheDocument();
    expect(submit.type).toBe('submit');
    expect(pageSource).not.toMatch(/onkeydown/);
  });

  it('submits the passphrase through the form onsubmit', async () => {
    invokeMock.mockResolvedValueOnce({ capability: 'cap-form' });
    const { input, form } = await setup();
    await typeAndSubmit(input, form, 's3cret');

    expect(invokeMock).toHaveBeenCalledTimes(1);
    expect(invokeMock).toHaveBeenCalledWith('password_unlock_vault', { passphrase: 's3cret' });
  });

  it('shows a calm inline alert on a wrong passphrase, keeps focus and value, and never shakes', async () => {
    invokeMock.mockRejectedValueOnce('Password unlock failed: Incorrect passphrase');
    const { input, form, column, getByRole } = await setup();

    await typeAndSubmit(input, form, 'wrong-pass');

    const alert = getByRole('alert');
    expect(alert).toHaveTextContent('Incorrect passphrase. Try again.');
    expect(document.activeElement).toBe(input);
    expect(input.value).toBe('wrong-pass');
    expect(input).toHaveAttribute('aria-invalid', 'true');

    for (const el of [alert, column]) {
      expect(el.className).not.toMatch(/shake|animate/i);
      expect(el.getAttribute('style') ?? '').not.toMatch(/animation|shake/i);
      expect((el as HTMLElement).style.animation).toBe('');
    }
    expect(pageSource).not.toMatch(/shake|@keyframes|animation\s*:/i);
  });

  it('sets the vault capability, clears the passphrase and navigates home on success', async () => {
    invokeMock.mockResolvedValueOnce({ capability: 'cap-success' });
    const { input, form } = await setup();

    await typeAndSubmit(input, form, 'right-pass');

    expect(vault.capability).toBe('cap-success');
    expect(vault.authStatus).toBe('password_unlocked');
    expect(input.value).toBe('');
    expect(gotoMock).toHaveBeenCalledWith('/');
  });

  it('toggles passphrase visibility with an accessible aria-pressed control', async () => {
    const { input, getByTestId, queryByLabelText } = await setup();

    expect(input.type).toBe('password');
    expect(queryByLabelText('Show passphrase')).toBeInTheDocument();
    expect(getByTestId('passphrase-visibility')).toHaveAttribute('aria-pressed', 'false');

    await fireEvent.click(getByTestId('passphrase-visibility'));
    await tick();
    expect(input.type).toBe('text');
    expect(getByTestId('passphrase-visibility')).toHaveAttribute('aria-pressed', 'true');
    expect(queryByLabelText('Hide passphrase')).toBeInTheDocument();
    expect(document.activeElement).toBe(input);

    await fireEvent.click(getByTestId('passphrase-visibility'));
    await tick();
    expect(input.type).toBe('password');
    expect(getByTestId('passphrase-visibility')).toHaveAttribute('aria-pressed', 'false');
  });

  it('shows an attempt counter after failures', async () => {
    invokeMock.mockRejectedValue('Password unlock failed: Incorrect passphrase');
    const { input, form, getByTestId } = await setup();

    await typeAndSubmit(input, form, 'wrong-1');
    expect(getByTestId('lock-attempts')).toHaveTextContent('2 of 3 attempts left');

    await typeAndSubmit(input, form, 'wrong-2');
    expect(getByTestId('lock-attempts')).toHaveTextContent('1 of 3 attempts left');
  });

  it('starts a 30s rate-limit countdown on a lockout error and re-enables after it elapses', async () => {
    vi.useFakeTimers();
    invokeMock.mockRejectedValueOnce('Password unlock failed: Too many attempts (lockout)');
    const { input, form, submit, getByTestId, queryByTestId } = await setup();

    await typeAndSubmit(input, form, 'wrong');

    expect(getByTestId('lock-countdown')).toHaveTextContent('Try again in 30s');
    expect(submit.disabled).toBe(true);
    expect(input.disabled).toBe(true);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1_000);
    });
    await tick();
    expect(getByTestId('lock-countdown')).toHaveTextContent('Try again in 29s');

    await act(async () => {
      await vi.advanceTimersByTimeAsync(29_000);
    });
    await tick();

    expect(queryByTestId('lock-countdown')).toBeNull();
    expect(submit.disabled).toBe(false);
    expect(input.disabled).toBe(false);
  });

  it('starts the same countdown after three local wrong passphrases', async () => {
    vi.useFakeTimers();
    invokeMock.mockRejectedValue('Password unlock failed: Incorrect passphrase');
    const { input, form, submit, getByTestId } = await setup();

    await typeAndSubmit(input, form, 'wrong-1');
    await typeAndSubmit(input, form, 'wrong-2');
    await typeAndSubmit(input, form, 'wrong-3');

    expect(invokeMock).toHaveBeenCalledTimes(3);
    expect(getByTestId('lock-countdown')).toHaveTextContent('Try again in 30s');
    expect(submit.disabled).toBe(true);
    expect(input.disabled).toBe(true);
  });

  it('disables the form and marks the button busy while unlocking', async () => {
    let resolveUnlock: (value: { capability: string }) => void = () => {};
    invokeMock.mockReturnValueOnce(
      new Promise<{ capability: string }>((resolve) => {
        resolveUnlock = resolve;
      }),
    );
    const { input, submit } = await setup();
    await fireEvent.input(input, { target: { value: 'pw' } });
    await fireEvent.click(submit);
    await tick();

    expect(submit.disabled).toBe(true);
    expect(submit).toHaveAttribute('aria-busy', 'true');
    expect(input.disabled).toBe(true);

    resolveUnlock({ capability: 'cap-busy' });
    await settled();
    expect(gotoMock).toHaveBeenCalledWith('/');
  });

  it('links Restore from recovery phrase to /onboarding?mode=restore', async () => {
    const { getByRole } = await setup();
    const link = getByRole('link', { name: 'Restore from recovery phrase' });
    expect(link).toHaveAttribute('href', '/onboarding?mode=restore');
  });

  it('carries ?next= through to the restore link', async () => {
    setLocation('/lock?next=%2Fsettings%23security');
    const { getByRole } = await setup();
    const link = getByRole('link', { name: 'Restore from recovery phrase' });
    expect(link).toHaveAttribute(
      'href',
      '/onboarding?mode=restore&next=%2Fsettings%23security',
    );
  });

  it('honours a safe ?next= path after unlock', async () => {
    setLocation('/lock?next=%2Fsettings%23security');
    invokeMock.mockResolvedValueOnce({ capability: 'cap-next' });
    const { input, form } = await setup();

    await typeAndSubmit(input, form, 'pw');

    expect(gotoMock).toHaveBeenCalledWith('/settings#security');
  });

  it('rejects external or loop ?next= targets and falls back to /', async () => {
    expect(safeNextPath('/settings?tab=1')).toBe('/settings?tab=1');
    expect(safeNextPath('https://evil.example/')).toBe('/');
    expect(safeNextPath('//evil.example/')).toBe('/');
    expect(safeNextPath('/\\evil.example')).toBe('/');
    expect(safeNextPath('/lock')).toBe('/');
    expect(safeNextPath('/onboarding?mode=restore')).toBe('/');
    expect(safeNextPath(null)).toBe('/');

    setLocation('/lock?next=https%3A%2F%2Fevil.example%2F');
    invokeMock.mockResolvedValueOnce({ capability: 'cap-safe' });
    const { input, form } = await setup();
    await typeAndSubmit(input, form, 'pw');
    expect(gotoMock).toHaveBeenCalledWith('/');
  });

  it('hides the biometric button when biometrics are unsupported', async () => {
    const { queryByRole } = await setup();
    expect(queryByRole('button', { name: /biometric/i })).toBeNull();
  });

  it('shows the biometric button when available and unlocks with it', async () => {
    setTauriEnv();
    invokeMock.mockImplementation(async (command: string) => {
      if (command === 'get_security_stats') return { biometric_available: true };
      if (command === 'biometric_unlock_vault') return { capability: 'cap-bio' };
      throw new Error(`unexpected ${command}`);
    });
    const { getByRole } = await setup();

    const button = getByRole('button', { name: 'Unlock with Biometrics' });
    await fireEvent.click(button);
    await settled();

    expect(invokeMock).toHaveBeenCalledWith('biometric_unlock_vault');
    expect(vault.capability).toBe('cap-bio');
    expect(vault.authStatus).toBe('biometric_unlocked');
    expect(gotoMock).toHaveBeenCalledWith('/');
  });

  it('shows a calm error when biometric unlock fails and stays on the page', async () => {
    setTauriEnv();
    invokeMock.mockImplementation(async (command: string) => {
      if (command === 'get_security_stats') return { biometric_available: true };
      if (command === 'biometric_unlock_vault') {
        throw new Error('Biometric verification failed');
      }
      throw new Error(`unexpected ${command}`);
    });
    const { getByRole } = await setup();

    await fireEvent.click(getByRole('button', { name: 'Unlock with Biometrics' }));
    await settled();

    expect(getByRole('alert')).toHaveTextContent('Biometric verification failed.');
    expect(vault.capability).toBeNull();
    expect(gotoMock).not.toHaveBeenCalled();
  });

  it('explains when the platform biometric fallback did not mint a capability', async () => {
    setTauriEnv();
    invokeMock.mockImplementation(async (command: string) => {
      if (command === 'get_security_stats') return { biometric_available: true };
      if (command === 'biometric_unlock_vault') return { capability: null };
      throw new Error(`unexpected ${command}`);
    });
    const { getByRole } = await setup();

    await fireEvent.click(getByRole('button', { name: 'Unlock with Biometrics' }));
    await settled();

    expect(getByRole('alert')).toHaveTextContent(/not available on this device/i);
    expect(gotoMock).not.toHaveBeenCalled();
  });

  it('computes the ambient field to opacity 0 under prefers-reduced-motion', async () => {
    stubReducedMotion(true);
    const { container } = render(LockPage);
    await tick();

    const field = container.querySelector('.field') as HTMLElement;
    expect(field).not.toBeNull();
    expect(field.getAttribute('data-field-state')).toBe('off');
    expect(field.getAttribute('aria-hidden')).toBe('true');
    expect(field.style.opacity).toBe('0');
    expect(getComputedStyle(field).opacity).toBe('0');
    expect(field.style.animation).toBe('none');
  });
});
