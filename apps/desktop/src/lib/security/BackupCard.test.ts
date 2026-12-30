import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';

const mocks = vi.hoisted(() => ({
  exportSeedMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', async () => {
  const { mockVault } = await import('../../test/mockVault.svelte.ts');
  return {
    vault: mockVault,
    exportSeed: mocks.exportSeedMock,
  };
});

import BackupCard from './BackupCard.svelte';
import { BACKUP_WARNING_TEXT, UNLOCK_NEEDED_TEXT } from './securityModel';
import { resetEscapeStack } from '$lib/shortcuts';
import { mockVault, resetMockVault } from '../../test/mockVault.svelte.ts';

const MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const SEED_HEX = 'ab'.repeat(64);

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

async function holdReveal(getByRole: (role: string, opts?: unknown) => HTMLElement): Promise<void> {
  const button = getByRole('button', { name: /hold to reveal/i });
  await fireEvent.pointerDown(button);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1600);
  });
  await fireEvent.pointerUp(button);
  await flush();
}

let writeTextMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  vi.useFakeTimers();
  mocks.exportSeedMock.mockReset();
  resetMockVault();
  mockVault.authStatus = 'password_unlocked';
  writeTextMock = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, 'clipboard', {
    value: { writeText: writeTextMock },
    configurable: true,
    writable: true,
  });
});

afterEach(() => {
  cleanup();
  resetEscapeStack();
  vi.useRealTimers();
});

describe('BackupCard — hold to reveal, auto-hide, copy and unlock error', () => {
  it('shows the loud warning and reveals mnemonic + seed hex only after a 1.5s hold', async () => {
    mocks.exportSeedMock.mockResolvedValue({ mnemonic: MNEMONIC, seed_hex: SEED_HEX });
    const { getByRole, getByTestId, queryByTestId } = render(BackupCard);

    expect(getByTestId('backup-warning').textContent).toBe(BACKUP_WARNING_TEXT);
    expect(queryByTestId('backup-secret')).toBeNull();

    const button = getByRole('button', { name: /hold to reveal/i });
    // A short press does not reveal.
    await fireEvent.pointerDown(button);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(500);
    });
    await fireEvent.pointerUp(button);
    await flush();
    expect(mocks.exportSeedMock).not.toHaveBeenCalled();

    await holdReveal(getByRole);
    expect(mocks.exportSeedMock).toHaveBeenCalledTimes(1);
    expect(getByTestId('backup-mnemonic').textContent).toContain(MNEMONIC);
    expect(getByTestId('backup-seed-hex').textContent).toBe(SEED_HEX);
  });

  it('auto-hides the secret after 30 seconds', async () => {
    mocks.exportSeedMock.mockResolvedValue({ mnemonic: MNEMONIC, seed_hex: SEED_HEX });
    const { getByRole, getByTestId, queryByTestId } = render(BackupCard);

    await holdReveal(getByRole);
    expect(getByTestId('backup-secret')).toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    await flush();

    expect(queryByTestId('backup-secret')).toBeNull();
    expect(getByRole('button', { name: /hold to reveal/i })).toBeInTheDocument();
  });

  it('copies the secret and clears the clipboard after 30 seconds', async () => {
    mocks.exportSeedMock.mockResolvedValue({ mnemonic: MNEMONIC, seed_hex: SEED_HEX });
    const { getByRole, getByTestId } = render(BackupCard);

    await holdReveal(getByRole);
    await fireEvent.click(getByTestId('backup-copy'));
    await flush();

    expect(writeTextMock).toHaveBeenCalledTimes(1);
    const copiedText = writeTextMock.mock.calls[0][0] as string;
    expect(copiedText).toContain(MNEMONIC);
    expect(copiedText).toContain(SEED_HEX);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    await flush();

    expect(writeTextMock).toHaveBeenLastCalledWith('');
  });

  it('shows the unlock-needed message when the vault is locked', async () => {
    mocks.exportSeedMock.mockRejectedValue(
      new Error('Capability token required: biometric_unlocked'),
    );
    const { getByRole, getByTestId, queryByTestId } = render(BackupCard);

    await holdReveal(getByRole);

    expect(getByTestId('backup-error').textContent).toBe(UNLOCK_NEEDED_TEXT);
    expect(queryByTestId('backup-secret')).toBeNull();
  });

  it('clears the clipboard before dropping the timer on unmount', async () => {
    mocks.exportSeedMock.mockResolvedValue({ mnemonic: MNEMONIC, seed_hex: SEED_HEX });
    const { getByRole, getByTestId, unmount } = render(BackupCard);

    await holdReveal(getByRole);
    await fireEvent.click(getByTestId('backup-copy'));
    await flush();
    expect(writeTextMock).toHaveBeenCalledTimes(1);

    unmount();
    expect(writeTextMock).toHaveBeenLastCalledWith('');
  });

  it('hides the secret and clears the clipboard when the vault auto-locks', async () => {
    mocks.exportSeedMock.mockResolvedValue({ mnemonic: MNEMONIC, seed_hex: SEED_HEX });
    const { getByRole, getByTestId, queryByTestId } = render(BackupCard);

    await holdReveal(getByRole);
    await fireEvent.click(getByTestId('backup-copy'));
    await flush();
    expect(getByTestId('backup-secret')).toBeInTheDocument();

    await act(async () => {
      mockVault.authStatus = 'unauthenticated';
      await tick();
    });
    await flush();

    expect(queryByTestId('backup-secret')).toBeNull();
    expect(writeTextMock).toHaveBeenLastCalledWith('');
  });
});

async function startVerify(
  getByRole: (role: string, opts?: unknown) => HTMLElement,
  getByTestId: (id: string) => HTMLElement,
): Promise<void> {
  await holdReveal(getByRole);
  await fireEvent.click(getByRole('button', { name: 'Verify backup' }));
  await flush();
  expect(getByTestId('backup-verify').querySelectorAll('[data-testid^="verify-challenge-"]')).toHaveLength(3);
}

describe('BackupCard — Esc and backup verification ceremony', () => {
  it('Escape immediately hides the revealed secret', async () => {
    mocks.exportSeedMock.mockResolvedValue({ mnemonic: MNEMONIC, seed_hex: SEED_HEX });
    const { getByRole, getByTestId, queryByTestId } = render(BackupCard);

    await holdReveal(getByRole);
    expect(getByTestId('backup-secret')).toBeInTheDocument();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await flush();

    expect(queryByTestId('backup-secret')).toBeNull();
    expect(getByRole('button', { name: /hold to reveal/i })).toBeInTheDocument();
  });

  it('verifies the backup by picking the 3 challenged positions without persisting the phrase', async () => {
    mocks.exportSeedMock.mockResolvedValue({ mnemonic: MNEMONIC, seed_hex: SEED_HEX });
    const utils = render(BackupCard);
    const { getByRole, getByTestId } = utils;
    await startVerify(getByRole, getByTestId);

    const words = MNEMONIC.split(' ');
    const challenges = Array.from(
      getByTestId('backup-verify').querySelectorAll<HTMLElement>('[data-testid^="verify-challenge-"]'),
    );
    for (const challenge of challenges) {
      const index = Number(challenge.dataset.testid?.replace('verify-challenge-', ''));
      await fireEvent.click(within(challenge).getByRole('radio', { name: words[index] }));
    }
    await fireEvent.click(getByRole('button', { name: 'Check answers' }));
    await flush();

    expect(getByTestId('backup-verified').textContent).toContain('Backup verified');
    expect(getByTestId('backup-verify').textContent).not.toContain('Pick the correct word');
  });

  it('rejects wrong verification answers without revealing the correct words', async () => {
    mocks.exportSeedMock.mockResolvedValue({ mnemonic: MNEMONIC, seed_hex: SEED_HEX });
    const { getByRole, getByTestId, queryByTestId } = render(BackupCard);
    await startVerify(getByRole, getByTestId);

    const words = MNEMONIC.split(' ');
    const challenges = Array.from(
      getByTestId('backup-verify').querySelectorAll<HTMLElement>('[data-testid^="verify-challenge-"]'),
    );
    let first = true;
    for (const challenge of challenges) {
      const index = Number(challenge.dataset.testid?.replace('verify-challenge-', ''));
      const radios = within(challenge).getAllByRole('radio');
      if (first) {
        const wrong = radios.find((radio) => radio.textContent?.trim() !== words[index]);
        await fireEvent.click(wrong as HTMLElement);
        first = false;
      } else {
        await fireEvent.click(within(challenge).getByRole('radio', { name: words[index] }));
      }
    }
    await fireEvent.click(getByRole('button', { name: 'Check answers' }));
    await flush();

    expect(getByTestId('backup-verify-error').textContent).toContain('incorrect');
    expect(queryByTestId('backup-verified')).toBeNull();
  });

  it('hides the plaintext secret while the verification quiz is active until revealed again', async () => {
    mocks.exportSeedMock.mockResolvedValue({ mnemonic: MNEMONIC, seed_hex: SEED_HEX });
    const { getByRole, getByTestId, queryByTestId } = render(BackupCard);
    await startVerify(getByRole, getByTestId);

    expect(queryByTestId('backup-secret')).toBeNull();
    expect(queryByTestId('backup-mnemonic')).toBeNull();

    await fireEvent.click(getByRole('button', { name: 'Cancel' }));
    await flush();
    expect(queryByTestId('backup-secret')).toBeNull();

    await fireEvent.click(getByTestId('backup-reveal'));
    await flush();
    expect(getByTestId('backup-secret')).toBeInTheDocument();
    expect(getByTestId('backup-mnemonic').textContent).toContain(MNEMONIC);
  });

  it('clears verification state and challenges when the secret is hidden', async () => {
    mocks.exportSeedMock.mockResolvedValue({ mnemonic: MNEMONIC, seed_hex: SEED_HEX });
    const { getByRole, getByTestId, queryByTestId } = render(BackupCard);
    await startVerify(getByRole, getByTestId);

    await fireEvent.click(getByTestId('backup-hide'));
    await flush();
    expect(queryByTestId('backup-secret')).toBeNull();
    expect(queryByTestId('backup-verify')).toBeNull();

    await holdReveal(getByRole);
    expect(queryByTestId('backup-verify-error')).toBeNull();
    expect(queryByTestId('backup-verified')).toBeNull();
    expect(getByTestId('backup-verify').querySelectorAll('[data-testid^="verify-challenge-"]')).toHaveLength(0);
    expect(getByRole('button', { name: 'Verify backup' })).toBeInTheDocument();
  });
});
