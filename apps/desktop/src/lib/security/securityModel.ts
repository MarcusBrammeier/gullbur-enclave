/**
 * Copy and helpers for the security / backup settings cards.
 */
import type { VaultExportSeedResponse } from '../types';

export const BACKUP_HOLD_MS = 1500;
export const BACKUP_AUTO_HIDE_MS = 30_000;

export const BACKUP_WARNING_TEXT = 'Anyone with this phrase can steal all your funds.';
export const BACKUP_INTRO_TEXT =
  'Reveal your recovery phrase and seed. Hold the button for 1.5 seconds to continue.';
export const BACKUP_AUTO_HIDE_TEXT =
  'Hides automatically after 30 seconds and clears anything copied to the clipboard.';
export const UNLOCK_NEEDED_TEXT = 'Unlock the vault to reveal your recovery phrase.';

export const WATCH_ONLY_BADGE = 'Watch-only';
export const WATCH_ONLY_EMPTY_TEXT = 'No watch-only accounts yet.';

/** True when an export failure is the locked/unauthenticated vault answer. */
export function isUnlockRequiredError(message: string): boolean {
  return /lock|unlock|capability|auth|biometric/i.test(message);
}

/** Plain-text clipboard payload for the backup export. */
export function backupClipboardText(revealed: VaultExportSeedResponse): string {
  const lines: string[] = [];
  if (revealed.mnemonic) lines.push(`Recovery phrase: ${revealed.mnemonic}`);
  lines.push(`Seed hex: ${revealed.seed_hex}`);
  return lines.join('\n');
}
