/**
 * Ledger L2 model helpers — shared by the Hardware settings panel.
 *
 * Kept in sync with the Ledger tab of `AddAccountDialog` (path presets,
 * read-only L2 framing) without editing that dialog.
 */
import type { Account } from '$lib/types';

export const LEDGER_LIVE_PATH = "m/44'/60'/0'/0/0";
export const LEDGER_LEGACY_PATH = "m/44'/60'/0'/0";

export type LedgerPathPreset = 'live' | 'legacy' | 'custom';

export const LEDGER_PATH_OPTIONS: { value: LedgerPathPreset; label: string }[] = [
  { value: 'live', label: `Ledger Live (${LEDGER_LIVE_PATH})` },
  { value: 'legacy', label: `Legacy (${LEDGER_LEGACY_PATH})` },
  { value: 'custom', label: 'Custom path' },
];

export function resolveLedgerPath(preset: LedgerPathPreset, customPath: string): string {
  if (preset === 'live') return LEDGER_LIVE_PATH;
  if (preset === 'legacy') return LEDGER_LEGACY_PATH;
  return customPath.trim();
}

export const LEDGER_L2_NOTE =
  'Ledger L2 is read-only — balances and history are live, but hardware signing is not implemented yet.';

export const LEDGER_DEVICE_SIGNING_NOTE =
  'Device signing (Ledger L3) is not implemented yet. Imported Ledger accounts stay read-only.';

export const LEDGER_UNAVAILABLE_GUIDANCE =
  'Connect your Ledger, unlock it with your PIN, and open the Ethereum app, then check again.';

export const LEDGER_NONE_IMPORTED_TEXT = 'No Ledger accounts imported yet.';

export const LEDGER_HARDWARE_BADGE = 'Hardware · Read-only (L2)';

export function ledgerAccounts(accounts: readonly Account[]): Account[] {
  return accounts.filter((account) => account.hardware?.kind === 'ledger');
}

export function ledgerNetworkLabel(
  networkId: string,
  networks: readonly { id: string; name?: string; is_testnet?: boolean }[],
): string {
  const spec = networks.find((network) => network.id === networkId);
  if (!spec) return networkId;
  return `${spec.name ?? spec.id}${spec.is_testnet === true ? ' (testnet)' : ''}`;
}
