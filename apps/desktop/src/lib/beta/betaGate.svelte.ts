/**
 * Beta gate UI state and mainnet action guard.
 *
 * Backend (vault-core) refuses mainnet network calls with -32001 until the
 * user acknowledges the beta warning (`vault.set_beta_gate`). This module
 * mirrors that state for the UI:
 *
 *   - `BetaGateCard` on the Capabilities screen shows the status + notice and
 *     routes to the separate `/beta-gate` confirmation page.
 *   - `guardMainnetAction(network)` is called before a mainnet operation. When
 *     the gate is not acknowledged it opens the blocking `BetaWarningDialog`:
 *       · Continue without "Do not warn me again" → the operation proceeds
 *         once (no persistence);
 *       · Continue WITH "Do not warn me again" → routing to `/beta-gate`,
 *         where the user must click Confirm again to persist the ack. The
 *         pending operation does not proceed.
 */
import { goto } from '$app/navigation';
import { IS_DEMO } from '../constants';
import { DEMO_BUILD } from '../demo/env';
import { connect, getBetaGate, setBetaGate, vault } from '$lib/vault.svelte';
import { BETA_NOTICE } from './notice';

export { BETA_NOTICE };

export const ENABLE_MAINNET_LABEL = 'Enable mainnet (beta — at your own risk)';
export const REENABLE_WARNINGS_LABEL = 'Warnings off — re-enable';
export const DO_NOT_WARN_LABEL = 'Do not warn me again';
export const CONFIRM_MAINNET_LABEL = 'Confirm';

export const betaGate = $state({
  mainnet_acknowledged: false,
  notice: BETA_NOTICE,
  loaded: false,
  error: null as string | null,
});

export const betaDialog = $state({
  open: false,
  network: '',
  doNotWarn: false,
});

export type BetaDialogDecision = 'cancel' | 'proceed' | 'confirm-page';

let betaDialogResolver: ((decision: BetaDialogDecision) => void) | null = null;

function messageOf(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === 'string') return error;
  return String(error ?? 'Unknown error');
}

/** True only for a network whose NetworkSpec explicitly says `is_testnet: false`. */
export function isMainnetNetwork(
  networkId: string,
  networks: readonly { id: string; is_testnet?: boolean }[] = vault.networks,
): boolean {
  const spec = networks.find((network) => network.id === networkId);
  return spec?.is_testnet === false;
}

function canConnect(): boolean {
  if (typeof window === 'undefined') return false;
  if (IS_DEMO || DEMO_BUILD) return true;
  const scope = window as unknown as { __TAURI_INTERNALS__?: unknown; __TAURI__?: unknown };
  return scope.__TAURI_INTERNALS__ !== undefined || scope.__TAURI__ !== undefined;
}

/** Read `vault.get_beta_gate`; a read failure leaves the safe default (locked). */
export async function loadBetaGate(): Promise<void> {
  try {
    const result = await getBetaGate();
    betaGate.mainnet_acknowledged = result?.mainnet_acknowledged === true;
    betaGate.notice =
      typeof result?.notice === 'string' && result.notice.length > 0
        ? result.notice
        : BETA_NOTICE;
    betaGate.error = null;
  } catch {
    // Offline / not connected: keep the locked default and the shared notice.
  } finally {
    betaGate.loaded = true;
  }
}

/** Load the gate state once, connecting first when a runtime is available. */
export async function ensureBetaGateLoaded(): Promise<void> {
  if (betaGate.loaded) return;
  if (!vault.connected && canConnect()) {
    try {
      await connect();
    } catch {
      // Stay on the safe default; the card still shows the warning text.
    }
  }
  await loadBetaGate();
}

/** Persist `vault.set_beta_gate {acknowledged: true}` (the Confirm button). */
export async function confirmBetaGate(): Promise<boolean> {
  betaGate.error = null;
  try {
    const result = await setBetaGate(true);
    betaGate.mainnet_acknowledged = result?.mainnet_acknowledged === true;
    betaGate.notice =
      typeof result?.notice === 'string' && result.notice.length > 0
        ? result.notice
        : betaGate.notice;
    betaGate.loaded = true;
    return betaGate.mainnet_acknowledged;
  } catch (error) {
    betaGate.error = messageOf(error);
    return false;
  }
}

/** Persist `vault.set_beta_gate {acknowledged: false}` (re-enable warnings). */
export async function reenableBetaWarnings(): Promise<boolean> {
  betaGate.error = null;
  try {
    const result = await setBetaGate(false);
    betaGate.mainnet_acknowledged = result?.mainnet_acknowledged === true;
    betaGate.notice =
      typeof result?.notice === 'string' && result.notice.length > 0
        ? result.notice
        : betaGate.notice;
    betaGate.loaded = true;
    return !betaGate.mainnet_acknowledged;
  } catch (error) {
    betaGate.error = messageOf(error);
    return false;
  }
}

function settleBetaDialog(decision: BetaDialogDecision): void {
  const resolve = betaDialogResolver;
  betaDialogResolver = null;
  betaDialog.open = false;
  betaDialog.doNotWarn = false;
  resolve?.(decision);
}

/**
 * Block a mainnet operation behind the beta warning dialog.
 *
 * Resolves true when the action may proceed now (gate already acknowledged,
 * testnet/unknown network, or the user clicked Continue without ticking
 * "Do not warn me again"). Resolves false on Cancel or when the user ticked
 * the box — in that case they are routed to `/beta-gate` to Confirm again.
 *
 * `force` treats the id as mainnet even when it is not a NetworkSpec in
 * `vault.networks`: x402 accepts CAIP-2 network aliases (`base`) that the
 * backend's string-id gate cannot resolve, so the UI must warn regardless.
 */
export async function guardMainnetAction(
  networkId: string,
  { force = false }: { force?: boolean } = {},
): Promise<boolean> {
  if (!betaGate.loaded) await ensureBetaGateLoaded();
  if (betaGate.mainnet_acknowledged) return true;
  if (!force && !isMainnetNetwork(networkId)) return true;

  if (betaDialogResolver) settleBetaDialog('cancel');
  betaDialog.open = true;
  betaDialog.network = networkId;
  betaDialog.doNotWarn = false;
  return new Promise<boolean>((resolve) => {
    betaDialogResolver = (decision) => resolve(decision === 'proceed');
  });
}

/** Dialog Continue: proceeds once, or routes to the confirmation page when ticked. */
export async function continueFromBetaDialog(): Promise<void> {
  if (!betaDialog.open) return;
  const decision: BetaDialogDecision = betaDialog.doNotWarn ? 'confirm-page' : 'proceed';
  settleBetaDialog(decision);
  if (decision === 'confirm-page') {
    await goto('/beta-gate');
  }
}

/** Dialog Cancel: the mainnet operation does not proceed. */
export function cancelBetaDialog(): void {
  if (!betaDialog.open) return;
  settleBetaDialog('cancel');
}

/** Test helper: reset the reactive module state between component tests. */
export function resetBetaGateState(): void {
  if (betaDialogResolver) settleBetaDialog('cancel');
  betaDialogResolver = null;
  betaDialog.open = false;
  betaDialog.network = '';
  betaDialog.doNotWarn = false;
  betaGate.mainnet_acknowledged = false;
  betaGate.notice = BETA_NOTICE;
  betaGate.loaded = false;
  betaGate.error = null;
}
