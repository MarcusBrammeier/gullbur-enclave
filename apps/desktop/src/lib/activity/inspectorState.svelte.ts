/**
 * Tx inspector state shared between the Activity route (opener) and the
 * AppShell inspector body (renderer). Kept separate from the trust evidence
 * state so either surface can take over the drawer; opening a transaction
 * clears the selected trust fact (and vice versa via AppShell's precedence).
 */
import { inspector } from '$lib/shell/inspector.svelte';
import type { ActivityItem } from './activityModel';

export const activityInspector = $state<{ item: ActivityItem | null; speedUp: boolean }>({
  item: null,
  speedUp: false,
});

export function openTxInspector(
  item: ActivityItem,
  options: { speedUp?: boolean } = {},
): void {
  activityInspector.item = item;
  activityInspector.speedUp = options.speedUp === true;
  inspector.fact = null;
  inspector.open = true;
}

/** Close the drawer and forget the inspected transaction. */
export function closeTxInspector(): void {
  activityInspector.item = null;
  activityInspector.speedUp = false;
  inspector.open = false;
}

/** Forget the transaction without touching the drawer's open flag. */
export function clearTxInspector(): void {
  activityInspector.item = null;
  activityInspector.speedUp = false;
}
