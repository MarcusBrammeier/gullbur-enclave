/**
 * Tauri-command bridge for settings panels.
 *
 * The WebSocket IPC surface has no setter for `testnet_only` — the engine flag
 * is only reachable through the Tauri `set_testnet_only` command. Calls are
 * lazy dynamic imports so browser / demo builds never pull in the Tauri API
 * until a control is actually used.
 */
import { hasTauri } from '$lib/approval/approvalWatch.svelte';

export type InvokeFn = (command: string, args?: Record<string, unknown>) => Promise<unknown>;

/** True only when the Tauri runtime is present (browser / demo build → false). */
export function hasTauriRuntime(): boolean {
  return hasTauri();
}

async function loadInvoke(): Promise<InvokeFn | null> {
  try {
    const mod = await import('@tauri-apps/api/core');
    const invoke = (mod as { invoke?: unknown }).invoke;
    return typeof invoke === 'function' ? (invoke as InvokeFn) : null;
  } catch {
    return null;
  }
}

/**
 * Flip the engine's testnet-only enforcement via the Tauri `set_testnet_only`
 * command. Returns the resulting boolean from the backend.
 */
export async function setTestnetOnly(enabled: boolean): Promise<boolean> {
  const invoke = await loadInvoke();
  if (!invoke) throw new Error('Testnet-only mode is only available in the desktop app.');
  const result = await invoke('set_testnet_only', { enabled });
  return typeof result === 'boolean' ? result : enabled;
}
