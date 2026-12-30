/**
 * Session actions shared by the shell (Lock button, ⌘⇧L, command palette).
 *
 * Locking is a Tauri command (`lock_vault`) that cancels pending approvals and
 * revokes the session capability in the engine. In a plain browser / demo build
 * there is no Tauri runtime, so we only clear the local capability and route to
 * the lock screen.
 */
import { goto } from '$app/navigation';
import { clearCapability, vault } from '$lib/vault.svelte';
import { pushError } from '$lib/toasts.svelte';
import { hasTauri } from '$lib/approval/approvalWatch.svelte';

let inFlight = false;

export async function lockVault(): Promise<void> {
  if (inFlight) return;
  inFlight = true;
  try {
    if (hasTauri()) {
      try {
        const { invoke } = await import('@tauri-apps/api/core');
        await invoke('lock_vault');
      } catch (e) {
        const message = e instanceof Error ? e.message : String(e);
        pushError(`Could not lock the vault: ${message}`);
        return;
      }
    }
    clearCapability();
    vault.authStatus = 'unauthenticated';
    vault.error = null;
    await goto('/lock');
  } finally {
    inFlight = false;
  }
}
