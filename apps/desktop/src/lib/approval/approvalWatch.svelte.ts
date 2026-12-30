/**
 * Global approval watcher (M6a) — the SINGLE `approval_list` poller (P0c).
 *
 * Polls the Tauri `approval_list` command once per second for the whole shell
 * so approvals requested by any client (extension relay, agent MCP server, the
 * send flow, …) surface in the desktop UI. `start()` / `stop()` are reference
 * counted: the ApprovalHost, the send flow's approvalBridge and the topbar
 * badge all observe this one reactive state, and only one interval exists no
 * matter how many surfaces are subscribed.
 *
 * It never answers a request by itself: only the user's explicit Reject or
 * held Sign in GenericApprovalWindow / ConfirmWindow calls respond(), which
 * forwards the displayed request digest as `expected_digest` so the engine
 * refuses a response bound to a different request. The send flow claims the id
 * of the request it is showing through the shared claim registry below so the
 * generic host skips it while the send flow owns it.
 *
 * In a plain browser / demo build there is no Tauri runtime, so start() and
 * respond() are no-ops. The 120 s approval timeout lives in the engine; the
 * UI countdown is derived from `created_at` and never extends it.
 */
import { SvelteSet } from 'svelte/reactivity';
import { IS_DEMO } from '../constants';
import type { ApprovalRequest } from '../send/sendModel';

export type { ApprovalRequest } from '../send/sendModel';

export const APPROVAL_POLL_MS = 1000;

/** True only when the Tauri IPC runtime is present and we are not in demo mode. */
export function hasTauri(): boolean {
  if (typeof window === 'undefined') return false;
  if (IS_DEMO) return false;
  const scope = window as unknown as { __TAURI_INTERNALS__?: unknown; __TAURI__?: unknown };
  return scope.__TAURI_INTERNALS__ !== undefined || scope.__TAURI__ !== undefined;
}

// ── Shared claim registry ───────────────────────────────────────────────────

const claimedIds = new SvelteSet<string>();

/** Mark a pending request as owned by another surface (the send flow). */
export function claim(id: string): void {
  if (typeof id !== 'string' || id === '') return;
  claimedIds.add(id);
}

export function unclaim(id: string): void {
  claimedIds.delete(id);
}

export function isClaimed(id: string): boolean {
  return claimedIds.has(id);
}

export function clearClaims(): void {
  claimedIds.clear();
}

type InvokeFn = (command: string, args?: Record<string, unknown>) => Promise<unknown>;

/** Load Tauri's invoke lazily; any missing runtime/module is a quiet null. */
async function loadInvoke(): Promise<InvokeFn | null> {
  try {
    const mod = await import('@tauri-apps/api/core');
    const invoke = (mod as { invoke?: unknown }).invoke;
    return typeof invoke === 'function' ? (invoke as InvokeFn) : null;
  } catch {
    return null;
  }
}

export function createApprovalWatcher(options: { pollMs?: number } = {}) {
  const pollMs = options.pollMs ?? APPROVAL_POLL_MS;
  const state = $state({
    pending: [] as ApprovalRequest[],
    respondingId: null as string | null,
    error: null as string | null,
    started: false,
  });
  let timer: ReturnType<typeof setInterval> | null = null;
  let subscribers = 0;

  async function loadPending(): Promise<void> {
    if (!hasTauri()) return;
    const invoke = await loadInvoke();
    if (!invoke) return;
    try {
      const list = await invoke('approval_list');
      state.pending = Array.isArray(list) ? (list as ApprovalRequest[]) : [];
      state.error = null;
    } catch (e) {
      // The vault may not be reachable yet; the next poll retries.
      state.error = e instanceof Error ? e.message : String(e);
    }
  }

  /**
   * Subscribe to the shared poller. Every call must be balanced by stop();
   * the interval starts on the first subscriber and stops on the last.
   */
  function start(): void {
    subscribers += 1;
    if (timer !== null || !hasTauri()) return;
    state.started = true;
    void loadPending();
    timer = setInterval(() => {
      void loadPending();
    }, pollMs);
  }

  function stop(): void {
    if (subscribers > 0) subscribers -= 1;
    if (subscribers > 0) return;
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
    state.started = false;
  }

  /**
   * Send the user's explicit answer to the engine and drop the request from
   * the local list. `approved` is never defaulted.
   */
  async function respond(id: string, approved: boolean): Promise<boolean> {
    if (!hasTauri()) return false;
    const invoke = await loadInvoke();
    if (!invoke) return false;
    state.respondingId = id;
    try {
      const request = state.pending.find((entry) => entry.id === id);
      const args: Record<string, unknown> = { id, approved };
      if (request?.digest) args.expected_digest = request.digest;
      await invoke('approval_respond', args);
      state.pending = state.pending.filter((request) => request.id !== id);
      state.error = null;
      return true;
    } catch (e) {
      state.error = e instanceof Error ? e.message : String(e);
      throw e;
    } finally {
      state.respondingId = null;
    }
  }

  function reset(): void {
    subscribers = 0;
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
    state.started = false;
    state.pending = [];
    state.respondingId = null;
    state.error = null;
    clearClaims();
  }

  return {
    get pending(): ApprovalRequest[] {
      return state.pending;
    },
    get respondingId(): string | null {
      return state.respondingId;
    },
    get error(): string | null {
      return state.error;
    },
    get started(): boolean {
      return state.started;
    },
    /** True while the single shared interval is active. */
    get polling(): boolean {
      return timer !== null;
    },
    /** Number of active subscribers (ApprovalHost + send flow). */
    get subscribers(): number {
      return subscribers;
    },
    loadPending,
    start,
    stop,
    respond,
    reset,
    claim,
    unclaim,
    isClaimed,
  };
}

export const approvalWatch = createApprovalWatcher();
