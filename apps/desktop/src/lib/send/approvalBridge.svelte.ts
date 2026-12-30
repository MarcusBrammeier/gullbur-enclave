/**
 * Bridge to the engine's approval queue (U9, unified in P0c).
 *
 * This module no longer polls `approval_list` itself. It subscribes to the
 * single shared poller in `approval/approvalWatch.svelte.ts` (so the send flow
 * and the global ApprovalHost share one interval and one pending list), claims
 * the pending `vault.send_transaction` request bound to the frozen intent so
 * the generic ApprovalHost skips it, and forwards the user's explicit answer.
 *
 * In a plain browser / demo build there is no Tauri runtime, so start() and
 * respond() are no-ops.
 */
import { approvalWatch, claim, unclaim, hasTauri } from '../approval/approvalWatch.svelte';
import {
  SEND_APPROVAL_METHOD,
  findApprovalForIntent,
  type ApprovalRequest,
  type SendIntent,
} from './sendModel';

export type { ApprovalRequest } from './sendModel';
export { hasTauri };

export const APPROVAL_POLL_MS = 1000;

export function createApprovalBridge(options: { pollMs?: number } = {}) {
  void options; // cadence is owned by the shared approvalWatch poller
  let started = false;
  let boundId: string | null = null;
  const bridgeClaimed = new Set<string>();

  function releaseBound(): void {
    if (boundId === null) return;
    unclaim(boundId);
    bridgeClaimed.delete(boundId);
    boundId = null;
  }

  function releaseAllClaims(): void {
    for (const id of [...bridgeClaimed]) unclaim(id);
    bridgeClaimed.clear();
    boundId = null;
  }

  /** Drop claims for requests that vanished from the shared pending list. */
  function syncClaims(): void {
    const ids = new Set(approvalWatch.pending.map((request) => request.id));
    for (const id of [...bridgeClaimed]) {
      if (!ids.has(id)) {
        unclaim(id);
        bridgeClaimed.delete(id);
        if (boundId === id) boundId = null;
      }
    }
  }

  async function loadPending(): Promise<void> {
    await approvalWatch.loadPending();
    syncClaims();
  }

  /** Subscribe this surface to the single shared poller (reference counted). */
  function start(): void {
    if (!hasTauri() || started) return;
    started = true;
    approvalWatch.start();
  }

  function stop(): void {
    if (!started) return;
    started = false;
    releaseAllClaims();
    approvalWatch.stop();
  }

  /**
   * Send the user's explicit answer to the engine. Only ConfirmWindow's Sign
   * and Reject buttons call this; `approved` is never defaulted.
   */
  async function respond(id: string, approved: boolean): Promise<boolean> {
    try {
      return await approvalWatch.respond(id, approved);
    } finally {
      unclaim(id);
      bridgeClaimed.delete(id);
      if (boundId === id) boundId = null;
    }
  }

  /** First pending engine request for the given method (default: vault.send_transaction). */
  function matchingSendRequest(method: string = SEND_APPROVAL_METHOD): ApprovalRequest | null {
    return approvalWatch.pending.find((request) => request.method === method) ?? null;
  }

  /**
   * Pending send request bound to a frozen intent; falls back to the first
   * send request. Claiming the bound id keeps the generic approval host from
   * showing the same request a second time while SendFlow owns it.
   */
  function requestForIntent(intent: SendIntent): ApprovalRequest | null {
    const request = findApprovalForIntent(approvalWatch.pending, intent);
    if (!request) {
      releaseBound();
      return null;
    }
    if (boundId !== null && boundId !== request.id) releaseBound();
    boundId = request.id;
    bridgeClaimed.add(request.id);
    claim(request.id);
    return request;
  }

  function reset(): void {
    if (started) {
      started = false;
      approvalWatch.stop();
    }
    releaseAllClaims();
    approvalWatch.reset();
  }

  return {
    get pending(): ApprovalRequest[] {
      return approvalWatch.pending;
    },
    get respondingId(): string | null {
      return approvalWatch.respondingId;
    },
    get error(): string | null {
      return approvalWatch.error;
    },
    get started(): boolean {
      return started;
    },
    loadPending,
    start,
    stop,
    respond,
    matchingSendRequest,
    requestForIntent,
    reset,
  };
}

export const approvalBridge = createApprovalBridge();
