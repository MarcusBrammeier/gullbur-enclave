import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

import ApprovalHost from './ApprovalHost.svelte';
import { approvalWatch, APPROVAL_POLL_MS } from './approvalWatch.svelte';
import { approvalBridge } from '../send/approvalBridge.svelte';
import type { ApprovalRequest } from '../send/sendModel';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

const DIGEST = '0123456789abcdef'.repeat(4);
const REQUESTS: ApprovalRequest[] = [
  {
    id: 'approval-1',
    origin: 'mcp://agent',
    method: 'vault.sign_transaction',
    digest: DIGEST,
    description: 'Approve request',
    summary: { network: 'bitcoin' },
    created_at: Math.floor(Date.now() / 1000),
  },
];

async function flush(ms = 0): Promise<void> {
  if (ms > 0) {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ms);
    });
  }
  await act(async () => {
    for (let i = 0; i < 12; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

function listCalls(): unknown[][] {
  return invokeMock.mock.calls.filter((call) => call[0] === 'approval_list');
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-12-28T12:00:00Z'));
  invokeMock.mockReset();
  approvalWatch.reset();
  approvalBridge.reset();
  (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
  invokeMock.mockImplementation(async (command: string) =>
    command === 'approval_list' ? REQUESTS : true,
  );
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  approvalWatch.reset();
  approvalBridge.reset();
  delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  delete (window as unknown as { __TAURI__?: unknown }).__TAURI__;
});

describe('single unified approval poller', () => {
  it('ApprovalHost + send approvalBridge share one interval (one approval_list call per tick)', async () => {
    expect(APPROVAL_POLL_MS).toBe(1000);

    render(ApprovalHost);
    await flush();
    expect(approvalWatch.polling).toBe(true);
    expect(approvalWatch.subscribers).toBe(1);
    expect(listCalls()).toHaveLength(1);

    approvalBridge.start();
    await flush();
    expect(approvalWatch.subscribers).toBe(2);
    expect(approvalWatch.polling).toBe(true);
    // Starting the bridge must not issue a second immediate poll.
    expect(listCalls()).toHaveLength(1);

    await flush(1000);
    // Exactly one new poll for one 1s tick — a second timer would make this 3+.
    expect(listCalls()).toHaveLength(2);
    expect(approvalBridge.pending).toBe(approvalWatch.pending);
    expect(approvalBridge.pending.map((request) => request.id)).toEqual(['approval-1']);

    // Bridge stops, ApprovalHost still owns the poller: still exactly one tick.
    approvalBridge.stop();
    await flush();
    expect(approvalWatch.subscribers).toBe(1);
    expect(approvalWatch.polling).toBe(true);
    await flush(1000);
    expect(listCalls()).toHaveLength(3);
  });

  it('stops the interval only when the last subscriber stops', async () => {
    approvalWatch.start();
    approvalWatch.start();
    expect(approvalWatch.subscribers).toBe(2);
    expect(approvalWatch.polling).toBe(true);

    await flush();
    expect(listCalls()).toHaveLength(1);
    await flush(1000);
    expect(listCalls()).toHaveLength(2);

    approvalWatch.stop();
    expect(approvalWatch.polling).toBe(true);
    await flush(1000);
    expect(listCalls()).toHaveLength(3);

    approvalWatch.stop();
    expect(approvalWatch.polling).toBe(false);
    const total = listCalls().length;
    await flush(3000);
    expect(listCalls()).toHaveLength(total);
  });

  it('unmounting ApprovalHost stops the shared poller started through the bridge', async () => {
    const { unmount } = render(ApprovalHost);
    await flush();
    approvalBridge.start();
    await flush();
    expect(approvalWatch.subscribers).toBe(2);

    unmount();
    await flush();
    expect(approvalWatch.subscribers).toBe(1);
    approvalBridge.stop();
    expect(approvalWatch.polling).toBe(false);
  });

  it('keeps the 120s expiry countdown based on created_at while the single poller runs', async () => {
    render(ApprovalHost);
    await flush();
    expect(approvalWatch.pending).toHaveLength(1);

    // 60 seconds of shared polling later the request is still pending.
    await flush(60_000);
    expect(approvalWatch.pending).toHaveLength(1);
    expect(approvalBridge.pending).toBe(approvalWatch.pending);
  });
});
