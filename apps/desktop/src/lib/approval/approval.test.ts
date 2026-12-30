import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

import ApprovalHost from './ApprovalHost.svelte';
import GenericApprovalWindow from './GenericApprovalWindow.svelte';
import windowSource from './GenericApprovalWindow.svelte?raw';
import {
  approvalWatch,
  claim,
  unclaim,
  isClaimed,
  hasTauri,
} from './approvalWatch.svelte';
import { approvalBridge } from '../send/approvalBridge.svelte';
import {
  EXPIRED_TEXT,
  MISSING_DIGEST_TEXT,
  digestShort,
  freezeIntent,
  type ApprovalRequest,
} from '../send/sendModel';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

const DIGEST = '0123456789abcdef'.repeat(4);
const LONG_TO = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
const FROM = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';

function makeRequest(overrides: Partial<ApprovalRequest> = {}): ApprovalRequest {
  return {
    id: 'approval-1',
    origin: 'mcp://agent',
    method: 'vault.sign_message',
    digest: DIGEST,
    description: 'Sign a message for the connected agent',
    summary: { address: 'bc1qagent', message: 'hello' },
    created_at: Math.floor(Date.now() / 1000),
    ...overrides,
  };
}

/** Script the approval queue: answered ids disappear from approval_list. */
function useQueue(requests: ApprovalRequest[]): Set<string> {
  const answered = new Set<string>();
  invokeMock.mockImplementation(async (command: string, args?: Record<string, unknown>) => {
    if (command === 'approval_list') {
      return requests.filter((request) => !answered.has(request.id));
    }
    if (command === 'approval_respond') {
      const id = (args as { id?: unknown } | undefined)?.id;
      if (typeof id === 'string') answered.add(id);
      return true;
    }
    return true;
  });
  return answered;
}

function useClock(): void {
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-12-28T12:00:00Z'));
}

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

function respondCalls(): unknown[][] {
  return invokeMock.mock.calls.filter((call) => call[0] === 'approval_respond');
}

beforeEach(() => {
  invokeMock.mockReset();
  approvalWatch.reset();
  approvalBridge.reset();
  (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  approvalWatch.reset();
  approvalBridge.reset();
  delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  const scope = window as unknown as { __TAURI__?: unknown };
  delete scope.__TAURI__;
});

describe('approvalWatch — polling and explicit responses', () => {
  it('polls approval_list every 1000ms, exposes pending and never answers by itself', async () => {
    useClock();
    const request = makeRequest();
    useQueue([request]);

    approvalWatch.start();
    await flush();
    expect(invokeMock).toHaveBeenCalledWith('approval_list');
    expect(approvalWatch.pending).toHaveLength(1);
    expect(approvalWatch.pending[0]?.id).toBe('approval-1');
    expect(respondCalls()).toHaveLength(0);

    await flush(1000);
    const listCalls = invokeMock.mock.calls.filter((call) => call[0] === 'approval_list');
    expect(listCalls.length).toBeGreaterThanOrEqual(2);
    expect(respondCalls()).toHaveLength(0);

    approvalWatch.stop();
    const total = invokeMock.mock.calls.length;
    await flush(3000);
    expect(invokeMock.mock.calls.length).toBe(total);
  });

  it('respond forwards the explicit approved flag and drops the request', async () => {
    useClock();
    useQueue([makeRequest()]);
    approvalWatch.start();
    await flush();
    expect(approvalWatch.pending).toHaveLength(1);

    const ok = await approvalWatch.respond('approval-1', false);
    expect(ok).toBe(true);
    expect(invokeMock).toHaveBeenCalledWith('approval_respond', {
      id: 'approval-1',
      approved: false,
      expected_digest: DIGEST,
    });
    expect(approvalWatch.pending).toHaveLength(0);
    approvalWatch.stop();
  });
});

describe('ApprovalHost — generic pending request', () => {
  it('picks up a pending request and renders origin, method, description, digest, summary and expiry', async () => {
    useClock();
    const request = makeRequest({
      origin: 'mcp://agent',
      method: 'vault.sign_message',
      description: 'Sign a message for the connected agent',
      summary: { address: 'bc1qagent', message: 'hello' },
    });
    useQueue([request]);
    const { getByTestId, getByRole, queryByTestId } = render(ApprovalHost);
    await flush();

    expect(getByTestId('approval-window')).toBeInTheDocument();
    expect(getByTestId('approval-origin').textContent).toBe('mcp://agent');
    expect(getByTestId('approval-method').textContent).toBe('vault.sign_message');
    expect(getByTestId('approval-description').textContent).toBe(
      'Sign a message for the connected agent',
    );
    expect(getByTestId('approval-digest').textContent).toBe(digestShort(DIGEST));
    expect(getByTestId('approval-digest')).toHaveAttribute('title', DIGEST);
    expect(getByTestId('approval-summary-address').textContent).toBe('bc1qagent');
    expect(getByTestId('approval-summary-message').textContent).toBe('hello');
    expect(getByTestId('approval-countdown').textContent).toBe('Expires in 120s');
    expect(getByRole('progressbar', { name: 'Hold to confirm' })).toBeInTheDocument();
    expect(queryByTestId('approval-more-pending')).toBeNull();
    expect(respondCalls()).toHaveLength(0);
  });

  it('renders sensitive settings and address-book approval prompts with the same digest-bound answer', async () => {
    useClock();
    const request = makeRequest({
      id: 'approval-settings-1',
      origin: 'gullbur://desktop',
      method: 'vault.address_book_add',
      description: 'Approve address book change',
      summary: {
        purpose: 'Add or update address-book recipient',
        network: 'sepolia',
        address: LONG_TO,
        name: 'Alice',
      },
    });
    useQueue([request]);
    const { getByTestId, getByRole } = render(ApprovalHost);
    await flush();

    expect(getByTestId('approval-method').textContent).toBe('vault.address_book_add');
    expect(getByTestId('approval-description').textContent).toBe('Approve address book change');
    expect(getByTestId('approval-summary-purpose').textContent).toBe(
      'Add or update address-book recipient',
    );
    expect(getByTestId('approval-summary-network').textContent).toBe('sepolia');
    expect(getByTestId('approval-summary-address').textContent).toBe(LONG_TO);
    expect(getByTestId('approval-summary-name').textContent).toBe('Alice');

    await fireEvent.click(getByRole('button', { name: 'Reject' }));
    await flush();
    expect(invokeMock).toHaveBeenCalledWith('approval_respond', {
      id: 'approval-settings-1',
      approved: false,
      expected_digest: DIGEST,
    });
  });

  it('is completely still: no animations and no transition/animation styles', async () => {
    useClock();
    useQueue([makeRequest()]);
    const { getByTestId } = render(ApprovalHost);
    await flush();

    const animations =
      typeof document.getAnimations === 'function' ? document.getAnimations().length : 0;
    expect(animations).toBe(0);

    const panel = getByTestId('approval-window');
    const elements = [panel, ...panel.querySelectorAll<HTMLElement>('*')];
    for (const element of elements) {
      expect(element.getAttribute('class') ?? '').not.toMatch(/transition|animat/i);
      expect(element.style.transition ?? '').toBe('');
      expect(element.style.animation ?? '').toBe('');
    }
    expect(windowSource).not.toMatch(/transition\s*:|animation\s*:|@keyframes|transition:|animate:/);
  });

  it('starts with focus on Reject, a plain click does not sign, and Esc rejects with approved:false', async () => {
    useClock();
    useQueue([makeRequest()]);
    const { getByRole, queryByTestId } = render(ApprovalHost);
    await flush();

    const reject = getByRole('button', { name: 'Reject' });
    const sign = getByRole('button', { name: /Sign/ });
    expect(document.activeElement).toBe(reject);

    await fireEvent.click(sign);
    await fireEvent.keyDown(sign, { key: 'Enter' });
    await fireEvent.keyUp(sign, { key: 'Enter' });
    await flush();
    expect(respondCalls()).toHaveLength(0);

    await fireEvent.keyDown(window, { key: 'Escape' });
    await flush();
    expect(invokeMock).toHaveBeenCalledWith('approval_respond', {
      id: 'approval-1',
      approved: false,
      expected_digest: DIGEST,
    });
    expect(queryByTestId('approval-window')).toBeNull();
  });

  it('approves only after holding Sign for 1000ms', async () => {
    useClock();
    useQueue([makeRequest()]);
    const { getByRole, queryByTestId } = render(ApprovalHost);
    await flush();
    approvalWatch.stop();

    const sign = getByRole('button', { name: /Sign/ });
    expect(sign).not.toBeDisabled();

    await fireEvent.pointerDown(sign);
    await flush(999);
    expect(respondCalls()).toHaveLength(0);

    await flush(1);
    await fireEvent.pointerUp(sign);
    await flush();
    expect(invokeMock).toHaveBeenCalledWith('approval_respond', {
      id: 'approval-1',
      approved: true,
      expected_digest: DIGEST,
    });
    expect(queryByTestId('approval-window')).toBeNull();
  });

  it('skips a request claimed by the send flow and shows it after unclaim', async () => {
    useClock();
    const request = makeRequest({ id: 'approval-claimed' });
    useQueue([request]);
    claim(request.id);
    const { queryByTestId, getByTestId } = render(ApprovalHost);
    await flush();

    expect(queryByTestId('approval-window')).toBeNull();

    await act(async () => {
      unclaim(request.id);
      await tick();
    });
    await flush();
    expect(getByTestId('approval-window')).toBeInTheDocument();
    expect(getByTestId('approval-description').textContent).toBe(request.description);
  });

  it('shows the oldest pending request, counts the rest, then shows the next after respond', async () => {
    useClock();
    const nowSec = Math.floor(Date.now() / 1000);
    const older = makeRequest({
      id: 'approval-old',
      description: 'Older request',
      created_at: nowSec - 10,
      summary: { step: 'old' },
    });
    const newer = makeRequest({
      id: 'approval-new',
      description: 'Newer request',
      created_at: nowSec,
      summary: { step: 'new' },
    });
    useQueue([newer, older]);
    const { getByTestId, getByRole, queryByTestId } = render(ApprovalHost);
    await flush();

    expect(getByTestId('approval-description').textContent).toBe('Older request');
    expect(getByTestId('approval-more-pending').textContent).toContain('1 more pending');

    await fireEvent.click(getByRole('button', { name: 'Reject' }));
    await flush();
    expect(invokeMock).toHaveBeenCalledWith('approval_respond', {
      id: 'approval-old',
      approved: false,
      expected_digest: DIGEST,
    });
    expect(getByTestId('approval-description').textContent).toBe('Newer request');
    expect(queryByTestId('approval-more-pending')).toBeNull();
  });

  it('ticks the countdown and shows the expired copy with Sign disabled, never signing', async () => {
    useClock();
    const request = makeRequest({ created_at: Math.floor(Date.now() / 1000) });
    useQueue([request]);
    const { getByTestId, getByRole, queryByTestId } = render(ApprovalHost);
    await flush();

    expect(getByTestId('approval-countdown').textContent).toBe('Expires in 120s');
    await flush(66_000);
    expect(getByTestId('approval-countdown').textContent).toBe('Expires in 54s');
    expect(getByRole('button', { name: /Sign/ })).not.toBeDisabled();

    await flush(54_000);
    expect(queryByTestId('approval-countdown')).toBeNull();
    expect(getByTestId('approval-expired').textContent).toBe(EXPIRED_TEXT);
    expect(getByRole('button', { name: /Sign/ })).toBeDisabled();
    expect(respondCalls()).toHaveLength(0);
    approvalWatch.stop();
  });

  const invalidDigests: [string, unknown][] = [
    ['missing', undefined],
    ['empty', ''],
    ['short', 'abcdef'],
    ['non-hex', 'g'.repeat(64)],
  ];

  it.each(invalidDigests)(
    'refuses to sign with a %s digest: alert, disabled Sign, hold never signs',
    async (_label, digest) => {
      useClock();
      const request = { ...makeRequest(), digest: digest as string };
      useQueue([request]);
      const { getByTestId, getByRole } = render(ApprovalHost);
      await flush();

      const error = getByTestId('approval-digest-error');
      expect(error).toHaveAttribute('role', 'alert');
      expect(error.textContent).toBe(MISSING_DIGEST_TEXT);
      expect(getByTestId('approval-digest').textContent).toBe('—');
      expect(getByTestId('approval-digest')).not.toHaveAttribute('title');

      const sign = getByRole('button', { name: /Sign/ });
      expect(sign).toBeDisabled();
      approvalWatch.stop();

      await fireEvent.pointerDown(sign);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1000);
      });
      await fireEvent.pointerUp(sign);
      await flush();
      expect(respondCalls()).toHaveLength(0);

      await fireEvent.click(getByRole('button', { name: 'Reject' }));
      await flush();
      const expectedArgs: Record<string, unknown> = { id: 'approval-1', approved: false };
      if (typeof digest === 'string' && digest) expectedArgs.expected_digest = digest;
      expect(invokeMock).toHaveBeenCalledWith('approval_respond', expectedArgs);
    },
  );

  it('does not show a request bound and claimed by the send approval bridge', async () => {
    useClock();
    const intent = freezeIntent({
      chain: 'btc',
      network: 'bitcoin',
      from: FROM,
      to: LONG_TO,
      amount: '0.001',
      feeLevel: 'medium',
      fee: '0.00001',
      total: '0.00101',
      symbol: 'BTC',
    });
    const request = makeRequest({
      id: 'approval-send',
      method: 'vault.send_transaction',
      description: 'Approve sending funds',
      summary: {
        network: intent.network,
        to: intent.to,
        amount: intent.amountBaseUnits,
        method: 'vault.send_transaction',
      },
    });
    useQueue([request]);

    approvalBridge.start();
    await flush();
    expect(approvalBridge.requestForIntent(intent)?.id).toBe('approval-send');
    expect(isClaimed('approval-send')).toBe(true);

    const { queryByTestId } = render(ApprovalHost);
    await flush();
    expect(queryByTestId('approval-window')).toBeNull();

    approvalBridge.stop();
    await flush();
    expect(queryByTestId('approval-window')).toBeInTheDocument();
  });

  it('renders GenericApprovalWindow standalone for a request', async () => {
    useClock();
    const request = makeRequest();
    const { getByTestId } = render(GenericApprovalWindow, { props: { request } });
    await tick();
    expect(getByTestId('approval-window')).toBeInTheDocument();
    expect(getByTestId('approval-description').textContent).toBe(request.description);
  });
});

describe('approvalWatch — no Tauri runtime', () => {
  it('no-ops without throwing when the Tauri runtime is absent', async () => {
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    expect(hasTauri()).toBe(false);

    approvalWatch.reset();
    approvalWatch.start();
    await flush();
    expect(invokeMock).not.toHaveBeenCalled();
    await expect(approvalWatch.respond('approval-1', true)).resolves.toBe(false);
    expect(invokeMock).not.toHaveBeenCalled();
    approvalWatch.stop();
  });

  it('no-ops without throwing when the invoke module fails to load or lacks invoke', async () => {
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
    const core = (await import('@tauri-apps/api/core')) as { invoke?: unknown };
    const original = Object.getOwnPropertyDescriptor(core, 'invoke');
    try {
      // Missing invoke export: start and respond do nothing instead of throwing.
      core.invoke = undefined;
      approvalWatch.reset();
      approvalWatch.start();
      await flush();
      expect(approvalWatch.error).toBeNull();
      expect(approvalWatch.pending).toHaveLength(0);
      await expect(approvalWatch.respond('approval-1', true)).resolves.toBe(false);
      expect(approvalWatch.error).toBeNull();
      approvalWatch.stop();

      // Import/access failure: the watcher treats invoke as absent and stays quiet.
      Object.defineProperty(core, 'invoke', {
        configurable: true,
        get() {
          throw new Error('no tauri runtime');
        },
      });
      approvalWatch.reset();
      approvalWatch.start();
      await flush();
      expect(approvalWatch.error).toBeNull();
      await expect(approvalWatch.respond('approval-1', false)).resolves.toBe(false);
      approvalWatch.stop();
    } finally {
      if (original) Object.defineProperty(core, 'invoke', original);
      else delete core.invoke;
    }
  });
});
