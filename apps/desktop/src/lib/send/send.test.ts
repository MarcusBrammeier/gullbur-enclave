import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

import ConfirmWindow from './ConfirmWindow.svelte';
import confirmSource from './ConfirmWindow.svelte?raw';
import {
  EXPIRED_TEXT,
  MISMATCH_TEXT,
  MISSING_DIGEST_TEXT,
  SEND_APPROVAL_METHOD,
  approvalSummaryError,
  digestIsValid,
  digestShort,
  errorDetailsText,
  expirySecondsLeft,
  feeToDecimal,
  findApprovalForIntent,
  formatCountdown,
  freezeIntent,
  isApprovalTimeout,
  isDust,
  isInsufficient,
  isValidAmount,
  maxAmount,
  addDecimals,
  sampleApprovalRequest,
  sendChipState,
  sendSelectable,
  type SendIntent,
  type SendIntentInput,
} from './sendModel';
import { approvalBridge, createApprovalBridge, hasTauri } from './approvalBridge.svelte';
import { sendChipFor } from '$lib/wallet/walletModel';
import { trustFixtures } from '$lib/trust/fixtures';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

const LONG_TO = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
const FROM = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
const DIGEST = '0123456789abcdef'.repeat(4);

function makeIntent(overrides: Partial<SendIntentInput> = {}): SendIntent {
  return freezeIntent({
    chain: 'btc',
    network: 'bitcoin',
    from: FROM,
    to: LONG_TO,
    amount: '0.001',
    feeLevel: 'medium',
    fee: '0.00001',
    total: '0.00101',
    symbol: 'BTC',
    ...overrides,
  });
}

function makeRequest(
  intent: SendIntent,
  overrides: Partial<{
    id: string;
    created_at: number;
    digest: string;
    summary: Record<string, string>;
  }> = {},
) {
  return {
    id: overrides.id ?? 'approval-1',
    origin: 'gullbur://desktop',
    method: SEND_APPROVAL_METHOD,
    digest: overrides.digest ?? DIGEST,
    description: 'Approve sending funds',
    summary: overrides.summary ?? {
      network: intent.network,
      to: intent.to,
      amount: intent.amountBaseUnits,
      method: SEND_APPROVAL_METHOD,
    },
    created_at: overrides.created_at ?? Math.floor(Date.now() / 1000),
  };
}

async function holdFor(element: HTMLElement, ms = 1000): Promise<void> {
  await fireEvent.pointerDown(element);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
  await fireEvent.pointerUp(element);
}

beforeEach(() => {
  invokeMock.mockReset();
  approvalBridge.reset();
  (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  approvalBridge.reset();
  delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  const scope = window as unknown as { __TAURI__?: unknown };
  delete scope.__TAURI__;
});

describe('sendModel — digest, countdown and copy', () => {
  it('digestShort shows the first 8 and last 8 characters', () => {
    expect(digestShort(DIGEST)).toBe('01234567…89abcdef');
    expect(digestShort('short')).toBe('short');
  });

  it('digestIsValid accepts only a 64-character hex SHA-256 digest', () => {
    expect(digestIsValid(DIGEST)).toBe(true);
    expect(digestIsValid(DIGEST.toUpperCase())).toBe(true);
    expect(digestIsValid('')).toBe(false);
    expect(digestIsValid(undefined)).toBe(false);
    expect(digestIsValid(null)).toBe(false);
    expect(digestIsValid(123)).toBe(false);
    expect(digestIsValid('a'.repeat(63))).toBe(false);
    expect(digestIsValid('a'.repeat(65))).toBe(false);
    expect(digestIsValid('g'.repeat(64))).toBe(false);
    expect(digestIsValid(`0x${'a'.repeat(64)}`)).toBe(false);
  });

  it('expirySecondsLeft counts down from 120s using the request UNIX-seconds timestamp', () => {
    expect(expirySecondsLeft(1000, 1000 * 1000)).toBe(120);
    expect(expirySecondsLeft(1000, (1000 + 66) * 1000)).toBe(54);
    expect(expirySecondsLeft(1000, (1000 + 120) * 1000)).toBe(0);
    expect(expirySecondsLeft(1000, (1000 + 400) * 1000)).toBe(0);
    expect(formatCountdown(54)).toBe('Expires in 54s');
    expect(formatCountdown(120)).toBe('Expires in 120s');
  });

  it('uses the exact expired and offline copy', () => {
    expect(EXPIRED_TEXT).toBe('Expired. Nothing was signed.');
  });
});

describe('sendModel — amount validators', () => {
  it('validates amount text against balance and fee', () => {
    expect(isValidAmount('0.001', '0.345', '0.00001')).toBe(true);
    expect(isValidAmount('0.00001', '0.345', '0.00001')).toBe(true);
    expect(isValidAmount('0', '0.345', '0.00001')).toBe(false);
    expect(isValidAmount('-1', '0.345', '0.00001')).toBe(false);
    expect(isValidAmount('abc', '0.345', '0.00001')).toBe(false);
    expect(isValidAmount('0.345', '0.345', '0.00001')).toBe(false);
  });

  it('detects insufficient funds (amount + fee > balance)', () => {
    expect(isInsufficient('0.001', '0.00001', '0.001005')).toBe(true);
    expect(isInsufficient('0.001', '0.00001', '0.00101')).toBe(false);
    expect(isInsufficient('0.5', '0.00001', '0.345')).toBe(true);
  });

  it('detects dust per network', () => {
    expect(isDust('0.000001', 'bitcoin')).toBe(true);
    expect(isDust('0.00001', 'bitcoin')).toBe(false);
    expect(isDust('0.000001', 'litecoin')).toBe(true);
    expect(isDust('0.000000000000000001', 'ethereum')).toBe(false);
  });

  it('computes Max as balance − fee and adds decimal totals without floats', () => {
    expect(maxAmount('0.345', '0.00001')).toBe('0.34499');
    expect(maxAmount('0.000005', '0.00001')).toBe('0');
    expect(addDecimals('0.001', '0.00001')).toBe('0.00101');
    expect(addDecimals('0.1', '0.2')).toBe('0.3');
    expect(feeToDecimal(0.00001)).toBe('0.00001');
    expect(feeToDecimal('0.00002')).toBe('0.00002');
  });
});

describe('sendModel — frozen intent', () => {
  it('freezes a detached copy of the reviewed values', () => {
    const input: SendIntentInput = {
      chain: 'btc',
      network: 'bitcoin',
      from: FROM,
      to: LONG_TO,
      amount: '0.001',
      feeLevel: 'medium',
      fee: '0.00001',
      total: '0.00101',
      symbol: 'BTC',
    };
    const intent = freezeIntent(input);
    expect(Object.isFrozen(intent)).toBe(true);
    expect(intent.to).toBe(LONG_TO);
    expect(intent.amount).toBe('0.001');
    expect(intent.amountBaseUnits).toBe('100000');

    input.to = 'bc1qmutated';
    input.amount = '9';
    input.fee = '1';
    expect(intent.to).toBe(LONG_TO);
    expect(intent.amount).toBe('0.001');
    expect(intent.fee).toBe('0.00001');
  });
});

describe('sendModel — asset chip states', () => {
  it('only chains with the positive broadcast fact are selectable, XMR included', () => {
    for (const chain of ['btc', 'evm', 'ltc', 'xmr'] as const) {
      expect(sendSelectable(sendChipFor(chain))).toBe(true);
      expect(sendChipState(sendChipFor(chain))).toBe('ready');
    }
    expect(sendChipFor('xmr').state).toBe('verified');
    expect(sendChipFor('xmr').summary).toBe('Verified');
  });

  it('maps failed and unverified facts to non-selectable states', () => {
    expect(sendChipState(trustFixtures.failed)).toBe('failed');
    expect(sendSelectable(trustFixtures.failed)).toBe(false);
    expect(sendChipState(trustFixtures.unverified)).toBe('unverified');
    expect(sendSelectable(trustFixtures.unverified)).toBe(false);
  });
});

describe('sendModel — approval binding', () => {
  it('accepts the engine summary only when recipient and amount match the frozen intent', () => {
    const intent = makeIntent();
    expect(approvalSummaryError(intent, makeRequest(intent))).toBe('');
    expect(
      approvalSummaryError(intent, makeRequest(intent, { summary: { to: intent.to, amount: intent.amount } })),
    ).toBe('');
    expect(
      approvalSummaryError(intent, makeRequest(intent, { summary: { to: 'bc1qattacker', amount: '100000' } })),
    ).toBe(MISMATCH_TEXT);
    expect(
      approvalSummaryError(intent, makeRequest(intent, { summary: { to: intent.to, amount: '999999' } })),
    ).toBe(MISMATCH_TEXT);
    expect(
      approvalSummaryError(intent, makeRequest(intent, { summary: { network: 'litecoin', to: intent.to, amount: '100000' } })),
    ).toBe(MISMATCH_TEXT);
  });

  it('classifies engine -32003 approval_timeout rejections', () => {
    expect(isApprovalTimeout({ code: -32003 })).toBe(true);
    expect(isApprovalTimeout({ data: { type: 'approval_timeout', reason: 'timeout' } })).toBe(true);
    expect(isApprovalTimeout(new Error('Approval request timed out'))).toBe(true);
    expect(isApprovalTimeout(new Error('broadcast failed'))).toBe(false);
    expect(isApprovalTimeout(null)).toBe(false);
  });

  it('builds copyable error details with the frozen intent fields', () => {
    const intent = makeIntent();
    const details = errorDetailsText(new Error('broadcast failed'), intent);
    expect(details).toContain('broadcast failed');
    expect(details).toContain(LONG_TO);
    expect(details).toContain('0.001 BTC');
  });

  it('sample approval request carries the frozen amount in engine summary form', () => {
    const intent = makeIntent();
    const request = sampleApprovalRequest(intent, 1_700_000_000_000);
    expect(request.method).toBe(SEND_APPROVAL_METHOD);
    expect(request.summary.to).toBe(intent.to);
    expect(request.summary.amount).toBe(intent.amountBaseUnits);
    expect(request.created_at).toBe(1_700_000_000);
  });

  it('findApprovalForIntent returns null when every matching send request has a missing or invalid digest', () => {
    const intent = makeIntent();
    const digestless = { ...makeRequest(intent), digest: undefined as unknown as string };
    const empty = makeRequest(intent, { id: 'approval-empty', digest: '' });
    const short = makeRequest(intent, { id: 'approval-short', digest: 'abcdef' });
    expect(findApprovalForIntent([digestless], intent)).toBeNull();
    expect(findApprovalForIntent([empty], intent)).toBeNull();
    expect(findApprovalForIntent([short], intent)).toBeNull();
  });

  it('findApprovalForIntent picks the valid request when a digest-less and a valid one both exist', () => {
    const intent = makeIntent();
    const digestless = {
      ...makeRequest(intent, { id: 'approval-no-digest' }),
      digest: undefined as unknown as string,
    };
    const valid = makeRequest(intent, { id: 'approval-valid', digest: DIGEST });
    expect(findApprovalForIntent([digestless, valid], intent)?.id).toBe('approval-valid');

    // A digest-less request whose summary matches must not beat a valid request whose summary differs.
    const validMismatch = makeRequest(intent, {
      id: 'approval-valid-mismatch',
      digest: DIGEST.toUpperCase(),
      summary: { network: 'bitcoin', to: intent.to, amount: '999999' },
    });
    expect(findApprovalForIntent([digestless, validMismatch], intent)?.id).toBe(
      'approval-valid-mismatch',
    );
  });
});

describe('approvalBridge — polling and explicit responses', () => {
  it('is a no-op without a Tauri runtime', async () => {
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    expect(hasTauri()).toBe(false);
    const bridge = createApprovalBridge();
    bridge.start();
    await Promise.resolve();
    expect(invokeMock).not.toHaveBeenCalled();
    expect(await bridge.respond('approval-1', true)).toBe(false);
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it('polls approval_list every 1000ms, exposes pending, and never responds by itself', async () => {
    vi.useFakeTimers();
    const intent = makeIntent();
    const request = makeRequest(intent);
    invokeMock.mockImplementation(async (command: string) =>
      command === 'approval_list' ? [request] : true,
    );
    const bridge = createApprovalBridge();
    bridge.start();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(invokeMock).toHaveBeenCalledWith('approval_list');
    expect(bridge.pending).toHaveLength(1);
    expect(bridge.matchingSendRequest()?.id).toBe('approval-1');
    expect(bridge.matchingSendRequest('vault.other')).toBeNull();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    const listCalls = invokeMock.mock.calls.filter((call) => call[0] === 'approval_list');
    expect(listCalls.length).toBeGreaterThanOrEqual(2);
    // Nothing was approved or rejected while polling.
    expect(invokeMock.mock.calls.some((call) => call[0] === 'approval_respond')).toBe(false);

    bridge.stop();
    const total = invokeMock.mock.calls.length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(invokeMock.mock.calls.length).toBe(total);
  });

  it('respond forwards the explicit approved flag and drops the request', async () => {
    vi.useFakeTimers();
    const intent = makeIntent();
    const request = makeRequest(intent);
    invokeMock.mockImplementation(async (command: string) =>
      command === 'approval_list' ? [request] : true,
    );
    const bridge = createApprovalBridge();
    bridge.start();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(bridge.pending).toHaveLength(1);

    await bridge.respond('approval-1', true);
    expect(invokeMock).toHaveBeenCalledWith('approval_respond', {
      id: 'approval-1',
      approved: true,
      expected_digest: DIGEST,
    });
    expect(bridge.pending).toHaveLength(0);
    bridge.stop();
  });

  it('respond(false) denies rather than approves', async () => {
    invokeMock.mockResolvedValue(true);
    await approvalBridge.respond('approval-9', false);
    expect(invokeMock).toHaveBeenCalledWith('approval_respond', {
      id: 'approval-9',
      approved: false,
    });
  });
});

describe('ConfirmWindow — content and digest binding', () => {
  it('renders the frozen recipient, amount, fee, total, chain, shortened digest and hold progressbar', async () => {
    const intent = makeIntent();
    const request = makeRequest(intent);
    const { getByTestId, getByLabelText, getByRole } = render(ConfirmWindow, {
      props: { intent, request },
    });
    await tick();

    expect(getByTestId('confirm-window')).toHaveAttribute('data-chain', 'btc');
    expect(getByTestId('confirm-chain').textContent).toBe('BTC');
    expect(getByTestId('confirm-recipient').textContent).toBe(LONG_TO);
    expect(getByTestId('confirm-amount').textContent).toBe('0.001');
    expect(getByTestId('confirm-fee').textContent).toContain('0.00001');
    expect(getByTestId('confirm-total').textContent).toContain('0.00101');
    expect(getByTestId('confirm-digest').textContent).toBe(digestShort(DIGEST));
    expect(getByTestId('confirm-digest')).toHaveAttribute('title', DIGEST);
    expect(getByTestId('confirm-countdown').textContent).toBe('Expires in 120s');
    expect(getByLabelText('BTC send: Verified, show evidence')).toBeInTheDocument();
    expect(getByRole('progressbar', { name: 'Hold to confirm' })).toBeInTheDocument();
  });

  it('is completely still: document.getAnimations() is empty and no transition/animation styles exist', async () => {
    const intent = makeIntent();
    const request = makeRequest(intent);
    const { getByTestId } = render(ConfirmWindow, { props: { intent, request } });
    await tick();

    const animations =
      typeof document.getAnimations === 'function' ? document.getAnimations().length : 0;
    expect(animations).toBe(0);

    const panel = getByTestId('confirm-window');
    const elements = [panel, ...panel.querySelectorAll<HTMLElement>('*')];
    for (const element of elements) {
      expect(element.getAttribute('class') ?? '').not.toMatch(/transition|animat/i);
      expect(element.style.transition ?? '').toBe('');
      expect(element.style.animation ?? '').toBe('');
    }
    expect(confirmSource).not.toMatch(/transition\s*:|animation\s*:|@keyframes|transition:|animate:/);
  });
});

describe('ConfirmWindow — digest required', () => {
  const invalidDigests: [string, unknown][] = [
    ['missing', undefined],
    ['empty', ''],
    ['63-hex', 'a'.repeat(63)],
    ['non-hex', 'g'.repeat(64)],
  ];

  it.each(invalidDigests)(
    'refuses to bind or sign with a %s digest and shows an inline alert',
    async (_label, digest) => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-12-28T12:00:00Z'));
      const onsign = vi.fn();
      const onreject = vi.fn();
      const intent = makeIntent();
      const request = {
        ...makeRequest(intent, { created_at: Math.floor(Date.now() / 1000) }),
        digest: digest as string,
      };
      const { getByRole, getByTestId } = render(ConfirmWindow, {
        props: { intent, request, onsign, onreject },
      });
      await tick();

      expect(getByTestId('confirm-digest-error').textContent).toBe(MISSING_DIGEST_TEXT);
      expect(getByTestId('confirm-digest-error')).toHaveAttribute('role', 'alert');
      expect(getByTestId('confirm-digest').textContent).toBe('—');
      expect(getByTestId('confirm-digest')).not.toHaveAttribute('title');
      const sign = getByRole('button', { name: /Sign/ });
      expect(sign).toBeDisabled();
      await holdFor(sign);
      expect(onsign).not.toHaveBeenCalled();

      await fireEvent.click(getByRole('button', { name: 'Reject' }));
      expect(onreject).toHaveBeenCalledTimes(1);
      expect(onsign).not.toHaveBeenCalled();
    },
  );

  it('accepts a valid 64-hex digest and requires a full hold to sign', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-28T12:00:00Z'));
    const onsign = vi.fn();
    const intent = makeIntent();
    const request = makeRequest(intent, {
      digest: DIGEST.toUpperCase(),
      created_at: Math.floor(Date.now() / 1000),
    });
    const { getByRole, getByTestId, queryByTestId } = render(ConfirmWindow, {
      props: { intent, request, onsign },
    });
    await tick();

    expect(queryByTestId('confirm-digest-error')).toBeNull();
    expect(getByTestId('confirm-digest').textContent).toBe(digestShort(DIGEST.toUpperCase()));
    const sign = getByRole('button', { name: /Sign/ });
    expect(sign).not.toBeDisabled();
    await fireEvent.click(sign);
    expect(onsign).not.toHaveBeenCalled();
    await fireEvent.pointerDown(sign);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(onsign).toHaveBeenCalledTimes(1);
  });
});

describe('ConfirmWindow — countdown and expiry', () => {
  it('ticks Expires in 120s → 54s once per second and shows the expired copy at 0', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-28T12:00:00Z'));
    const intent = makeIntent();
    const request = makeRequest(intent, { created_at: Math.floor(Date.now() / 1000) });
    const { getByTestId, getByRole, queryByTestId } = render(ConfirmWindow, {
      props: { intent, request },
    });
    await tick();
    expect(getByTestId('confirm-countdown').textContent).toBe('Expires in 120s');

    await act(async () => {
      await vi.advanceTimersByTimeAsync(66_000);
    });
    expect(getByTestId('confirm-countdown').textContent).toBe('Expires in 54s');
    expect(getByRole('button', { name: /Sign/ })).not.toBeDisabled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(54_000);
    });
    expect(queryByTestId('confirm-countdown')).toBeNull();
    expect(getByTestId('confirm-expired').textContent).toBe(EXPIRED_TEXT);
    expect(getByRole('button', { name: /Sign/ })).toBeDisabled();
  });

  it('never signs on its own when the countdown expires', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-28T12:00:00Z'));
    const onsign = vi.fn();
    const intent = makeIntent();
    const request = makeRequest(intent, { created_at: Math.floor(Date.now() / 1000) });
    render(ConfirmWindow, { props: { intent, request, onsign } });
    await tick();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(120_000);
    });
    expect(onsign).not.toHaveBeenCalled();
  });
});

describe('ConfirmWindow — focus and keyboard', () => {
  it('starts with focus on Reject and Tab order reaches Sign, but a plain click or Enter does not sign', async () => {
    const onsign = vi.fn();
    const onreject = vi.fn();
    const intent = makeIntent();
    const request = makeRequest(intent);
    const { getByRole } = render(ConfirmWindow, {
      props: { intent, request, onsign, onreject },
    });
    await tick();

    const reject = getByRole('button', { name: 'Reject' });
    const sign = getByRole('button', { name: /Sign/ });
    expect(document.activeElement).toBe(reject);
    // Reject is first in DOM order, Sign is the very next focusable element (Tab lands on Sign).
    expect(reject.nextElementSibling).toBe(sign);
    expect(getByRole('progressbar', { name: 'Hold to confirm' })).toBeInTheDocument();

    sign.focus();
    expect(document.activeElement).toBe(sign);
    await fireEvent.click(sign);
    await fireEvent.keyDown(sign, { key: 'Enter' });
    await fireEvent.keyUp(sign, { key: 'Enter' });
    expect(onsign).not.toHaveBeenCalled();
    expect(onreject).not.toHaveBeenCalled();
  });

  it('signs after pointerdown is held for 1000ms', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-28T12:00:00Z'));
    const onsign = vi.fn();
    const intent = makeIntent();
    const request = makeRequest(intent, { created_at: Math.floor(Date.now() / 1000) });
    const { getByRole } = render(ConfirmWindow, {
      props: { intent, request, onsign },
    });
    await tick();

    const sign = getByRole('button', { name: /Sign/ });
    await fireEvent.pointerDown(sign);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(999);
    });
    expect(onsign).not.toHaveBeenCalled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    await fireEvent.pointerUp(sign);
    expect(onsign).toHaveBeenCalledTimes(1);
  });

  it('cancels a hold on pointerup or pointerleave before 1000ms', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-28T12:00:00Z'));
    const onsign = vi.fn();
    const intent = makeIntent();
    const request = makeRequest(intent, { created_at: Math.floor(Date.now() / 1000) });
    const { getByRole } = render(ConfirmWindow, {
      props: { intent, request, onsign },
    });
    await tick();

    const sign = getByRole('button', { name: /Sign/ });
    await fireEvent.pointerDown(sign);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(500);
    });
    await fireEvent.pointerUp(sign);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(onsign).not.toHaveBeenCalled();

    await fireEvent.pointerDown(sign);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(500);
    });
    await fireEvent.pointerLeave(sign);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(onsign).not.toHaveBeenCalled();
  });

  it('signs when Space is held on Sign for 1000ms and cancels on keyup', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-28T12:00:00Z'));
    const onsign = vi.fn();
    const intent = makeIntent();
    const request = makeRequest(intent, { created_at: Math.floor(Date.now() / 1000) });
    const { getByRole } = render(ConfirmWindow, {
      props: { intent, request, onsign },
    });
    await tick();

    const sign = getByRole('button', { name: /Sign/ });
    await fireEvent.keyDown(sign, { key: ' ', code: 'Space' });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(500);
    });
    await fireEvent.keyUp(sign, { key: ' ', code: 'Space' });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(onsign).not.toHaveBeenCalled();

    await fireEvent.keyDown(sign, { key: ' ', code: 'Space' });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(onsign).toHaveBeenCalledTimes(1);
  });

  it('Esc rejects and never calls Sign', async () => {
    const onsign = vi.fn();
    const onreject = vi.fn();
    const intent = makeIntent();
    const request = makeRequest(intent);
    render(ConfirmWindow, { props: { intent, request, onsign, onreject } });
    await tick();

    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(onreject).toHaveBeenCalledTimes(1);
    expect(onsign).not.toHaveBeenCalled();
  });
});

describe('ConfirmWindow — cross-check and busy states', () => {
  it('refuses to sign when the engine summary recipient differs from the frozen intent', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-28T12:00:00Z'));
    const onsign = vi.fn();
    const intent = makeIntent();
    const request = makeRequest(intent, {
      created_at: Math.floor(Date.now() / 1000),
      summary: { network: 'bitcoin', to: 'bc1qattackeraddress', amount: intent.amountBaseUnits },
    });
    const { getByTestId, getByRole } = render(ConfirmWindow, {
      props: { intent, request, onsign },
    });
    await tick();

    expect(getByTestId('confirm-mismatch').textContent).toBe(MISMATCH_TEXT);
    const sign = getByRole('button', { name: /Sign/ });
    expect(sign).toBeDisabled();
    await holdFor(sign);
    expect(onsign).not.toHaveBeenCalled();
    // The window still shows the frozen address the user reviewed, never the request's.
    expect(getByTestId('confirm-recipient').textContent).toBe(LONG_TO);
  });

  it('refuses to sign when the engine summary amount differs from the frozen intent', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-28T12:00:00Z'));
    const onsign = vi.fn();
    const intent = makeIntent();
    const request = makeRequest(intent, {
      created_at: Math.floor(Date.now() / 1000),
      summary: { network: 'bitcoin', to: intent.to, amount: '999999' },
    });
    const { getByTestId, getByRole } = render(ConfirmWindow, {
      props: { intent, request, onsign },
    });
    await tick();
    expect(getByTestId('confirm-mismatch')).toBeInTheDocument();
    const sign = getByRole('button', { name: /Sign/ });
    expect(sign).toBeDisabled();
    await holdFor(sign);
    expect(onsign).not.toHaveBeenCalled();
  });

  it('disables Sign while a response is in flight (busy)', async () => {
    const intent = makeIntent();
    const request = makeRequest(intent);
    const { getByTestId, getByRole } = render(ConfirmWindow, {
      props: { intent, request, busy: true },
    });
    await tick();
    expect(getByRole('button', { name: /Sign/ })).toBeDisabled();
    expect(getByTestId('confirm-reject')).toBeDisabled();
  });

  it('accepts the engine summary when amount matches the frozen display amount', async () => {
    const intent = makeIntent();
    const request = makeRequest(intent, {
      summary: { network: 'bitcoin', to: intent.to, amount: '0.001' },
    });
    const { queryByTestId, getByRole } = render(ConfirmWindow, {
      props: { intent, request },
    });
    await tick();
    expect(queryByTestId('confirm-mismatch')).toBeNull();
    expect(getByRole('button', { name: /Sign/ })).not.toBeDisabled();
  });
});
