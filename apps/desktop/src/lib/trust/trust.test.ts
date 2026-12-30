import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, fireEvent, cleanup } from '@testing-library/svelte';

import TrustChip from './TrustChip.svelte';
import EvidencePanel from './EvidencePanel.svelte';
import {
  CHECKED_AT,
  btcSendFailed,
  btcSendUnverified,
  btcSendVerified,
  trustFixtures,
  xmrSendReadOnly,
} from './fixtures';
import type { TrustFact } from './types';

afterEach(cleanup);

type StateKey = 'verified' | 'unverified' | 'failed' | 'read_only';
const STATE_KEYS: StateKey[] = ['verified', 'unverified', 'failed', 'read_only'];

describe('TrustChip', () => {
  it('is a button named "<chain> send: <state>, show evidence"', () => {
    const { getByRole } = render(TrustChip, {
      props: { fact: trustFixtures.verified, chain: 'BTC' },
    });
    const button = getByRole('button');
    expect(button.getAttribute('type')).toBe('button');
    expect(button.getAttribute('aria-label')).toBe('BTC send: Verified, show evidence');
  });

  it('names each state in its aria-label', () => {
    const expected: Record<StateKey, { chain: string; label: string }> = {
      verified: { chain: 'BTC', label: 'BTC send: Verified, show evidence' },
      unverified: { chain: 'BTC', label: 'BTC send: Not verified, show evidence' },
      failed: { chain: 'BTC', label: 'BTC send: Failed, show evidence' },
      read_only: { chain: 'XMR', label: 'XMR send: Receive only, show evidence' },
    };
    for (const key of STATE_KEYS) {
      const { getByRole, unmount } = render(TrustChip, {
        props: { fact: trustFixtures[key], chain: expected[key].chain },
      });
      expect(getByRole('button').getAttribute('aria-label')).toBe(expected[key].label);
      unmount();
    }
  });

  it('gives the four states four different grayscale shapes', () => {
    const shapes: Record<StateKey, string> = {
      verified: 'filled',
      unverified: 'bare',
      failed: 'inverted',
      read_only: 'outlined',
    };
    const seen = new Set<string>();
    for (const key of STATE_KEYS) {
      const { container, unmount } = render(TrustChip, {
        props: { fact: trustFixtures[key], chain: key === 'read_only' ? 'XMR' : 'BTC' },
      });
      const wrap = container.querySelector('.trust-chip');
      expect(wrap, key).not.toBeNull();
      expect(wrap?.getAttribute('data-state')).toBe(key);
      expect(wrap?.getAttribute('data-shape')).toBe(shapes[key]);
      const button = container.querySelector('button');
      expect(button?.className).toContain(`shape-${shapes[key]}`);
      seen.add(wrap?.getAttribute('data-shape') ?? '');
      unmount();
    }
    expect(seen.size).toBe(4);
  });

  it('names the chain broadcast context on Wallet rows', () => {
    const { getByRole, container } = render(TrustChip, {
      props: { fact: btcSendVerified, chain: 'BTC', context: 'broadcast' },
    });
    expect(getByRole('button').getAttribute('aria-label')).toBe(
      'BTC broadcast: Verified, show evidence',
    );
    expect(container.querySelector('.trust-chip')?.getAttribute('data-context')).toBe('broadcast');
  });

  it('names the matrix cell fact in the capability context', () => {
    const matrixFact: TrustFact = { ...btcSendVerified, label: 'BTC Signing' };
    const { getByRole, container } = render(TrustChip, {
      props: { fact: matrixFact, chain: 'BTC', context: 'capability' },
    });
    expect(getByRole('button').getAttribute('aria-label')).toBe(
      'BTC Signing: Verified, show evidence',
    );
    expect(container.querySelector('.trust-chip')?.getAttribute('data-context')).toBe('capability');
  });

  it('keeps the send context for Send and Receive chips and exposes the fact label as title', () => {
    const { getByRole, container } = render(TrustChip, {
      props: { fact: btcSendUnverified, chain: 'BTC', context: 'send' },
    });
    const button = getByRole('button');
    expect(button.getAttribute('aria-label')).toBe('BTC send: Not verified, show evidence');
    expect(button.getAttribute('title')).toBe('BTC send');
    expect(container.querySelector('.trust-chip')?.getAttribute('data-context')).toBe('send');
  });

  it('reports the fact back to the caller on click', async () => {
    const onopen = vi.fn();
    const { getByRole } = render(TrustChip, {
      props: { fact: btcSendFailed, chain: 'BTC', onopen },
    });
    await fireEvent.click(getByRole('button'));
    expect(onopen).toHaveBeenCalledTimes(1);
    expect(onopen.mock.calls[0][0]).toBe(btcSendFailed);
  });

  it('renders a 2px row bar for a failed fact in a row, and nowhere else', () => {
    const failedInRow = render(TrustChip, {
      props: { fact: btcSendFailed, chain: 'BTC', rowBar: true },
    });
    expect(failedInRow.container.querySelector('.bar')).not.toBeNull();
    expect(failedInRow.container.querySelector('.bar')?.getAttribute('aria-hidden')).toBe('true');
    failedInRow.unmount();

    const failedAlone = render(TrustChip, {
      props: { fact: btcSendFailed, chain: 'BTC' },
    });
    expect(failedAlone.container.querySelector('.bar')).toBeNull();
    failedAlone.unmount();

    const verifiedInRow = render(TrustChip, {
      props: { fact: btcSendVerified, chain: 'BTC', rowBar: true },
    });
    expect(verifiedInRow.container.querySelector('.bar')).toBeNull();
  });
});

describe('EvidencePanel', () => {
  const field = (container: HTMLElement, name: string): string | null =>
    container.querySelector(`[data-field="${name}"] dd`)?.textContent ?? null;

  it('renders claim, state, source, produced-at, build version, meaning and action for a verified fact', () => {
    const { container } = render(EvidencePanel, { props: { fact: btcSendVerified } });
    expect(field(container, 'claim')).toBe(btcSendVerified.summary);
    expect(field(container, 'state')).toBe('Verified');
    expect(field(container, 'source')).toBe('engine');
    expect(field(container, 'produced-at')).toBe(new Date(CHECKED_AT).toISOString());
    expect(field(container, 'produced-at')).toBe('2026-01-01T00:00:00.000Z');
    expect(field(container, 'build-version')).toBe('1.0.0-beta.1');
    expect(field(container, 'meaning')).toBe(btcSendVerified.evidence.meaning);
    expect(field(container, 'action')).toBe(btcSendVerified.evidence.action);

    const time = container.querySelector('[data-field="produced-at"] time');
    expect(time?.getAttribute('datetime')).toBe('2026-01-01T00:00:00.000Z');
  });

  it('lists the raw evidence verbatim, with build shown once in its own row', () => {
    const { container } = render(EvidencePanel, { props: { fact: btcSendVerified } });
    const raw = container.querySelector('[aria-label="Raw evidence"]');
    expect(raw).not.toBeNull();
    const text = raw?.textContent ?? '';
    expect(text).toContain('bc1qexample0displayed');
    expect(text).toContain("m/84'/0'/0'/0/0");
    expect(text).not.toContain('1.0.0-beta.1');
  });

  it('takes every sentence from the fact or its evidence, not from the component', () => {
    const custom: TrustFact = {
      ...btcSendVerified,
      summary: 'CLAIM-SENTINEL',
      evidence: {
        ...btcSendVerified.evidence,
        meaning: 'MEANING-SENTINEL',
        action: 'ACTION-SENTINEL',
      },
    };
    const { container } = render(EvidencePanel, { props: { fact: custom } });
    const text = container.textContent ?? '';
    expect(text).toContain('CLAIM-SENTINEL');
    expect(text).toContain('MEANING-SENTINEL');
    expect(text).toContain('ACTION-SENTINEL');
    expect(text).not.toContain(btcSendVerified.evidence.meaning);
  });

  it('shows a failed fact with its reason as the claim and its evidence attached', () => {
    const { container } = render(EvidencePanel, { props: { fact: btcSendFailed } });
    expect(field(container, 'claim')).toBe(btcSendFailed.reason);
    expect(field(container, 'state')).toBe('Failed');
    expect(field(container, 'source')).toBe('engine');
    expect(field(container, 'meaning')).toBe(btcSendFailed.evidence.meaning);
  });

  it('shows an unverified fact as Not verified with its reason and no evidence rows', () => {
    const { container } = render(EvidencePanel, { props: { fact: btcSendUnverified } });
    expect(field(container, 'claim')).toBe('Not verified');
    expect(field(container, 'state')).toBe('Not verified');
    expect(field(container, 'reason')).toBe('not_checked');
    expect(field(container, 'source')).toBeNull();
    expect(field(container, 'meaning')).toBeNull();
    expect(container.querySelector('[aria-label="Raw evidence"]')).toBeNull();
  });

  it('shows a read-only fact as Receive only with its scope statement', () => {
    const { container } = render(EvidencePanel, { props: { fact: xmrSendReadOnly } });
    expect(field(container, 'claim')).toBe(xmrSendReadOnly.why);
    expect(field(container, 'state')).toBe('Receive only');
    expect(field(container, 'source')).toBeNull();
    expect(container.querySelector('[aria-label="Raw evidence"]')).toBeNull();
  });

  it('renders a Close button only when a close handler is given', async () => {
    const onclose = vi.fn();
    const { container, queryByRole } = render(EvidencePanel, {
      props: { fact: btcSendVerified, onclose },
    });
    const close = queryByRole('button');
    expect(close).not.toBeNull();
    expect(close?.getAttribute('aria-label')).toBe('Close trust evidence');
    await fireEvent.click(close!);
    expect(onclose).toHaveBeenCalledTimes(1);
    expect(container.querySelector('[data-field="claim"]')).not.toBeNull();
    expect(container.querySelector('.evidence-panel')?.getAttribute('aria-live')).toBe('polite');
    cleanup();

    const { queryByRole: noClose } = render(EvidencePanel, { props: { fact: btcSendVerified } });
    expect(noClose('button')).toBeNull();
  });
});
