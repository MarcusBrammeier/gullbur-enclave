import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup } from '@testing-library/svelte';
import { createRawSnippet, tick } from 'svelte';

import CapabilityMatrix from './CapabilityMatrix.svelte';
import {
  MATRIX,
  MATRIX_UNAVAILABLE_TEXT,
  cellFact,
  cellFor,
  matrixFacts,
  parityCheck,
  type CellPair,
  type MatrixFile,
} from './matrix';
import { viewport } from '../shell/viewport.svelte';
import { inspector, openEvidence } from '../shell/inspector.svelte';
import { vault } from '../vault.svelte';
import Layout from '../../routes/+layout.svelte';

beforeEach(() => {
  viewport.width = 1440;
  inspector.open = false;
  inspector.fact = null;
});

afterEach(() => {
  cleanup();
  viewport.width = 1440;
  inspector.open = false;
  inspector.fact = null;
});

function renderedPairs(root: ParentNode): CellPair[] {
  return [...root.querySelectorAll<HTMLElement>('[data-chain][data-capability]')].map((el) => ({
    chain: el.dataset.chain ?? '',
    capability: el.dataset.capability ?? '',
  }));
}

function childSnippet(marker: string) {
  return createRawSnippet(() => ({
    render: () => `<p data-testid="${marker}">${marker}</p>`,
  }));
}

describe('CapabilityMatrix header and unavailable state', () => {
  it('carries build version and produced date in the header', () => {
    const { getByTestId } = render(CapabilityMatrix, { props: { matrix: MATRIX } });
    const header = getByTestId('matrix-header');
    expect(header.textContent?.trim()).toBe(
      `Generated from build ${MATRIX.build_version} — ${MATRIX.produced_at.slice(0, 10)}`,
    );
    expect(header.textContent).toContain('1.0.0-beta.1');
    expect(header.textContent).toContain('2026-12-28');
  });

  it('renders the exact missing-data sentence and no chips when matrix is null', () => {
    const { container, queryByTestId } = render(CapabilityMatrix, {
      props: { matrix: null },
    });
    expect(container.textContent?.trim()).toBe(MATRIX_UNAVAILABLE_TEXT);
    expect(container.textContent?.trim()).toBe(
      'Capability data missing from this build. Treat everything as unverified.',
    );
    expect(container.querySelectorAll('.trust-chip')).toHaveLength(0);
    expect(queryByTestId('matrix-header')).toBeNull();
    expect(queryByTestId('matrix-table')).toBeNull();
  });
});

describe('CapabilityMatrix wide layout', () => {
  it('renders a chain-by-capability table with capability header labels', () => {
    const { getByTestId } = render(CapabilityMatrix, { props: { matrix: MATRIX } });
    const table = getByTestId('matrix-table');
    expect(table).toBeInTheDocument();

    const headers = [...table.querySelectorAll('thead th')].map((th) => th.textContent?.trim());
    expect(headers).toEqual([
      'Chain',
      'Account creation',
      'Address validation',
      'Balance',
      'Broadcast',
      'Fee estimation',
      'Signing',
    ]);

    const rows = [...table.querySelectorAll('tbody tr')];
    expect(rows).toHaveLength(MATRIX.chains.length);
    expect(rows.map((row) => row.querySelector('th')?.textContent?.trim())).toEqual([
      'BTC',
      'EVM',
      'LTC',
      'XMR',
    ]);
  });

  it('parity: every rendered cell maps 1:1 to an entry in matrix.json', () => {
    const { container } = render(CapabilityMatrix, { props: { matrix: MATRIX } });
    const pairs = renderedPairs(container);
    expect(pairs).toHaveLength(MATRIX.cells.length);
    expect(pairs).toHaveLength(24);
    expect(parityCheck(MATRIX, pairs)).toEqual({
      missingInFile: [],
      extraInFile: [],
      duplicates: [],
    });
    expect(pairs).toEqual(
      matrixFacts(MATRIX).map(({ chain, capability }) => ({ chain, capability })),
    );
  });

  it('renders one TrustChip per cell with all 24 supported cells Verified, including xmr broadcast', () => {
    const { container } = render(CapabilityMatrix, { props: { matrix: MATRIX } });
    const cells = [...container.querySelectorAll<HTMLElement>('[data-chain][data-capability]')];
    expect(cells).toHaveLength(24);
    for (const cell of cells) {
      const chip = cell.querySelector('.trust-chip');
      expect(chip, `${cell.dataset.chain}:${cell.dataset.capability}`).not.toBeNull();
      expect(chip?.querySelector('button')).not.toBeNull();
    }

    const btcSigning = container.querySelector(
      '[data-chain="btc"][data-capability="signing"] .trust-chip',
    );
    expect(btcSigning?.getAttribute('data-state')).toBe('verified');
    expect(btcSigning?.textContent?.trim()).toBe('Verified');

    const xmrBroadcast = container.querySelector(
      '[data-chain="xmr"][data-capability="broadcast"] .trust-chip',
    );
    expect(xmrBroadcast?.getAttribute('data-state')).toBe('verified');
    expect(xmrBroadcast?.textContent?.trim()).toBe('Verified');
  });

  it('renders Unverified, never empty, for a cell with no entry in the file', () => {
    const incomplete: MatrixFile = {
      ...MATRIX,
      cells: MATRIX.cells.filter(
        (cell) => !(cell.chain === 'ltc' && cell.capability === 'balance'),
      ),
    };
    const { container } = render(CapabilityMatrix, { props: { matrix: incomplete } });

    const cell = container.querySelector<HTMLElement>(
      '[data-chain="ltc"][data-capability="balance"]',
    );
    expect(cell).not.toBeNull();
    const chip = cell!.querySelector('.trust-chip');
    expect(chip?.getAttribute('data-state')).toBe('unverified');
    expect(chip?.textContent?.trim()).toBe('Not verified');
    expect(cell!.textContent?.trim()).not.toBe('');

    // The parity gate flags the rendered cell that has no matching file entry.
    const result = parityCheck(incomplete, renderedPairs(container));
    expect(result.missingInFile).toEqual(['ltc:balance']);
  });

  it('names each chip after its matrix fact in the accessibility label', () => {
    const { container } = render(CapabilityMatrix, { props: { matrix: MATRIX } });
    const chip = container.querySelector(
      '[data-chain="evm"][data-capability="signing"] .trust-chip',
    );
    expect(chip?.getAttribute('data-context')).toBe('capability');
    expect(chip?.querySelector('button')?.getAttribute('aria-label')).toBe(
      'EVM Signing: Verified, show evidence',
    );
  });

  it('fails parity when an extra rendered cell has no entry in the file', () => {
    const pairs = [
      ...matrixFacts(MATRIX).map(({ chain, capability }) => ({ chain, capability })),
      { chain: 'btc', capability: 'quantum_teleport' },
    ];
    const result = parityCheck(MATRIX, pairs);
    expect(result.missingInFile.length).toBeGreaterThan(0);
    expect(result.missingInFile).toContain('btc:quantum_teleport');
  });
});

describe('CapabilityMatrix phone layout', () => {
  it('renders four per-chain cards and no table at 390px', () => {
    viewport.width = 390;
    const { container, getByTestId, getAllByTestId, queryByTestId } = render(CapabilityMatrix, {
      props: { matrix: MATRIX },
    });

    expect(queryByTestId('matrix-table')).toBeNull();
    expect(container.querySelector('table')).toBeNull();
    expect(getByTestId('chain-cards')).toBeInTheDocument();

    const cards = getAllByTestId('chain-card');
    expect(cards).toHaveLength(MATRIX.chains.length);
    expect(cards).toHaveLength(4);
    expect(cards.map((card) => card.getAttribute('data-chain'))).toEqual([
      'btc',
      'evm',
      'ltc',
      'xmr',
    ]);
    for (const card of cards) {
      expect(card.querySelectorAll('[data-chain][data-capability]')).toHaveLength(
        MATRIX.capabilities.length,
      );
    }

    const pairs = renderedPairs(container);
    expect(pairs).toHaveLength(24);
    expect(parityCheck(MATRIX, pairs)).toEqual({
      missingInFile: [],
      extraInFile: [],
      duplicates: [],
    });
  });
});

describe('CapabilityMatrix evidence and keyboard', () => {
  it('clicking a chip opens the shared inspector state with that cell fact', async () => {
    const { container } = render(CapabilityMatrix, { props: { matrix: MATRIX } });
    const button = container.querySelector<HTMLButtonElement>(
      '[data-chain="btc"][data-capability="signing"] button',
    );
    expect(button).not.toBeNull();
    await fireEvent.click(button!);

    expect(inspector.open).toBe(true);
    expect(inspector.fact?.id).toBe('btc:signing');
    expect(inspector.fact?.label).toBe('BTC Signing');
    expect(inspector.fact?.state).toBe('verified');
  });

  it('the shell inspector opens with the fact a matrix chip selected', async () => {
    // The layout guard boots from the real vault store; mark the session ready
    // so the shell renders without a Tauri runtime.
    const previous = {
      connected: vault.connected,
      initialized: vault.initialized,
      authStatus: vault.authStatus,
    };
    vault.connected = true;
    vault.initialized = true;
    vault.authStatus = 'password_unlocked';
    try {
      const { container } = render(CapabilityMatrix, { props: { matrix: MATRIX } });
      const button = container.querySelector<HTMLButtonElement>(
        '[data-chain="xmr"][data-capability="broadcast"] button',
      );
      await fireEvent.click(button!);

      const layout = render(Layout, { props: { children: childSnippet('probe') } });
      const panel = layout.getByTestId('inspector-panel');
      expect(panel.querySelector('.panel-fact')?.textContent).toContain('XMR Broadcast');
      expect(panel.querySelector('[data-field="claim"]')?.textContent).toContain('Verified');

      // The layout stays bound to the shared state, so a later open updates the panel.
      const nextFact = cellFact('btc', 'signing', cellFor(MATRIX, 'btc', 'signing'));
      openEvidence(nextFact);
      await tick();
      const updated = layout.getByTestId('inspector-panel');
      expect(updated.querySelector('.panel-fact')?.textContent).toContain('BTC Signing');
      expect(updated.querySelector('[data-field="claim"]')?.textContent).toContain('Verified');
    } finally {
      vault.connected = previous.connected;
      vault.initialized = previous.initialized;
      vault.authStatus = previous.authStatus;
    }
  });

  it('arrow keys move focus between cells and Enter opens evidence', async () => {
    const { container } = render(CapabilityMatrix, { props: { matrix: MATRIX } });
    const start = container.querySelector<HTMLButtonElement>(
      '[data-chain="btc"][data-capability="account_creation"] button',
    )!;
    start.focus();
    expect(document.activeElement).toBe(start);

    await fireEvent.keyDown(start, { key: 'ArrowRight' });
    const right = container.querySelector<HTMLButtonElement>(
      '[data-chain="btc"][data-capability="address_validation"] button',
    );
    expect(document.activeElement).toBe(right);

    await fireEvent.keyDown(right!, { key: 'ArrowDown' });
    const down = container.querySelector<HTMLButtonElement>(
      '[data-chain="evm"][data-capability="address_validation"] button',
    );
    expect(document.activeElement).toBe(down);

    await fireEvent.keyDown(down!, { key: 'Enter' });
    expect(inspector.open).toBe(true);
    expect(inspector.fact?.id).toBe('evm:address_validation');
  });

  it('arrow keys move focus in the phone card layout too', async () => {
    viewport.width = 390;
    const { container, getAllByTestId } = render(CapabilityMatrix, {
      props: { matrix: MATRIX },
    });
    expect(getAllByTestId('chain-card')).toHaveLength(4);
    const start = container.querySelector<HTMLButtonElement>(
      '[data-chain="btc"][data-capability="signing"] button',
    )!;
    start.focus();
    await fireEvent.keyDown(start, { key: 'ArrowDown' });
    const next = container.querySelector<HTMLButtonElement>(
      '[data-chain="evm"][data-capability="signing"] button',
    );
    expect(document.activeElement).toBe(next);
  });
});
