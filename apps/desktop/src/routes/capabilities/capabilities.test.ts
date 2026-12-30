import { describe, it, expect, afterEach } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';

import CapabilitiesPage from './+page.svelte';
import { MATRIX, parityCheck, type CellPair } from '$lib/capabilities/matrix';

afterEach(cleanup);

const AREA_HREFS: Record<string, string> = {
  security: '/settings#security',
  hardware: '/settings#hardware',
  plugins: '/settings#plugins',
  agent: '/settings#agent',
  'beta-gate': '/beta-gate',
  multisig: '/multisig',
  tokens: '/tokens',
  tools: '/tools',
};

describe('Capabilities route — trust spine', () => {
  it('renders the Capabilities page header and the CI capability matrix', () => {
    const { getByRole, getByTestId, container } = render(CapabilitiesPage);
    expect(getByRole('heading', { level: 1, name: 'Capabilities' })).toBeInTheDocument();
    expect(getByTestId('page-header')).toBeInTheDocument();
    expect(getByTestId('matrix-header').textContent).toContain(MATRIX.build_version);
    expect(container.querySelectorAll('[data-chain][data-capability]')).toHaveLength(
      MATRIX.cells.length,
    );

    const pairs: CellPair[] = [
      ...container.querySelectorAll<HTMLElement>('[data-chain][data-capability]'),
    ].map((el) => ({ chain: el.dataset.chain ?? '', capability: el.dataset.capability ?? '' }));
    expect(parityCheck(MATRIX, pairs)).toEqual({
      missingInFile: [],
      extraInFile: [],
      duplicates: [],
    });
  });

  it('shows build provenance and the trust legend', () => {
    const { getByTestId, getByText } = render(CapabilitiesPage);
    expect(getByTestId('capabilities-provenance')).toBeInTheDocument();
    expect(getByTestId('provenance-build').textContent).toBe(MATRIX.build_version);
    expect(getByTestId('provenance-commit').textContent).toBe(MATRIX.commit);
    expect(getByTestId('provenance-generated').textContent).toContain(MATRIX.produced_at);
    expect(getByTestId('provenance-cells').textContent).toContain(String(MATRIX.cells.length));
    expect(getByText(/never invents a verified state/i)).toBeInTheDocument();
  });

  it('renders the Areas grid with compact links into the new homes', () => {
    const { getByTestId, getByRole } = render(CapabilitiesPage);
    const areas = getByTestId('capabilities-areas');
    expect(areas).toBeInTheDocument();
    expect(getByRole('heading', { level: 2, name: 'Areas' })).toBeInTheDocument();

    for (const [id, href] of Object.entries(AREA_HREFS)) {
      const link = getByTestId(`area-link-${id}`);
      expect(link.tagName).toBe('A');
      expect(link.getAttribute('href')).toBe(href);
    }
    expect(areas.querySelectorAll('a.area-link')).toHaveLength(Object.keys(AREA_HREFS).length);
  });

  it('no longer mounts the ten-card pile on this page', () => {
    const { queryByTestId, queryByRole } = render(CapabilitiesPage);
    for (const removed of [
      'x402-card',
      'contract-call-card',
      'speedup-card',
      'multisig-card',
      'tokens-card',
      'beta-gate-card',
      'agent-access',
      'backup-card',
      'watch-only-card',
    ]) {
      expect(queryByTestId(removed), removed).toBeNull();
    }
    expect(queryByRole('button', { name: 'Open multisig workbench' })).toBeNull();
    expect(queryByRole('button', { name: 'Pay' })).toBeNull();
    expect(queryByRole('button', { name: 'Call contract' })).toBeNull();
    expect(queryByRole('button', { name: 'Speed up transaction' })).toBeNull();
  });

  it('matrix chips announce the specific matrix cell fact', () => {
    const { container } = render(CapabilitiesPage);
    const chip = container.querySelector(
      '[data-chain="btc"][data-capability="signing"] .trust-chip',
    );
    expect(chip?.getAttribute('data-context')).toBe('capability');
    expect(chip?.querySelector('button')?.getAttribute('aria-label')).toBe(
      'BTC Signing: Verified, show evidence',
    );
  });
});
