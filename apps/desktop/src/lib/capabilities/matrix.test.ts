import { describe, it, expect } from 'vitest';
import {
  MATRIX,
  capabilityLabel,
  cellFact,
  cellFor,
  chainLabel,
  loadMatrix,
  matrixFacts,
  parityCheck,
  type MatrixFile,
} from './matrix';

describe('capability and chain labels', () => {
  it('humanizes snake_case capability ids', () => {
    expect(capabilityLabel('account_creation')).toBe('Account creation');
    expect(capabilityLabel('address_validation')).toBe('Address validation');
    expect(capabilityLabel('fee_estimation')).toBe('Fee estimation');
    expect(capabilityLabel('balance')).toBe('Balance');
    expect(capabilityLabel('broadcast')).toBe('Broadcast');
    expect(capabilityLabel('signing')).toBe('Signing');
  });

  it('uppercases chain ids', () => {
    expect(chainLabel('btc')).toBe('BTC');
    expect(chainLabel('evm')).toBe('EVM');
    expect(chainLabel('ltc')).toBe('LTC');
    expect(chainLabel('xmr')).toBe('XMR');
  });
});

describe('cellFact', () => {
  it('maps a supported cell to a verified fact carrying CI evidence', () => {
    const cell = cellFor(MATRIX, 'btc', 'signing');
    expect(cell).toBeDefined();
    expect(cell?.state).toBe('supported');

    const fact = cellFact('btc', 'signing', cell);
    expect(fact.id).toBe('btc:signing');
    expect(fact.label).toBe('BTC Signing');
    expect(fact.state).toBe('verified');
    if (fact.state !== 'verified') throw new Error('expected a verified fact');

    expect(fact.summary).toBe('Verified');
    expect(fact.evidence.source).toBe('engine');
    expect(fact.evidence.checked_at).toBe(Date.parse(cell!.produced_at));
    expect(fact.evidence.checked_at).toBeGreaterThan(0);
    expect(fact.evidence.raw).toMatchObject({
      chain: 'btc',
      capability: 'signing',
      test: cell!.source.test,
      commit: cell!.source.commit,
      build_version: cell!.build_version,
      produced_at: cell!.produced_at,
    });
    expect(fact.evidence.meaning).toContain(cell!.source.test);
    expect(fact.evidence.meaning).toContain(cell!.source.commit);
    expect(fact.evidence.action).toBe('Nothing to do.');
  });

  it('maps an unsupported cell to an unverified feature_absent fact', () => {
    const base = cellFor(MATRIX, 'xmr', 'broadcast');
    if (!base) throw new Error('missing xmr:broadcast cell');
    const cell = { ...base, state: 'unsupported' };

    const fact = cellFact('xmr', 'broadcast', cell);
    expect(fact.id).toBe('xmr:broadcast');
    expect(fact.label).toBe('XMR Broadcast');
    expect(fact.state).toBe('unverified');
    if (fact.state !== 'unverified') throw new Error('expected an unverified fact');
    expect(fact.reason).toBe('feature_absent');
    expect(fact.summary).toBe('Not verified');
  });

  it('maps the real xmr broadcast cell to a verified fact with the new evidence test', () => {
    const cell = cellFor(MATRIX, 'xmr', 'broadcast');
    expect(cell).toBeDefined();
    expect(cell?.state).toBe('supported');
    expect(cell?.source.test).toBe('xmr_broadcast_is_supported');

    const fact = cellFact('xmr', 'broadcast', cell);
    expect(fact.id).toBe('xmr:broadcast');
    expect(fact.label).toBe('XMR Broadcast');
    expect(fact.state).toBe('verified');
    if (fact.state !== 'verified') throw new Error('expected a verified fact');
    expect(fact.summary).toBe('Verified');
    expect(fact.evidence.raw.test).toBe('xmr_broadcast_is_supported');
  });

  it('maps a missing cell to an unverified not_checked fact, never empty', () => {
    const fact = cellFact('ltc', 'quantum_teleport', undefined);
    expect(fact.id).toBe('ltc:quantum_teleport');
    expect(fact.label).toBe('LTC Quantum teleport');
    expect(fact.label.length).toBeGreaterThan(0);
    expect(fact.state).toBe('unverified');
    if (fact.state !== 'unverified') throw new Error('expected an unverified fact');
    expect(fact.reason).toBe('not_checked');
    expect(fact.summary).toBe('Not verified');
  });
});

describe('matrixFacts', () => {
  it('produces exactly chains x capabilities entries in chain-then-column order', () => {
    const entries = matrixFacts(MATRIX);
    expect(entries).toHaveLength(MATRIX.chains.length * MATRIX.capabilities.length);
    expect(entries).toHaveLength(24);
    expect(entries.map((entry) => `${entry.chain}:${entry.capability}`)).toEqual(
      MATRIX.chains.flatMap((chain) =>
        MATRIX.capabilities.map((capability) => `${chain}:${capability}`),
      ),
    );
    expect(new Set(entries.map((entry) => entry.fact.id)).size).toBe(entries.length);
  });

  it('includes every matrix cell exactly once', () => {
    const entries = matrixFacts(MATRIX);
    const mapped = entries.filter((entry) => entry.cell !== undefined);
    expect(mapped).toHaveLength(MATRIX.cells.length);
    const counts = new Map<string, number>();
    for (const entry of mapped) {
      const key = `${entry.cell!.chain}:${entry.cell!.capability}`;
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    expect(counts.size).toBe(MATRIX.cells.length);
    expect([...counts.values()].every((count) => count === 1)).toBe(true);
  });

  it('fills a missing cell with the unverified not_checked fact', () => {
    const incomplete: MatrixFile = {
      ...MATRIX,
      cells: MATRIX.cells.filter(
        (cell) => !(cell.chain === 'btc' && cell.capability === 'balance'),
      ),
    };
    const entries = matrixFacts(incomplete);
    expect(entries).toHaveLength(24);
    const missing = entries.find(
      (entry) => entry.chain === 'btc' && entry.capability === 'balance',
    );
    expect(missing?.cell).toBeUndefined();
    expect(missing?.fact.state).toBe('unverified');
    if (missing?.fact.state === 'unverified') {
      expect(missing.fact.reason).toBe('not_checked');
      expect(missing.fact.summary).toBe('Not verified');
    }
  });
});

describe('parityCheck', () => {
  const rendered = () =>
    matrixFacts(MATRIX).map(({ chain, capability }) => ({ chain, capability }));

  it('is clean when rendered pairs match the file one-to-one', () => {
    const result = parityCheck(MATRIX, rendered());
    expect(result.missingInFile).toEqual([]);
    expect(result.extraInFile).toEqual([]);
    expect(result.duplicates).toEqual([]);
  });

  it('reports a rendered cell with no entry in the file', () => {
    const result = parityCheck(MATRIX, [
      ...rendered(),
      { chain: 'btc', capability: 'quantum_teleport' },
    ]);
    expect(result.missingInFile).toEqual(['btc:quantum_teleport']);
    expect(result.extraInFile).toEqual([]);
  });

  it('reports a file entry that was never rendered', () => {
    const pairs = rendered().filter(
      (pair) => !(pair.chain === 'evm' && pair.capability === 'broadcast'),
    );
    const result = parityCheck(MATRIX, pairs);
    expect(result.extraInFile).toEqual(['evm:broadcast']);
    expect(result.missingInFile).toEqual([]);
  });

  it('reports duplicate rendered cells', () => {
    const pairs = rendered();
    const result = parityCheck(MATRIX, [...pairs, { ...pairs[0] }]);
    expect(result.duplicates).toEqual(['btc:account_creation']);
  });
});

describe('loadMatrix', () => {
  it('accepts the CI file shape', () => {
    expect(loadMatrix(MATRIX)).toEqual(MATRIX);
    expect(MATRIX.schema).toBe(1);
    expect(MATRIX.cells).toHaveLength(24);
    expect(MATRIX.cells.filter((cell) => cell.state === 'unsupported')).toHaveLength(0);
    expect(MATRIX.cells.filter((cell) => cell.state === 'supported')).toHaveLength(24);
  });

  it('returns null when the file is absent or malformed', () => {
    expect(loadMatrix(undefined)).toBeNull();
    expect(loadMatrix(null)).toBeNull();
    expect(loadMatrix({})).toBeNull();
    expect(loadMatrix({ ...MATRIX, schema: 2 })).toBeNull();
    expect(loadMatrix({ ...MATRIX, chains: 'btc' })).toBeNull();
    expect(loadMatrix({ ...MATRIX, capabilities: [1, 2] })).toBeNull();
    expect(loadMatrix({ ...MATRIX, cells: 'none' })).toBeNull();
    expect(
      loadMatrix({
        ...MATRIX,
        cells: [{ ...MATRIX.cells[0], source: { test: 'only_test' } }],
      }),
    ).toBeNull();
  });
});
