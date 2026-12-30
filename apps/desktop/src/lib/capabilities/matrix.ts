import type { TrustEvidence, TrustFact, UnverifiedReason } from '../trust/types';
import rawMatrix from './matrix.json';

export interface MatrixCell {
  chain: string;
  capability: string;
  state: string;
  source: { test: string; commit: string };
  produced_at: string;
  build_version: string;
}

export interface MatrixFile {
  schema: number;
  build_version: string;
  commit: string;
  produced_at: string;
  chains: string[];
  capabilities: string[];
  cells: MatrixCell[];
}

export interface MatrixFactEntry {
  chain: string;
  capability: string;
  fact: TrustFact;
  cell: MatrixCell | undefined;
}

export interface CellPair {
  chain: string;
  capability: string;
}

export interface ParityResult {
  missingInFile: string[];
  extraInFile: string[];
  duplicates: string[];
}

export const MATRIX_UNAVAILABLE_TEXT =
  'Capability data missing from this build. Treat everything as unverified.';

/** snake_case capability id -> human label ("account_creation" -> "Account creation"). */
export function capabilityLabel(id: string): string {
  const words = id.split(/[_\s-]+/).filter(Boolean);
  if (words.length === 0) return id;
  const [first, ...rest] = words;
  return [
    first.charAt(0).toUpperCase() + first.slice(1).toLowerCase(),
    ...rest.map((word) => word.toLowerCase()),
  ].join(' ');
}

/** chain id -> display label ("btc" -> "BTC"). */
export function chainLabel(id: string): string {
  return id.toUpperCase();
}

export function cellFor(
  matrix: MatrixFile,
  chain: string,
  capability: string,
): MatrixCell | undefined {
  return matrix.cells.find((cell) => cell.chain === chain && cell.capability === capability);
}

/**
 * Map one matrix cell to the typed trust fact the chip renders. A supported cell
 * carries the CI test as evidence; an unsupported cell is feature_absent; a cell
 * with no entry in the file is not_checked. Never empty.
 */
export function cellFact(chain: string, capability: string, cell: MatrixCell | undefined): TrustFact {
  const id = `${chain}:${capability}`;
  const label = `${chainLabel(chain)} ${capabilityLabel(capability)}`;

  if (cell && cell.state === 'supported') {
    const parsed = Date.parse(cell.produced_at);
    const checkedAt = Number.isFinite(parsed) && parsed > 0 ? parsed : 1;
    const evidence: TrustEvidence = {
      source: 'engine',
      checked_at: checkedAt,
      raw: {
        chain,
        capability,
        test: cell.source.test,
        commit: cell.source.commit,
        build_version: cell.build_version,
        produced_at: cell.produced_at,
      },
      meaning: `The CI capability test ${cell.source.test} passed for ${chain}/${capability} at commit ${cell.source.commit}.`,
      action: 'Nothing to do.',
    };
    return { id, label, state: 'verified', summary: 'Verified', evidence } as TrustFact;
  }

  const reason: UnverifiedReason = cell ? 'feature_absent' : 'not_checked';
  return { id, label, state: 'unverified', reason, summary: 'Not verified' } as TrustFact;
}

/** Every chain x capability pair in chain-then-column order; missing cells included. */
export function matrixFacts(matrix: MatrixFile): MatrixFactEntry[] {
  const entries: MatrixFactEntry[] = [];
  for (const chain of matrix.chains) {
    for (const capability of matrix.capabilities) {
      const cell = cellFor(matrix, chain, capability);
      entries.push({ chain, capability, fact: cellFact(chain, capability, cell), cell });
    }
  }
  return entries;
}

/**
 * One-to-one comparison between rendered cells and the CI file. Any rendered pair
 * with no matching entry is reported in missingInFile; a file entry the screen did
 * not render is reported in extraInFile; repeated pairs are reported in duplicates.
 */
export function parityCheck(matrix: MatrixFile, rendered: CellPair[]): ParityResult {
  const fileCounts = new Map<string, number>();
  for (const cell of matrix.cells) {
    const key = `${cell.chain}:${cell.capability}`;
    fileCounts.set(key, (fileCounts.get(key) ?? 0) + 1);
  }
  const renderedCounts = new Map<string, number>();
  for (const pair of rendered) {
    const key = `${pair.chain}:${pair.capability}`;
    renderedCounts.set(key, (renderedCounts.get(key) ?? 0) + 1);
  }

  const missingInFile = [...renderedCounts.keys()].filter((key) => !fileCounts.has(key));
  const extraInFile = [...fileCounts.keys()].filter((key) => !renderedCounts.has(key));
  const duplicates = [
    ...new Set([
      ...[...renderedCounts.entries()].filter(([, count]) => count > 1).map(([key]) => key),
      ...[...fileCounts.entries()].filter(([, count]) => count > 1).map(([key]) => key),
    ]),
  ];

  return { missingInFile, extraInFile, duplicates };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function isCell(value: unknown): value is MatrixCell {
  if (!isRecord(value)) return false;
  const source = value.source;
  return (
    typeof value.chain === 'string' &&
    typeof value.capability === 'string' &&
    typeof value.state === 'string' &&
    typeof value.produced_at === 'string' &&
    typeof value.build_version === 'string' &&
    isRecord(source) &&
    typeof source.test === 'string' &&
    typeof source.commit === 'string'
  );
}

/** Validate the CI-generated file shape; null when absent or malformed. */
export function loadMatrix(raw?: unknown): MatrixFile | null {
  if (!isRecord(raw)) return null;
  if (raw.schema !== 1) return null;
  if (
    typeof raw.build_version !== 'string' ||
    typeof raw.commit !== 'string' ||
    typeof raw.produced_at !== 'string'
  ) {
    return null;
  }
  if (!isStringArray(raw.chains) || !isStringArray(raw.capabilities)) return null;
  if (!Array.isArray(raw.cells) || !raw.cells.every(isCell)) return null;
  return raw as unknown as MatrixFile;
}

const validated = loadMatrix(rawMatrix as unknown);
if (!validated) {
  throw new Error('src/lib/capabilities/matrix.json is missing or does not match schema 1');
}

/** The CI-generated capability matrix checked into this build. */
export const MATRIX: MatrixFile = validated;
