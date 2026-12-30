<script lang="ts">
  import TrustChip from '../trust/TrustChip.svelte';
  import { layoutModeForWidth } from '../shell/layout';
  import { viewport } from '../shell/viewport.svelte';
  import { openEvidence } from '../shell/inspector.svelte';
  import {
    MATRIX_UNAVAILABLE_TEXT,
    capabilityLabel,
    cellFact,
    cellFor,
    chainLabel,
    type MatrixFile,
  } from './matrix';

  let { matrix }: { matrix: MatrixFile | null } = $props();

  let isPhone = $derived(layoutModeForWidth(viewport.width) === 'phone');
  let generatedDate = $derived(matrix ? matrix.produced_at.slice(0, 10) : '');
  let rows = $derived(
    matrix
      ? matrix.chains.map((chain) => ({
          chain,
          label: chainLabel(chain),
          cells: matrix.capabilities.map((capability) => ({
            capability,
            label: capabilityLabel(capability),
            fact: cellFact(chain, capability, cellFor(matrix, chain, capability)),
          })),
        }))
      : [],
  );

  let gridEl: HTMLElement | undefined = $state();

  function factAt(chain: string, capability: string) {
    if (!matrix) return null;
    return cellFact(chain, capability, cellFor(matrix, chain, capability));
  }

  function onGridKeydown(event: KeyboardEvent) {
    if (!matrix) return;
    const target = event.target as HTMLElement | null;
    const cell = target?.closest?.('[data-chain][data-capability]') as HTMLElement | null;
    if (!cell) return;

    const chain = cell.dataset.chain ?? '';
    const capability = cell.dataset.capability ?? '';

    if (event.key === 'Enter' || event.key === ' ') {
      const fact = factAt(chain, capability);
      if (fact) {
        event.preventDefault();
        openEvidence(fact);
      }
      return;
    }

    const chainIndex = matrix.chains.indexOf(chain);
    const capabilityIndex = matrix.capabilities.indexOf(capability);
    if (chainIndex < 0 || capabilityIndex < 0) return;

    let nextChain = chainIndex;
    let nextCapability = capabilityIndex;
    switch (event.key) {
      case 'ArrowRight':
        nextCapability = Math.min(matrix.capabilities.length - 1, capabilityIndex + 1);
        break;
      case 'ArrowLeft':
        nextCapability = Math.max(0, capabilityIndex - 1);
        break;
      case 'ArrowDown':
        nextChain = Math.min(matrix.chains.length - 1, chainIndex + 1);
        break;
      case 'ArrowUp':
        nextChain = Math.max(0, chainIndex - 1);
        break;
      default:
        return;
    }

    event.preventDefault();
    const nextChainId = matrix.chains[nextChain];
    const nextCapabilityId = matrix.capabilities[nextCapability];
    const nextCell = gridEl?.querySelector(
      `[data-chain="${nextChainId}"][data-capability="${nextCapabilityId}"]`,
    );
    nextCell?.querySelector('button')?.focus();
  }
</script>

{#if !matrix}
  <p class="matrix-unavailable" data-testid="matrix-unavailable">{MATRIX_UNAVAILABLE_TEXT}</p>
{:else}
  <section class="matrix" data-testid="capability-matrix" aria-label="Capability matrix">
    <p class="generated" data-testid="matrix-header">
      Generated from build {matrix.build_version} — {generatedDate}
    </p>

    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <div
      class="grid-root"
      role="group"
      aria-label="Capability matrix cells"
      bind:this={gridEl}
      onkeydown={onGridKeydown}
    >
      {#if isPhone}
        <div class="chain-cards" data-testid="chain-cards">
          {#each rows as row (row.chain)}
            <section
              class="chain-card"
              data-testid="chain-card"
              data-chain={row.chain}
              aria-label={row.label}
            >
              <h2 class="chain-title">{row.label}</h2>
              <ul class="card-cells">
                {#each row.cells as cell (cell.capability)}
                  <li
                    class="cell card-cell"
                    data-testid="matrix-cell"
                    data-chain={row.chain}
                    data-capability={cell.capability}
                  >
                    <span class="cell-label">{cell.label}</span>
                    <TrustChip
                      fact={cell.fact}
                      chain={row.label}
                      context="capability"
                      onopen={openEvidence}
                    />
                  </li>
                {/each}
              </ul>
            </section>
          {/each}
        </div>
      {:else}
        <div class="table-shell">
          <table class="matrix-table" data-testid="matrix-table" aria-label="Capability matrix">
            <thead>
              <tr>
                <th scope="col" class="corner">Chain</th>
                {#each matrix.capabilities as capability (capability)}
                  <th scope="col" data-testid="matrix-column-header">{capabilityLabel(capability)}</th>
                {/each}
              </tr>
            </thead>
            <tbody>
              {#each rows as row (row.chain)}
                <tr data-testid="matrix-row" data-chain={row.chain}>
                  <th scope="row" class="row-label">{row.label}</th>
                  {#each row.cells as cell (cell.capability)}
                    <td
                      class="cell"
                      data-testid="matrix-cell"
                      data-chain={row.chain}
                      data-capability={cell.capability}
                    >
                      <TrustChip
                        fact={cell.fact}
                        chain={row.label}
                        context="capability"
                        onopen={openEvidence}
                      />
                    </td>
                  {/each}
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  </section>
{/if}

<style>
  .matrix {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .generated {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-normal);
  }
  .matrix-unavailable {
    margin: 0;
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-normal);
  }
  .grid-root {
    min-inline-size: 0;
  }
  .table-shell {
    overflow-x: auto;
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .matrix-table {
    inline-size: 100%;
    border-collapse: collapse;
  }
  .matrix-table th,
  .matrix-table td {
    padding: var(--g-space-8);
    text-align: left;
    vertical-align: middle;
    border-block-end: 1px solid var(--g-hairline);
  }
  .matrix-table tbody tr:last-child th,
  .matrix-table tbody tr:last-child td {
    border-block-end: 0;
  }
  .matrix-table thead th {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  .matrix-table thead th.corner {
    color: var(--g-text-tertiary);
  }
  .row-label {
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    white-space: nowrap;
  }
  .cell {
    white-space: nowrap;
  }
  .chain-cards {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .chain-card {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .chain-title {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-semibold);
  }
  .card-cells {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
  }
  .card-cell {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-12);
    min-block-size: 40px;
    padding-block: var(--g-space-8);
    border-block-start: 1px solid var(--g-hairline);
  }
  .card-cell:first-child {
    border-block-start: 0;
  }
  .cell-label {
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-normal);
  }
</style>
