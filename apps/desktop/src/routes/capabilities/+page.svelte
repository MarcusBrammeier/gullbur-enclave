<script lang="ts">
  /**
   * Capabilities route — /capabilities (P2d).
   *
   * The trust spine: the CI capability matrix, its provenance and legend, and a
   * compact grid of links to the homes of the tools and settings that used to
   * be stacked on this page (Settings sections, /beta-gate, /multisig,
   * /tokens, /tools). The cards themselves stay in lib/ for those routes.
   */
  import CapabilityMatrix from '$lib/capabilities/CapabilityMatrix.svelte';
  import { MATRIX } from '$lib/capabilities/matrix';
  import Card from '$lib/ui/Card.svelte';
  import Icon from '$lib/ui/Icon.svelte';
  import type { IconName } from '$lib/ui';

  interface AreaLink {
    id: string;
    title: string;
    href: string;
    description: string;
    icon: IconName;
  }

  const AREAS: AreaLink[] = [
    {
      id: 'security',
      title: 'Security & backup',
      href: '/settings#security',
      description: 'Recovery-phrase reveal, backup verification and auto-lock.',
      icon: 'shield',
    },
    {
      id: 'hardware',
      title: 'Hardware (Ledger)',
      href: '/settings#hardware',
      description: 'Probe a Ledger device and import read-only EVM accounts.',
      icon: 'key',
    },
    {
      id: 'plugins',
      title: 'Plugins',
      href: '/settings#plugins',
      description: 'Inspect built-in and external chain plugins and toggle them.',
      icon: 'grid',
    },
    {
      id: 'agent',
      title: 'Agent access (MCP)',
      href: '/settings#agent',
      description: 'Grant or revoke the CLI agent capability file.',
      icon: 'terminal',
    },
    {
      id: 'beta-gate',
      title: 'Mainnet beta gate',
      href: '/beta-gate',
      description: 'Confirm the beta warning before mainnet is enabled.',
      icon: 'alertTriangle',
    },
    {
      id: 'multisig',
      title: 'Multisig',
      href: '/multisig',
      description: 'Build, sign and finalize Bitcoin P2WSH multisig spends.',
      icon: 'lock',
    },
    {
      id: 'tokens',
      title: 'Tokens',
      href: '/tokens',
      description: 'ERC-20 watch list, balances across accounts and Send links.',
      icon: 'wallet',
    },
    {
      id: 'tools',
      title: 'Developer tools',
      href: '/tools',
      description: 'x402 Pay, Contract Call (eth_call) and Raw RBF / Broadcast.',
      icon: 'bolt',
    },
  ];
</script>

<div class="capabilities-page" data-testid="capabilities-page">
  <header class="page-header" data-testid="page-header">
    <div>
      <h1>Capabilities</h1>
      <p class="lede">
        What each chain can do in this build, backed by CI capability tests. Click any cell to
        inspect its evidence.
      </p>
    </div>
  </header>

  <div data-testid="capabilities-provenance">
    <Card title="Provenance & trust" padding="sm">
      <dl class="provenance">
        <div class="prov-row">
          <dt>Build</dt>
          <dd data-testid="provenance-build">{MATRIX.build_version}</dd>
        </div>
        <div class="prov-row">
          <dt>Commit</dt>
          <dd class="mono" data-testid="provenance-commit">{MATRIX.commit}</dd>
        </div>
        <div class="prov-row">
          <dt>Generated</dt>
          <dd>
            <time datetime={MATRIX.produced_at} data-testid="provenance-generated">
              {MATRIX.produced_at}
            </time>
          </dd>
        </div>
        <div class="prov-row">
          <dt>Matrix cells</dt>
          <dd data-testid="provenance-cells">{MATRIX.cells.length} recorded capabilities</dd>
        </div>
      </dl>
      <p class="note">
        A <strong>Verified</strong> chip maps to a CI test recorded in
        <code>matrix.json</code>; anything absent reads <strong>Not verified</strong>. The UI never
        invents a verified state.
      </p>
    </Card>
  </div>

  <section class="matrix-section" aria-label="Capability matrix">
    <CapabilityMatrix matrix={MATRIX} />
  </section>

  <section class="areas" aria-labelledby="areas-title" data-testid="capabilities-areas">
    <div class="section-head">
      <h2 id="areas-title">Areas</h2>
      <p class="section-lede">
        Security, account setup, plugins, payments and developer tools now live in their own homes.
      </p>
    </div>

    <ul class="area-grid">
      {#each AREAS as area (area.id)}
        <li class="area-item">
          <a class="area-link" href={area.href} data-testid={`area-link-${area.id}`}>
            <span class="area-icon" aria-hidden="true">
              <Icon name={area.icon} size={16} />
            </span>
            <span class="area-copy">
              <span class="area-title">{area.title}</span>
              <span class="area-desc">{area.description}</span>
            </span>
            <span class="area-arrow" aria-hidden="true">
              <Icon name="chevronRight" size={14} />
            </span>
          </a>
        </li>
      {/each}
    </ul>
  </section>
</div>

<style>
  .capabilities-page {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-24);
  }
  .page-header {
    margin: 0;
  }
  h1 {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-heading-size);
    line-height: var(--g-type-heading-line);
    font-weight: var(--g-weight-semibold);
  }
  .lede {
    margin: var(--g-space-4) 0 0;
    max-inline-size: 640px;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .provenance {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: var(--g-space-12);
    margin: 0;
  }
  .prov-row {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  dt {
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  dd {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    overflow-wrap: anywhere;
    font-variant-numeric: tabular-nums;
  }
  .note {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .note code {
    font-family: var(--g-font-mono);
    color: var(--g-text-primary);
  }
  .matrix-section {
    min-inline-size: 0;
  }
  .areas {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .section-head {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  h2 {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
  }
  .section-lede {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .area-grid {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: var(--g-space-12);
  }
  .area-item {
    min-inline-size: 0;
  }
  .area-link {
    display: flex;
    align-items: flex-start;
    gap: var(--g-space-12);
    block-size: 100%;
    padding: var(--g-space-12);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    color: var(--g-text-primary);
    text-decoration: none;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      border-color var(--g-dur-fast) var(--g-ease-std);
  }
  .area-link:hover {
    background: var(--g-surface-hover);
  }
  .area-link:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .area-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    inline-size: 28px;
    block-size: 28px;
    flex: none;
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    color: var(--g-text-secondary);
  }
  .area-copy {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
    flex: 1 1 auto;
  }
  .area-title {
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  .area-desc {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .area-arrow {
    display: inline-flex;
    flex: none;
    color: var(--g-text-tertiary);
    margin-block-start: var(--g-space-4);
  }
  .mono {
    font-family: var(--g-font-mono);
  }
</style>
