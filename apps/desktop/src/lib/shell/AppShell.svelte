<script lang="ts">
  /**
   * AppShell v2 (P0c) — desktop-first application chrome.
   *
   * Structure: rail (232 desktop / 72 compact) + workspace with a 48px topbar
   * (page title, live Trust pill, network/testnet badge, ⌘K palette trigger,
   * connection dot, pending-approval count) + scrollable main + inspector
   * (push 360 / drawer 400 / phone sheet). `shellLess` renders full-bleed
   * children with no rail/topbar for /lock, /onboarding and /beta-gate.
   *
   * Everything here reads only ratified --g-* tokens and shared lib/ui
   * primitives. Importance order on the topbar mirrors the trust model: a
   * verified pill needs real connection state; when disconnected it says
   * "Not verified" (never "OK").
   */
  import type { Snippet } from 'svelte';
  import EvidencePanel from '../trust/EvidencePanel.svelte';
  import Sheet from '../ui/Sheet.svelte';
  import Icon from '../ui/Icon.svelte';
  import Kbd from '../ui/Kbd.svelte';
  import type { IconName } from '../ui/icons';
  import type { TrustFact } from '../trust/types';
  import {
    layoutModeForWidth,
    RAIL_WIDTH_DESKTOP,
    RAIL_WIDTH_COMPACT,
    INSPECTOR_PANEL_WIDTH,
    INSPECTOR_DRAWER_WIDTH,
    TAB_BAR_HEIGHT,
  } from './layout';
  import { viewport } from './viewport.svelte';
  import { MATRIX, matrixFacts } from '../capabilities/matrix';
  import { vault } from '$lib/vault.svelte';
  import { betaGate } from '../beta/betaGate.svelte';
  import { approvalWatch, isClaimed } from '../approval/approvalWatch.svelte';
  import { openPalette } from './palette.svelte';
  import { lockVault } from './session';
  import { ESCAPE_PRIORITY, registerEscape } from '../shortcuts';
  import TxInspector from '../activity/TxInspector.svelte';
  import { activityInspector, clearTxInspector } from '../activity/inspectorState.svelte';

  interface NavItem {
    href: string;
    label: string;
    icon: IconName;
  }

  const RAIL_NAV: NavItem[] = [
    { href: '/', label: 'Home', icon: 'home' },
    { href: '/activity', label: 'Activity', icon: 'activity' },
    { href: '/send', label: 'Send', icon: 'send' },
    { href: '/receive', label: 'Receive', icon: 'receive' },
    { href: '/tokens', label: 'Tokens', icon: 'grid' },
    { href: '/multisig', label: 'Multisig', icon: 'key' },
    { href: '/tools', label: 'Tools', icon: 'terminal' },
    { href: '/capabilities', label: 'Capabilities', icon: 'shield' },
    { href: '/settings', label: 'Settings', icon: 'settings' },
  ];

  const PHONE_TABS: NavItem[] = [
    { href: '/', label: 'Home', icon: 'home' },
    { href: '/send', label: 'Send', icon: 'send' },
    { href: '/receive', label: 'Receive', icon: 'receive' },
    { href: '/capabilities', label: 'Trust', icon: 'shield' },
  ];

  const MATRIX_FACTS = matrixFacts(MATRIX);
  const MATRIX_TOTAL = MATRIX_FACTS.length;
  const MATRIX_VERIFIED = MATRIX_FACTS.filter((entry) => entry.fact.state === 'verified').length;

  let {
    children,
    inspectorOpen = $bindable(false),
    selectedFact = $bindable<TrustFact | null>(null),
    active = '/',
    viewportWidth,
    shellLess = false,
    inspectorContent,
  }: {
    children?: Snippet;
    inspectorOpen?: boolean;
    selectedFact?: TrustFact | null;
    active?: string;
    viewportWidth?: number;
    /** Full-bleed mode: renders children only (no rail/topbar) for auth routes. */
    shellLess?: boolean;
    /** Optional inspector body (P2a TxInspector); defaults to trust evidence. */
    inspectorContent?: Snippet;
  } = $props();

  let width = $derived(viewportWidth ?? viewport.width);
  let mode = $derived(layoutModeForWidth(width));
  let railWidth = $derived(mode === 'desktop' ? RAIL_WIDTH_DESKTOP : RAIL_WIDTH_COMPACT);
  let inspectorWidth = $derived(
    mode === 'desktop' ? INSPECTOR_PANEL_WIDTH : INSPECTOR_DRAWER_WIDTH,
  );

  let trustState = $derived(
    vault.connected && MATRIX_VERIFIED === MATRIX_TOTAL ? 'verified' : 'unverified',
  );
  let trustLabel = $derived(vault.connected ? `${MATRIX_VERIFIED}/${MATRIX_TOTAL} Verified` : 'Not verified');

  let networkSpec = $derived(
    (vault.networks ?? []).find((network) => network.id === vault.selectedNetwork) ?? null,
  );
  let networkMode = $derived.by(() => {
    if (vault.testnetOnly) {
      return { id: 'testnet-only', label: 'Testnet Only', tone: 'warn' };
    }
    if (networkSpec?.is_testnet === true) {
      return { id: 'testnet', label: 'Testnet', tone: 'neutral' };
    }
    if (betaGate.mainnet_acknowledged) {
      return { id: 'mainnet-enabled', label: 'Mainnet Enabled', tone: 'accent' };
    }
    return { id: 'mainnet-locked', label: 'Mainnet Locked', tone: 'warn' };
  });
  let networkDescription = $derived(
    networkSpec
      ? `Selected network: ${networkSpec.name}${networkSpec.is_testnet ? ' (testnet)' : ''} — ${networkMode.label}`
      : networkMode.label,
  );

  let pendingApprovalCount = $derived(
    approvalWatch.pending.filter((request) => !isClaimed(request.id)).length,
  );

  let pageTitle = $derived(RAIL_NAV.find((item) => isActive(item.href))?.label ?? 'Gullbúr');

  function isActive(href: string): boolean {
    if (href === '/') return active === '/';
    return active === href || active.startsWith(`${href}/`);
  }

  function closeInspector() {
    clearTxInspector();
    inspectorOpen = false;
  }

  /** Skip link: move keyboard focus (not just scroll) to <main>. */
  function skipToContent(event: MouseEvent) {
    if (typeof document === 'undefined') return;
    const main = document.getElementById('main-content');
    if (!main) return;
    event.preventDefault();
    main.focus({ preventScroll: true });
    main.scrollIntoView?.({ block: 'start' });
  }

  $effect(() => {
    if (!inspectorOpen || shellLess) return () => {};
    return registerEscape(() => {
      closeInspector();
    }, ESCAPE_PRIORITY.inspector);
  });
</script>

{#snippet inspectorBody()}
  {#if inspectorContent}
    {@render inspectorContent()}
  {:else if selectedFact}
    <EvidencePanel fact={selectedFact} />
  {:else if activityInspector.item}
    {#key activityInspector.item.key}
      <TxInspector item={activityInspector.item} speedUpInitial={activityInspector.speedUp} />
    {/key}
  {:else}
    <p class="inspector-empty">Select a trust chip or transaction to inspect its evidence.</p>
  {/if}
{/snippet}

{#if shellLess}
  <div class="app-shell shellless" data-testid="app-shell" data-mode="bare" data-shellless="true">
    <a class="skip-link" href="#main-content" onclick={skipToContent}>Skip to content</a>
    <main
      class="content shellless-content"
      id="main-content"
      tabindex="-1"
      data-testid="shell-content"
    >
      <div class="content-inner">
        {@render children?.()}
      </div>
    </main>
  </div>
{:else}
  <div
    class="app-shell mode-{mode}"
    data-testid="app-shell"
    data-mode={mode}
    style="--rail-width: {railWidth}px; --inspector-width: {inspectorWidth}px; --tab-bar-height: {TAB_BAR_HEIGHT}px"
  >
    <a class="skip-link" href="#main-content" onclick={skipToContent}>Skip to content</a>

    {#if mode !== 'phone'}
      <aside
        class="rail {mode === 'desktop' ? 'rail-desktop' : 'rail-compact'}"
        data-testid="rail"
        data-rail-width={railWidth}
        aria-label="Navigation rail"
      >
        <div class="brand" aria-hidden="true">
          {#if mode === 'desktop'}
            <span class="brand-name">Gullbúr</span>
          {:else}
            <span class="brand-mark">G</span>
          {/if}
        </div>

        <nav class="rail-nav" aria-label="Primary">
          {#each RAIL_NAV as item (item.href)}
            <a
              class="nav-item"
              class:active={isActive(item.href)}
              aria-current={isActive(item.href) ? 'page' : undefined}
              href={item.href}
              aria-label={item.label}
              title={mode === 'desktop' ? undefined : item.label}
              data-nav-item={item.label.toLowerCase()}
            >
              <span class="icon" aria-hidden="true"><Icon name={item.icon} size={16} /></span>
              {#if mode === 'desktop'}
                <span class="nav-label">{item.label}</span>
              {/if}
            </a>
          {/each}
        </nav>

        <button
          type="button"
          class="lock-btn"
          data-testid="lock-button"
          aria-label="Lock vault"
          title={mode === 'desktop' ? undefined : 'Lock vault'}
          onclick={() => void lockVault()}
        >
          <span class="icon" aria-hidden="true"><Icon name="lock" size={16} /></span>
          {#if mode === 'desktop'}
            <span class="lock-label">Lock Vault</span>
          {/if}
        </button>
      </aside>
    {/if}

    <div class="workspace">
      <header class="topbar" data-testid="topbar">
        <div class="topbar-start">
          <span class="topbar-title" data-testid="topbar-title">{pageTitle}</span>
        </div>
        <div class="topbar-end">
          {#if pendingApprovalCount > 0}
            <span
              class="approval-badge"
              role="status"
              data-testid="approval-badge"
              aria-label={`${pendingApprovalCount} pending approval${pendingApprovalCount === 1 ? '' : 's'}`}
            >
              <Icon name="alertTriangle" size={14} />
              <span>{pendingApprovalCount} pending</span>
            </span>
          {/if}

          <a
            class="topbar-badge network-badge {networkMode.tone}"
            href="/settings#networks"
            data-testid="network-badge"
            data-state={networkMode.id}
            title={networkDescription}
            aria-label={`${networkDescription}. Open network settings`}
          >
            <Icon name="globe" size={14} />
            <span>{networkMode.label}</span>
          </a>

          <button
            type="button"
            class="palette-trigger"
            data-testid="palette-trigger"
            aria-label="Open command palette"
            title="Command palette (⌘K / Ctrl+K)"
            onclick={openPalette}
          >
            <Icon name="search" size={14} />
            <span class="palette-trigger-label">Search</span>
            <Kbd keys="⌘K" />
          </button>

          <a
            class="topbar-badge trust-pill"
            href="/capabilities"
            data-testid="trust-pill"
            data-state={trustState}
            aria-label={`Trust status: ${trustLabel}. Open capabilities`}
          >
            <Icon name="shield" size={14} />
            <span>{trustLabel}</span>
          </a>

          <span
            class="connection"
            data-testid="connection-dot"
            data-state={vault.connected ? 'online' : 'offline'}
            role="status"
            aria-label={vault.connected ? 'Connected to vault' : 'Not connected to vault'}
            title={vault.connected ? 'Connected to vault' : 'Not connected to vault'}
          >
            <span class="connection-dot" aria-hidden="true"></span>
            <span class="connection-label">{vault.connected ? 'Connected' : 'Offline'}</span>
          </span>
        </div>
      </header>

      <main class="content" id="main-content" tabindex="-1" data-testid="shell-content">
        <div class="content-inner">
          {@render children?.()}
        </div>
      </main>
    </div>

    {#if mode === 'desktop'}
      {#if inspectorOpen}
        <aside
          class="inspector inspector-push"
          data-testid="inspector-panel"
          data-inspector-kind="push"
          data-inspector-width={INSPECTOR_PANEL_WIDTH}
          aria-label="Inspector"
        >
          <header class="inspector-head">
            <h2>Inspector</h2>
            <button type="button" class="close-btn" onclick={closeInspector}>Close</button>
          </header>
          <div class="inspector-body">
            {@render inspectorBody()}
          </div>
        </aside>
      {/if}
    {:else if mode === 'compact' || mode === 'tablet'}
      {#if inspectorOpen}
        <div class="scrim" data-testid="drawer-scrim" role="presentation" onclick={closeInspector}></div>
        <dialog
          open
          class="inspector inspector-drawer"
          data-testid="inspector-drawer"
          data-inspector-kind="drawer"
          data-inspector-width={INSPECTOR_DRAWER_WIDTH}
          aria-modal="true"
          aria-label="Inspector"
        >
          <header class="inspector-head">
            <h2>Inspector</h2>
            <button type="button" class="close-btn" onclick={closeInspector}>Close</button>
          </header>
          <div class="inspector-body">
            {@render inspectorBody()}
          </div>
        </dialog>
      {/if}
    {:else}
      <nav class="tab-bar" data-testid="tab-bar" data-tab-bar-height={TAB_BAR_HEIGHT} aria-label="Primary">
        {#each PHONE_TABS as item (item.href)}
          <a
            class="tab"
            class:active={isActive(item.href)}
            aria-current={isActive(item.href) ? 'page' : undefined}
            href={item.href}
            data-tab={item.label.toLowerCase()}
          >
            <span class="icon" aria-hidden="true"><Icon name={item.icon} size={16} /></span>
            <span class="tab-label">{item.label}</span>
          </a>
        {/each}
      </nav>
      <Sheet bind:open={inspectorOpen} title="Evidence">
        <div data-testid="inspector-sheet">
          {@render inspectorBody()}
        </div>
      </Sheet>
    {/if}
  </div>
{/if}

<style>
  :global(html),
  :global(body) {
    margin: 0;
    padding: 0;
  }
  :global(body) {
    background: var(--g-canvas);
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
    -webkit-font-smoothing: antialiased;
  }
  :global(*),
  :global(*::before),
  :global(*::after) {
    box-sizing: border-box;
  }

  .app-shell {
    display: flex;
    block-size: 100vh;
    min-block-size: 100vh;
    overflow: hidden;
    background: var(--g-canvas);
    color: var(--g-text-primary);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  .app-shell.shellless {
    display: block;
    block-size: 100%;
    min-block-size: 100vh;
    overflow-y: auto;
  }

  .skip-link {
    position: fixed;
    inset-block-start: var(--g-space-8);
    inset-inline-start: var(--g-space-8);
    z-index: var(--g-z-toast);
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border: 1px solid var(--g-accent);
    border-radius: var(--g-radius-button);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    text-decoration: none;
    transform: translateY(-200%);
  }
  .skip-link:focus-visible {
    transform: none;
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }

  /* ---- Rail ---- */
  .rail {
    flex: 0 0 auto;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
    background: var(--g-surface-1);
    border-inline-end: 1px solid var(--g-hairline);
    overflow: hidden;
  }
  .rail-desktop {
    inline-size: var(--rail-width);
    padding: var(--g-space-16) var(--g-space-12);
  }
  .rail-compact {
    inline-size: var(--rail-width);
    padding: var(--g-space-16) var(--g-space-8);
    align-items: center;
  }
  .brand {
    block-size: 32px;
    display: flex;
    align-items: center;
    padding-inline: var(--g-space-8);
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-semibold);
  }
  .rail-compact .brand {
    padding-inline: 0;
    justify-content: center;
  }
  .rail-nav {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    flex: 1 1 auto;
  }
  .rail-compact .rail-nav {
    align-items: center;
  }
  .nav-item {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
    block-size: 40px;
    padding-inline: var(--g-space-12);
    border-radius: var(--g-radius-button);
    color: var(--g-text-secondary);
    text-decoration: none;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    transition:
      background-color var(--g-dur-fast) var(--g-ease-enter),
      color var(--g-dur-fast) var(--g-ease-enter);
  }
  .rail-compact .nav-item {
    inline-size: 40px;
    padding-inline: 0;
    justify-content: center;
  }
  .nav-item:hover {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
  }
  .nav-item.active {
    background: var(--g-accent-subtle);
    color: var(--g-text-primary);
  }
  .nav-item:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .nav-label {
    white-space: nowrap;
  }
  .icon {
    display: inline-flex;
    inline-size: 16px;
    block-size: 16px;
    flex: 0 0 16px;
  }
  .lock-btn {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
    block-size: 40px;
    inline-size: 100%;
    padding-inline: var(--g-space-12);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-button);
    background: transparent;
    color: var(--g-text-secondary);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-enter),
      color var(--g-dur-fast) var(--g-ease-enter);
  }
  .rail-compact .lock-btn {
    inline-size: 40px;
    padding-inline: 0;
    justify-content: center;
  }
  .lock-btn:hover {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
  }
  .lock-btn:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .lock-label {
    white-space: nowrap;
  }

  /* ---- Workspace & topbar ---- */
  .workspace {
    flex: 1 1 auto;
    min-inline-size: 0;
    display: flex;
    flex-direction: column;
    background: var(--g-canvas);
  }
  .topbar {
    flex: 0 0 auto;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-12);
    block-size: 48px;
    padding-inline: var(--g-space-24);
    border-block-end: 1px solid var(--g-hairline);
    background: var(--g-canvas);
  }
  .topbar-start {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    min-inline-size: 0;
  }
  .topbar-title {
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-semibold);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .topbar-end {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex: none;
  }
  .topbar-badge {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-4);
    min-block-size: 24px;
    padding: 0 var(--g-space-8);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-chip);
    background: var(--g-surface-2);
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    text-decoration: none;
    white-space: nowrap;
  }
  .topbar-badge:hover {
    color: var(--g-text-primary);
    border-color: var(--g-accent);
  }
  .topbar-badge:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .network-badge.warn {
    background: var(--g-warn-subtle);
    border-color: var(--g-warn);
    color: var(--g-warn);
  }
  .network-badge.accent {
    background: var(--g-accent-subtle);
    border-color: var(--g-accent);
    color: var(--g-accent);
  }
  .network-badge.neutral {
    color: var(--g-text-secondary);
  }
  .trust-pill[data-state='verified'] {
    background: var(--g-verified-subtle);
    border-color: var(--g-trust-verified);
    color: var(--g-trust-verified);
  }
  .trust-pill[data-state='unverified'] {
    background: transparent;
    border-color: var(--g-read-only-border);
    color: var(--g-read-only-text);
  }
  .palette-trigger {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-8);
    block-size: var(--g-control-sm);
    padding: 0 var(--g-space-8);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-button);
    background: var(--g-surface-2);
    color: var(--g-text-secondary);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-enter),
      color var(--g-dur-fast) var(--g-ease-enter);
  }
  .palette-trigger:hover {
    background: var(--g-surface-hover);
    color: var(--g-text-primary);
  }
  .palette-trigger:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .palette-trigger-label {
    white-space: nowrap;
  }
  .approval-badge {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-4);
    min-block-size: 24px;
    padding: 0 var(--g-space-8);
    border: 1px solid var(--g-warn);
    border-radius: var(--g-radius-chip);
    background: var(--g-warn-subtle);
    color: var(--g-warn);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    white-space: nowrap;
  }
  .connection {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-4);
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    white-space: nowrap;
  }
  .connection-dot {
    inline-size: 8px;
    block-size: 8px;
    border-radius: 50%;
    background: var(--g-text-tertiary);
    border: 1px solid transparent;
  }
  .connection[data-state='online'] .connection-dot {
    background: var(--g-trust-verified);
  }
  .connection[data-state='offline'] .connection-dot {
    background: transparent;
    border: 1px dashed var(--g-trust-unverified);
  }

  .content {
    flex: 1 1 auto;
    min-block-size: 0;
    overflow-y: auto;
    padding: var(--g-space-32);
  }
  .content:focus {
    outline: none;
  }
  .content :global(h1[tabindex='-1']:focus) {
    outline: none;
  }
  .content-inner {
    max-inline-size: 880px;
    margin-inline: auto;
  }
  .shellless-content {
    padding: var(--g-space-32);
  }

  .mode-compact .topbar,
  .mode-tablet .topbar {
    padding-inline: var(--g-space-24);
  }
  .mode-tablet .content {
    padding: var(--g-space-24);
  }
  .mode-phone .workspace {
    padding-block-end: calc(var(--tab-bar-height) + env(safe-area-inset-bottom, 0px));
  }
  .mode-phone .topbar {
    padding-inline: var(--g-space-16);
  }
  .mode-phone .content {
    padding: var(--g-space-16);
  }
  .mode-compact .palette-trigger-label,
  .mode-compact .connection-label,
  .mode-tablet .palette-trigger-label,
  .mode-tablet .connection-label {
    display: none;
  }

  /* ---- Inspector ---- */
  .inspector {
    display: flex;
    flex-direction: column;
    background: var(--g-surface-1);
    color: var(--g-text-primary);
    overflow-y: auto;
  }
  .inspector-push {
    flex: 0 0 auto;
    inline-size: var(--inspector-width);
    block-size: 100%;
    border-inline-start: 1px solid var(--g-hairline);
  }
  .inspector-drawer {
    position: fixed;
    inset-block: 0;
    inset-inline-start: auto;
    inset-inline-end: 0;
    inline-size: var(--inspector-width);
    max-inline-size: 100vw;
    margin: 0;
    padding: 0;
    border: 0;
    border-inline-start: 1px solid var(--g-hairline);
    z-index: var(--g-z-drawer);
    animation: drawer-in var(--g-dur-slow) var(--g-ease-enter);
  }
  .scrim {
    position: fixed;
    inset: 0;
    z-index: var(--g-z-sticky);
    background: var(--g-scrim);
    animation: scrim-in var(--g-dur-base) var(--g-ease-enter);
  }
  .inspector-head {
    flex: 0 0 auto;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-8);
    padding: var(--g-space-16);
    border-block-end: 1px solid var(--g-hairline);
  }
  .inspector-head h2 {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .close-btn {
    block-size: 28px;
    padding-inline: var(--g-space-8);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-button);
    background: transparent;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-enter),
      color var(--g-dur-fast) var(--g-ease-enter);
  }
  .close-btn:hover {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
  }
  .close-btn:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .inspector-body {
    padding: var(--g-space-16);
    overflow-y: auto;
  }
  .inspector-empty {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }

  /* ---- Phone tab bar ---- */
  .tab-bar {
    position: fixed;
    inset-inline: 0;
    inset-block-end: 0;
    z-index: var(--g-z-sticky);
    display: flex;
    block-size: calc(var(--tab-bar-height) + env(safe-area-inset-bottom, 0px));
    padding-block-end: env(safe-area-inset-bottom, 0px);
    background: var(--g-surface-1);
    border-block-start: 1px solid var(--g-hairline);
  }
  .tab {
    flex: 1 1 0;
    min-block-size: 44px;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: var(--g-space-4);
    color: var(--g-text-secondary);
    text-decoration: none;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    transition: color var(--g-dur-fast) var(--g-ease-enter);
  }
  .tab:hover,
  .tab.active {
    color: var(--g-text-primary);
  }
  .tab:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: -2px;
  }

  /* The shared Sheet renders inside the shell; keep it above the tab bar and
     pinned to the bottom edge (dialog UA styles inset both block edges). */
  .app-shell :global(dialog.sheet) {
    z-index: var(--g-z-sheet);
    inset-block-start: auto;
    margin: 0;
  }

  @keyframes drawer-in {
    from {
      opacity: 0;
      transform: translateX(8px);
    }
    to {
      opacity: 1;
      transform: translateX(0);
    }
  }
  @keyframes scrim-in {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .inspector-drawer,
    .scrim {
      animation: none;
    }
  }
</style>
