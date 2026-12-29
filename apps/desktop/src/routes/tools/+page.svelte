<script lang="ts">
  /**
   * Tools route — /tools (P2d).
   *
   * Developer & advanced tools, hash-routed so deep links work:
   *   #x402     — x402 Pay (approval-gated; Base mainnet pre-guarded)
   *   #contract — Contract Call (read-only eth_call, chunked hex)
   *   #rbf      — Raw RBF / Broadcast (replace_transaction, broadcast or raw hex)
   *
   * `/tools#speed-up` is accepted as a legacy alias for `#rbf`.
   */
  import { onMount } from 'svelte';
  import X402PayCard from '$lib/x402/X402PayCard.svelte';
  import ContractCallCard from '$lib/tokens/ContractCallCard.svelte';
  import SpeedUpCard from '$lib/tx/SpeedUpCard.svelte';
  import { TOOL_TABS, toolTabFromHash, type ToolTabId } from './toolsModel';

  function currentHash(): string {
    return typeof window === 'undefined' ? '' : window.location.hash;
  }

  let active = $state<ToolTabId>(toolTabFromHash(currentHash()));
  let tablist: HTMLElement | undefined = $state();

  onMount(() => {
    active = toolTabFromHash(window.location.hash);
    const onHashChange = () => {
      active = toolTabFromHash(window.location.hash);
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  });

  function selectTab(id: ToolTabId, event: MouseEvent): void {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
    event.preventDefault();
    active = id;
    if (typeof window !== 'undefined') {
      const next = `${window.location.pathname}${window.location.search}#${id}`;
      window.history.replaceState(window.history.state, '', next);
    }
  }

  function focusTab(index: number): void {
    const tabs = tablist?.querySelectorAll<HTMLElement>('[role="tab"]');
    tabs?.[index]?.focus();
  }

  function onTabKeydown(event: KeyboardEvent, index: number): void {
    const last = TOOL_TABS.length - 1;
    let next = index;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
      next = index === last ? 0 : index + 1;
    } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
      next = index === 0 ? last : index - 1;
    } else if (event.key === 'Home') {
      next = 0;
    } else if (event.key === 'End') {
      next = last;
    } else {
      return;
    }
    event.preventDefault();
    const target = TOOL_TABS[next];
    if (!target) return;
    active = target.id;
    if (typeof window !== 'undefined') {
      const nextUrl = `${window.location.pathname}${window.location.search}#${target.id}`;
      window.history.replaceState(window.history.state, '', nextUrl);
    }
    focusTab(next);
  }
</script>

<div class="tools-page" data-testid="tools-page">
  <header class="page-header" data-testid="page-header">
    <div>
      <h1>Tools</h1>
      <p class="lede">
        Developer and advanced tools: approval-gated x402 payments, read-only contract calls, and
        raw fee-bump rescue for stuck Bitcoin or Litecoin transactions.
      </p>
    </div>
  </header>

  <div class="tool-tabs" role="tablist" aria-label="Tool sections" bind:this={tablist}>
    {#each TOOL_TABS as tab, index (tab.id)}
      <a
        class="tool-tab"
        class:active={active === tab.id}
        id={`tools-tab-${tab.id}`}
        role="tab"
        href={`#${tab.id}`}
        aria-selected={active === tab.id ? 'true' : 'false'}
        aria-controls={`tools-panel-${tab.id}`}
        tabindex={active === tab.id ? 0 : -1}
        data-testid={`tools-tab-${tab.id}`}
        onclick={(event) => selectTab(tab.id, event)}
        onkeydown={(event) => onTabKeydown(event, index)}
      >
        {tab.label}
      </a>
    {/each}
  </div>

  {#if active === 'x402'}
    <div
      class="tool-panel"
      id="tools-panel-x402"
      role="tabpanel"
      aria-labelledby="tools-tab-x402"
      data-testid="tools-panel-x402"
    >
      <p class="panel-summary">{TOOL_TABS[0].summary}</p>
      <X402PayCard />
    </div>
  {:else if active === 'contract'}
    <div
      class="tool-panel"
      id="tools-panel-contract"
      role="tabpanel"
      aria-labelledby="tools-tab-contract"
      data-testid="tools-panel-contract"
    >
      <p class="panel-summary">{TOOL_TABS[1].summary}</p>
      <ContractCallCard />
    </div>
  {:else}
    <div
      class="tool-panel"
      id="tools-panel-rbf"
      role="tabpanel"
      aria-labelledby="tools-tab-rbf"
      data-testid="tools-panel-rbf"
    >
      <p class="panel-summary">{TOOL_TABS[2].summary}</p>
      <SpeedUpCard />
    </div>
  {/if}
</div>

<style>
  .tools-page {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .page-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--g-space-12);
    flex-wrap: wrap;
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
  .tool-tabs {
    display: flex;
    align-items: center;
    gap: var(--g-space-4);
    padding: var(--g-space-4);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    overflow-x: auto;
  }
  .tool-tab {
    display: inline-flex;
    align-items: center;
    block-size: var(--g-control-sm);
    padding: 0 var(--g-space-12);
    border: 1px solid transparent;
    border-radius: var(--g-radius-chip);
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    text-decoration: none;
    white-space: nowrap;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      color var(--g-dur-fast) var(--g-ease-std);
  }
  .tool-tab:hover {
    background: var(--g-surface-hover);
    color: var(--g-text-primary);
  }
  .tool-tab.active {
    background: var(--g-accent-subtle);
    border-color: var(--g-hairline);
    color: var(--g-text-primary);
  }
  .tool-tab:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .tool-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    min-inline-size: 0;
  }
  .panel-summary {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  /* SpeedUpCard carries its own margin for the old capabilities stack; flatten it here. */
  .tool-panel :global(.speedup-card) {
    margin-block-start: 0;
  }
</style>
