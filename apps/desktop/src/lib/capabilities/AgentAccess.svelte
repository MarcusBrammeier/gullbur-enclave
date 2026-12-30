<script lang="ts">
  /**
   * AI agents (MCP) grant card (M6b-2).
   *
   * Grants the local agent MCP server a capability token by writing it to a
   * 0600 file via the Tauri `grant_agent_capability` command. The token itself
   * never reaches the webview: the command returns only the file path. In a
   * plain browser / demo build there is no Tauri runtime, so the control is
   * disabled with a note.
   */
  import { onMount } from 'svelte';
  import { Button, CopyButton } from '../ui';
  import { hasTauri } from '../approval/approvalWatch.svelte';

  let { embedded = false }: { embedded?: boolean } = $props();

  type InvokeFn = (command: string, args?: Record<string, unknown>) => Promise<unknown>;

  const DEMO_NOTE = 'Not available in this demo build.';
  const HINT = 'Run gullbur-mcp with GULLBUR_AGENT_MCP=1 --capability-file <path>.';

  let invokeFn: InvokeFn | null = null;
  let available = $state(false);
  let checked = $state(false);
  let busy = $state(false);
  let phase = $state<'idle' | 'granted'>('idle');
  let grantPath = $state('');
  let error = $state<string | null>(null);

  /** Load Tauri's invoke lazily; any missing runtime/module is a quiet null. */
  async function loadInvoke(): Promise<InvokeFn | null> {
    try {
      const mod = await import('@tauri-apps/api/core');
      const invoke = (mod as { invoke?: unknown }).invoke;
      return typeof invoke === 'function' ? (invoke as InvokeFn) : null;
    } catch {
      return null;
    }
  }

  onMount(() => {
    let active = true;
    void (async () => {
      const invoke = hasTauri() ? await loadInvoke() : null;
      if (!active) return;
      invokeFn = invoke;
      available = invoke !== null;
      checked = true;
    })();
    return () => {
      active = false;
    };
  });

  function messageOf(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
  }

  async function grant(): Promise<void> {
    if (!invokeFn || busy) return;
    busy = true;
    error = null;
    try {
      const result = await invokeFn('grant_agent_capability');
      const path =
        typeof result === 'object' && result !== null && 'path' in result
          ? (result as { path?: unknown }).path
          : undefined;
      if (typeof path !== 'string' || path === '') {
        throw new Error('grant_agent_capability returned no path');
      }
      grantPath = path;
      phase = 'granted';
    } catch (e) {
      error = messageOf(e);
    } finally {
      busy = false;
    }
  }

  async function revoke(): Promise<void> {
    if (!invokeFn || busy) return;
    busy = true;
    error = null;
    try {
      await invokeFn('revoke_agent_capability');
      phase = 'idle';
      grantPath = '';
    } catch (e) {
      error = messageOf(e);
    } finally {
      busy = false;
    }
  }
</script>

<section class="agent-access" class:embedded data-testid="agent-access" aria-label="AI agents (MCP)">
  <h2 class="card-title">AI agents (MCP)</h2>
  <p class="lede">
    Agents talk to the wallet over the local IPC with a capability token. Every mutating action still
    needs your approval with the digest, and the grant lives only while the wallet is unlocked.
  </p>

  {#if checked && !available}
    <p class="demo-note" data-testid="agent-unavailable">{DEMO_NOTE}</p>
  {/if}

  <div class="actions">
    {#if phase === 'idle'}
      <Button label="Grant agent access" disabled={!available || busy} onclick={grant} />
    {:else}
      <Button label="Revoke" variant="secondary" disabled={!available || busy} onclick={revoke} />
    {/if}
  </div>

  {#if phase === 'granted'}
    <div class="grant" data-testid="agent-granted">
      <div class="path-row">
        <code class="mono path" data-testid="agent-capability-path">{grantPath}</code>
        <CopyButton value={grantPath} label="Copy path" ariaLabel="Copy capability file path" />
      </div>
      <p class="hint" data-testid="agent-hint">{HINT}</p>
    </div>
  {/if}

  {#if error}
    <p class="error" role="alert" data-testid="agent-error">{error}</p>
  {/if}
</section>

<style>
  .agent-access {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    margin-block-start: var(--g-space-24);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .agent-access.embedded {
    margin-block-start: 0;
  }
  .card-title {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
  }
  .lede {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-normal);
  }
  .demo-note {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-normal);
  }
  .actions {
    display: flex;
    gap: var(--g-space-8);
  }
  .grant {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  .path-row {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex-wrap: wrap;
  }
  .mono {
    font-family: var(--g-font-mono, monospace);
  }
  .path {
    display: block;
    flex: 1 1 240px;
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    color: var(--g-text-primary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    overflow-wrap: anywhere;
  }
  .hint {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-normal);
  }
  .error {
    margin: 0;
    color: var(--g-critical);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-normal);
  }
</style>
