<script lang="ts">
  /**
   * Root layout (P0c): boot guard, shell chrome, global error capture and
   * cross-route ergonomics.
   *
   * Boot: cold start shows a neutral "Connecting to vault…" screen while
   * `connect()` performs the real `vault.status` handshake — never the old
   * offline + empty-rows lie. Once status resolves:
   *   - uninitialized → /onboarding (except /onboarding itself)
   *   - initialized + unauthenticated (non-demo) → /lock?next=<path+search>
   *     (except /lock and /onboarding, which stays open for restore)
   *   - authenticated on /lock → ?next= or /
   *
   * Chrome: /lock, /onboarding and /beta-gate render shell-less (no rail or
   * topbar) via AppShell's `shellLess` mode; every route keeps ToastHost,
   * ApprovalHost, CommandPalette and BetaWarningDialog mounted.
   */
  import '$lib/tokens/tokens.css';
  import type { Snippet } from 'svelte';
  import { onMount, tick } from 'svelte';
  import { afterNavigate, goto } from '$app/navigation';
  import AppShell from '$lib/shell/AppShell.svelte';
  import { attachViewport } from '$lib/shell/viewport.svelte';
  import { inspector, openEvidence } from '$lib/shell/inspector.svelte';
  import { trustFixtures } from '$lib/trust/fixtures';
  import { DEMO_BUILD } from '$lib/demo/env';
  import ApprovalHost from '$lib/approval/ApprovalHost.svelte';
  import { approvalWatch } from '$lib/approval/approvalWatch.svelte';
  import BetaWarningDialog from '$lib/beta/BetaWarningDialog.svelte';
  import { loadBetaGate } from '$lib/beta/betaGate.svelte';
  import CommandPalette from '$lib/shell/CommandPalette.svelte';
  import ToastHost from '$lib/ui/ToastHost.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Spinner from '$lib/ui/Spinner.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import { clearCapability, connect, installSecurityLockListener, vault } from '$lib/vault.svelte';
  import { pushError } from '$lib/toasts.svelte';
  import { installGlobalShortcuts, isTypingTarget } from '$lib/shortcuts';
  import { lockVault } from '$lib/shell/session';
  import {
    isNotificationSupported,
    notifications,
    notificationWatch,
  } from '$lib/notifications/notifications.svelte';
  import { closePalette, palette, togglePalette } from '$lib/shell/palette.svelte';
  import DemoLayout from './layout.demo.svelte';

  let { children }: { children?: Snippet } = $props();

  const SHELL_LESS_ROUTES = ['/lock', '/onboarding', '/beta-gate'];
  const SESSION_LOCKED_TEXT = 'Session locked — unlock to continue';
  const AUTH_ERROR_PATTERN =
    /Authentication required|Capability token required|capability (?:missing|invalid)|-32002/i;

  type BootState = 'connecting' | 'ready' | 'error';

  function currentWindowPath(): string {
    if (typeof window === 'undefined') return '/';
    return window.location.pathname || '/';
  }
  function currentWindowSearch(): string {
    if (typeof window === 'undefined') return '';
    return window.location.search || '';
  }

  let path = $state(currentWindowPath());
  let search = $state(currentWindowSearch());
  let shellLess = $derived(SHELL_LESS_ROUTES.includes(path));

  let boot = $state<BootState>(vault.connected ? 'ready' : 'connecting');
  let bootError = $state<string | null>(null);
  let bootStarted = false;

  function errorText(value: unknown): string {
    if (value instanceof Error) return value.message;
    if (typeof value === 'string') return value;
    try {
      return JSON.stringify(value);
    } catch {
      return String(value);
    }
  }

  async function bootstrap(): Promise<void> {
    if (bootStarted) return;
    bootStarted = true;
    boot = vault.connected ? 'ready' : 'connecting';
    bootError = null;
    try {
      if (!vault.connected) await connect();
      boot = 'ready';
      void loadBetaGate();
    } catch (e) {
      if (vault.connected) {
        boot = 'ready';
        return;
      }
      bootError = errorText(e);
      boot = 'error';
    } finally {
      bootStarted = false;
    }
  }

  // ── Route guard ──────────────────────────────────────────────────────────

  let lastRedirect: string | null = null;

  function redirectTo(target: string): void {
    if (lastRedirect === target) return;
    lastRedirect = target;
    void goto(target);
  }

  function readNext(queryString: string): string | null {
    try {
      const next = new URLSearchParams(queryString).get('next');
      if (!next) return null;
      if (!next.startsWith('/') || next.startsWith('//')) return null;
      return next;
    } catch {
      return null;
    }
  }

  $effect(() => {
    if (boot !== 'ready') return;
    const currentPath = path;
    const currentSearch = search;

    if (!vault.initialized) {
      if (currentPath === '/onboarding') {
        lastRedirect = null;
        return;
      }
      redirectTo('/onboarding');
      return;
    }

    if (DEMO_BUILD) {
      lastRedirect = null;
      return;
    }

    if (vault.authStatus === 'unauthenticated') {
      if (currentPath === '/lock' || currentPath === '/onboarding') {
        lastRedirect = null;
        return;
      }
      const next = `${currentPath}${currentSearch}`;
      redirectTo(`/lock?next=${encodeURIComponent(next)}`);
      return;
    }

    // Authenticated: /lock is only a waypoint — go to the intended target.
    if (currentPath === '/lock') {
      const next = readNext(currentSearch) ?? '/';
      if (next === '/lock') {
        lastRedirect = null;
        return;
      }
      redirectTo(next);
      return;
    }

    lastRedirect = null;
  });

  // ── Navigation lifecycle: reactive active route, scroll reset, focus ─────

  afterNavigate((navigation) => {
    const url = (navigation as { to?: { url?: URL } | null } | null)?.to?.url;
    if (url) {
      path = url.pathname;
      search = url.search;
    } else {
      path = currentWindowPath();
      search = currentWindowSearch();
    }
    lastRedirect = null;

    if (typeof document === 'undefined') return;
    const main = document.getElementById('main-content');
    if (main) main.scrollTop = 0;

    // /lock owns its own focus (passphrase input); every other route moves
    // focus to the route heading so keyboard/screen-reader users land in the
    // new screen instead of restarting at the top of the document.
    if (path === '/lock') return;
    void tick().then(() => {
      if (typeof document === 'undefined') return;
      if (isTypingTarget(document.activeElement)) return;
      const container = document.getElementById('main-content');
      const heading = container?.querySelector('h1');
      if (heading instanceof HTMLElement) {
        if (!heading.hasAttribute('tabindex')) heading.setAttribute('tabindex', '-1');
        heading.focus({ preventScroll: true });
      }
    });
  });

  // ── Global error surfacing ────────────────────────────────────────────────

  let lastVaultError: string | null = null;
  let lastApprovalError: string | null = null;

  $effect(() => {
    const message = vault.error;
    if (!message) {
      lastVaultError = null;
      return;
    }
    if (message === lastVaultError) return;
    lastVaultError = message;
    pushError(message);

    // Any -32002 auth/capability failure ends the session: drop the token and
    // let the guard redirect to /lock?next=<current>. Lock/onboarding stay put
    // (a wrong passphrase is a local form error, not a session drop).
    if (
      AUTH_ERROR_PATTERN.test(message) &&
      path !== '/lock' &&
      path !== '/onboarding'
    ) {
      clearCapability();
      if (vault.authStatus !== 'unauthenticated') vault.authStatus = 'unauthenticated';
      pushError(SESSION_LOCKED_TEXT);
    }
  });

  $effect(() => {
    const message = approvalWatch.error;
    if (!message) {
      lastApprovalError = null;
      return;
    }
    if (message === lastApprovalError) return;
    lastApprovalError = message;
    pushError(`Approval queue: ${message}`);
  });

  // ── Shell lifecycle ───────────────────────────────────────────────────────

  $effect(() => attachViewport());

  // Transaction notifications: the single watcher runs only while the
  // vault is unlocked AND the opt-in toggle is on; locking/unmounting pauses it.
  $effect(() => {
    const shouldWatch =
      isNotificationSupported() &&
      boot === 'ready' &&
      vault.initialized &&
      vault.authStatus !== 'unauthenticated' &&
      notifications.enabled;
    if (!shouldWatch) return;
    notificationWatch.start();
    return () => notificationWatch.stop();
  });

  // Screenshot / deep-link helper: `?inspector=<key>` opens the shell's
  // inspector on that fixture fact (dev or compile-time demo build only).
  $effect(() => {
    if (typeof window === 'undefined') return;
    if (!(import.meta.env.DEV || DEMO_BUILD)) return;
    const key = new URLSearchParams(window.location.search).get('inspector');
    if (key && Object.prototype.hasOwnProperty.call(trustFixtures, key)) {
      openEvidence(trustFixtures[key as keyof typeof trustFixtures]);
    }
  });

  // Global shortcuts only exist on shell routes (unlocked chrome).
  $effect(() => {
    if (boot !== 'ready' || shellLess) return () => {};
    return installGlobalShortcuts({
      onTogglePalette: () => togglePalette(),
      onLock: () => lockVault(),
      onNavigate: (target) => {
        void goto(target);
      },
    });
  });

  $effect(() => {
    if (shellLess && palette.open) closePalette();
  });

  onMount(() => {
    let unmounted = false;
    let unlistenSecurityLock: (() => void) | null = null;
    const onError = (event: ErrorEvent) => {
      const message = event.message || errorText(event.error);
      if (message) pushError(message);
    };
    const onRejection = (event: PromiseRejectionEvent) => {
      const message = errorText(event.reason);
      if (message) pushError(message);
    };
    window.addEventListener('error', onError);
    window.addEventListener('unhandledrejection', onRejection);

    // Native lock (toolbar / FIDO2 timeout) must lock the UI immediately.
    void installSecurityLockListener()
      .then((unlisten) => {
        if (unmounted) unlisten();
        else unlistenSecurityLock = unlisten;
      })
      .catch(() => {});

    if (vault.connected) {
      boot = 'ready';
      void loadBetaGate();
    } else {
      void bootstrap();
    }

    return () => {
      unmounted = true;
      unlistenSecurityLock?.();
      window.removeEventListener('error', onError);
      window.removeEventListener('unhandledrejection', onRejection);
    };
  });
</script>

{#snippet root()}
  {#if boot === 'connecting'}
    <div class="boot-screen" data-testid="boot-connecting" role="status" aria-live="polite">
      <div class="boot-card">
        <Spinner size={24} />
        <h1>Connecting to vault…</h1>
        <p>Checking vault status. Balances appear as soon as the connection is ready.</p>
      </div>
    </div>
  {:else if boot === 'error'}
    <div class="boot-screen" data-testid="boot-error">
      <div class="boot-card">
        <h1>Vault unavailable</h1>
        <Callout tone="error" title="Could not reach the vault service">
          <p>{bootError ?? 'The vault service did not respond. Check that it is running and retry.'}</p>
        </Callout>
        <div class="boot-actions">
          <Button label="Retry" icon="refresh" onclick={() => void bootstrap()} />
        </div>
      </div>
    </div>
  {:else}
    <AppShell
      active={path}
      {shellLess}
      bind:inspectorOpen={inspector.open}
      bind:selectedFact={inspector.fact}
    >
      {@render children?.()}
    </AppShell>
  {/if}

  {#if boot === 'ready'}
    {#if vault.authStatus !== 'unauthenticated'}
      <ApprovalHost />
    {/if}
    <CommandPalette />
    <BetaWarningDialog />
  {/if}
  <ToastHost />
{/snippet}

{#if DEMO_BUILD}
  <DemoLayout>{@render root()}</DemoLayout>
{:else}
  {@render root()}
{/if}

<style>
  .boot-screen {
    display: grid;
    place-items: center;
    min-block-size: 100vh;
    padding: var(--g-space-32);
    background: var(--g-canvas);
    color: var(--g-text-primary);
  }
  :global(.demo-shell) .boot-screen {
    min-block-size: 100%;
  }
  .boot-card {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--g-space-12);
    max-inline-size: 420px;
    padding: var(--g-space-32);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
    text-align: center;
  }
  .boot-card h1 {
    margin: 0;
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .boot-card p {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .boot-card :global(.callout) {
    text-align: start;
    inline-size: 100%;
  }
  .boot-actions {
    display: flex;
    justify-content: center;
    gap: var(--g-space-8);
  }
</style>
