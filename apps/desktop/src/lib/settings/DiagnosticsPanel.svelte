<script lang="ts">
  /**
   * Diagnostics &amp; About settings panel.
   *
   *   · Debug report → `generate_debug_report` (privacy-redacted; preview + copy)
   *   · Update check → `check_for_updates`
   *   · Tor proxy → real status from `vault.get_tor_status`: enabled preference,
   *     proxy routing capability (`wired`), active SOCKS5 proxy, honest daemon
   *     readiness (`daemon_running` + optional `last_error`). The Switch calls
   *     `vault.set_tor_enabled` (unlock-gated; -32002 renders locked copy + an
   *     Unlock action via errors.ts).
   *   · IPC connection status + reconnect
   *   · About → app version / license
   */
  import { onMount } from 'svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import Card from '$lib/ui/Card.svelte';
  import CopyButton from '$lib/ui/CopyButton.svelte';
  import Switch from '$lib/ui/Switch.svelte';
  import { describeIpcError, type UserFacingError } from '$lib/errors';
  import {
    checkForUpdates,
    generateDebugReport,
    type DebugReport,
    type UpdateInfo,
  } from '$lib/platform';
  import { connect, getTorStatus, setTorEnabled, vault } from '$lib/vault.svelte';
  import type { TorStatusResponse } from '$lib/types';
  import { hasTauriRuntime } from './settingsBackend';
  import {
    notifications,
    setNotificationsEnabled,
  } from '$lib/notifications/notifications.svelte';
  import {
    APP_LICENSE,
    APP_NAME,
    APP_VERSION,
    TOR_CARD_LEDE,
    TOR_CARD_TITLE,
    TOR_DAEMON_ERROR_PREFIX,
    TOR_DAEMON_MISSING_TEXT,
    TOR_DAEMON_RUNNING_TEXT,
    TOR_DISABLED_COPY,
    TOR_ENABLED_COPY,
    TOR_LOAD_ERROR_TITLE,
    TOR_TOGGLE_HELP,
    TOR_TOGGLE_LABEL,
    TOR_UNWIRED_COPY,
  } from './settingsModel';

  let tauriAvailable = hasTauriRuntime();

  let report = $state<DebugReport | null>(null);
  let reportBusy = $state(false);
  let reportError = $state('');

  let update = $state<UpdateInfo | null>(null);
  let updateBusy = $state(false);
  let updateError = $state('');

  let connecting = $state(false);
  let connectError = $state('');

  let tor = $state<TorStatusResponse | null>(null);
  let torLoading = $state(false);
  let torBusy = $state(false);
  let torLoadError = $state('');
  let torError = $state<UserFacingError | null>(null);
  let torRevision = $state(0);

  let reportJson = $derived(report ? JSON.stringify(report, null, 2) : '');
  let version = $derived(report?.version || APP_VERSION);
  // Only render the release link when it is an https URL on github.com with
  // no embedded credentials and the default port; anything else is shown as
  // plain text (never an href a compromised backend could inject).
  let safeReleaseUrl = $derived.by(() => {
    const raw = update?.release_url;
    if (!raw) return null;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== 'https:') return null;
      if (parsed.hostname.toLowerCase() !== 'github.com') return null;
      if (parsed.username || parsed.password) return null;
      if (parsed.port && parsed.port !== '443') return null;
      return raw;
    } catch {
      return null;
    }
  });

  async function toggleNotifications(next: boolean): Promise<void> {
    if (notifications.busy) return;
    await setNotificationsEnabled(next);
  }
  let torEnabled = $derived(tor?.enabled === true);
  let torCopy = $derived(
    !tor
      ? ''
      : !tor.enabled
        ? TOR_DISABLED_COPY
        : !tor.wired
          ? TOR_UNWIRED_COPY
          : TOR_ENABLED_COPY,
  );

  async function loadTor(): Promise<void> {
    if (torLoading) return;
    torLoading = true;
    torLoadError = '';
    try {
      tor = await getTorStatus();
    } catch (e) {
      tor = null;
      torLoadError = describeIpcError(e).message;
    } finally {
      torLoading = false;
    }
  }

  async function toggleTor(next: boolean): Promise<void> {
    if (torBusy) return;
    torBusy = true;
    torError = null;
    try {
      tor = await setTorEnabled(next);
    } catch (e) {
      torError = describeIpcError(e);
      // Re-sync the switch with the unchanged backend preference.
      torRevision += 1;
    } finally {
      torBusy = false;
    }
  }

  onMount(() => {
    void loadTor();
  });

  async function generate(): Promise<void> {
    if (reportBusy) return;
    reportBusy = true;
    reportError = '';
    try {
      report = await generateDebugReport();
    } catch (e) {
      report = null;
      reportError = describeIpcError(e).message;
    } finally {
      reportBusy = false;
    }
  }

  async function check(): Promise<void> {
    if (updateBusy) return;
    updateBusy = true;
    updateError = '';
    update = null;
    try {
      update = await checkForUpdates();
    } catch (e) {
      updateError = describeIpcError(e).message;
    } finally {
      updateBusy = false;
    }
  }

  async function reconnect(): Promise<void> {
    if (connecting) return;
    connecting = true;
    connectError = '';
    try {
      await connect();
    } catch (e) {
      connectError = describeIpcError(e).message;
    } finally {
      connecting = false;
    }
  }
</script>

<div class="diagnostics-panel" data-testid="diagnostics-panel">
  {#if !tauriAvailable}
    <p class="note" data-testid="diagnostics-tauri-note">
      Debug reports and update checks are available in the desktop app.
    </p>
  {/if}

  <Card title="Diagnostics report" lede="Privacy-safe bundle for bug triage — no seeds, keys or balances.">
    <div class="actions">
      <Button
        variant="secondary"
        label="Generate Debug Report"
        icon="bug"
        busy={reportBusy}
        disabled={!tauriAvailable}
        onclick={() => void generate()}
      />
    </div>
    {#if reportError}
      <Callout tone="error" title="Couldn't generate report">{reportError}</Callout>
    {/if}
    {#if report}
      <div class="report" data-testid="debug-report">
        <div class="report-head">
          <span class="report-label">Redacted preview</span>
          <CopyButton value={reportJson} label="Copy report" ariaLabel="Copy debug report" />
        </div>
        <pre class="report-json" data-testid="debug-report-json">{reportJson}</pre>
      </div>
    {/if}
  </Card>

  <Card title="Updates" lede="Checks the published release feed for a newer build.">
    <div class="actions">
      <Button
        variant="secondary"
        label="Check for Updates"
        icon="refresh"
        busy={updateBusy}
        disabled={!tauriAvailable}
        onclick={() => void check()}
      />
    </div>
    {#if updateError}
      <Callout tone="error" title="Update check failed">{updateError}</Callout>
    {/if}
    {#if update}
      <div class="update" data-testid="update-status">
        {#if update.error}
          <Callout tone="warn" title="Update check failed">{update.error}</Callout>
        {:else if update.up_to_date}
          <div class="status-line">
            <Badge tone="verified" label="Up to date" />
            <span>You are on {update.local_version}.</span>
          </div>
        {:else}
          <div class="status-line">
            <Badge tone="accent" label="Update available" />
            <span>
              Version {update.latest_version} is available (you have {update.local_version}).
            </span>
          </div>
          {#if update.release_url}
            {#if safeReleaseUrl}
              <a
                class="release-link"
                href={safeReleaseUrl}
                target="_blank"
                rel="noopener noreferrer"
                data-testid="update-release-link"
              >
                Release notes
              </a>
            {:else}
              <span class="release-link" data-testid="update-release-link-unsafe">
                Release notes
              </span>
            {/if}
          {/if}
        {/if}
      </div>
    {/if}
  </Card>

  <Card
    title="Notifications"
    lede="Opt-in desktop alerts when tracked transactions settle. Off by default."
  >
    <div class="notifications-toggle" data-testid="notifications-toggle">
      {#key `notify:${notifications.enabled}:${notifications.busy}:${notifications.permission}`}
        <Switch
          id="tx-notifications-switch"
          label="Notify when transactions confirm"
          description="Shows a desktop notification when a tracked transaction confirms or is dropped."
          checked={notifications.enabled}
          disabled={notifications.busy || !tauriAvailable}
          onchange={(checked) => void toggleNotifications(checked)}
        />
      {/key}
    </div>
    {#if !tauriAvailable}
      <p class="note" data-testid="notifications-unsupported">
        Desktop notifications are available in the desktop app.
      </p>
    {/if}
    {#if notifications.permission === 'denied'}
      <div data-testid="notifications-denied">
        <Callout tone="warn" title="Notification permission denied">
          Desktop notifications are blocked. Allow notifications for Gullbúr Enclave in your system
          settings, then switch this on again.
        </Callout>
      </div>
    {/if}
  </Card>

  <Card title={TOR_CARD_TITLE} lede={TOR_CARD_LEDE}>
    <div class="tor-toggle" data-testid="tor-toggle">
      {#key `tor:${torEnabled}:${torRevision}`}
        <Switch
          id="tor-enabled-switch"
          label={TOR_TOGGLE_LABEL}
          description={TOR_TOGGLE_HELP}
          checked={torEnabled}
          disabled={torBusy || torLoading || !tor}
          onchange={(checked) => void toggleTor(checked)}
        />
      {/key}
    </div>
    {#if torError}
      <div data-testid="tor-error">
        <Callout tone={torError.tone} title={torError.title}>
          <p>{torError.message}</p>
          {#if torError.action}
            <a class="action-link" href={torError.action.href} data-testid="tor-error-action">
              {torError.action.label}
            </a>
          {/if}
        </Callout>
      </div>
    {/if}
    {#if torLoadError}
      <div data-testid="tor-load-error">
        <Callout tone="error" title={TOR_LOAD_ERROR_TITLE}>{torLoadError}</Callout>
      </div>
    {/if}
    {#if tor}
      <div data-testid="tor-state">
        <dl class="tor-status" data-testid="tor-status">
          <div class="tor-row">
            <dt>Enabled</dt>
            <dd data-testid="tor-enabled-value">
              <Badge tone={tor.enabled ? 'accent' : 'neutral'} label={tor.enabled ? 'On' : 'Off'} />
              <span>{tor.enabled ? 'Tor preference on' : 'Tor preference off'}</span>
            </dd>
          </div>
          <div class="tor-row">
            <dt>Wired</dt>
            <dd data-testid="tor-wired">
              <Badge tone={tor.wired ? 'verified' : 'warn'} label={tor.wired ? 'Yes' : 'No'} />
              <span>
                {tor.wired
                  ? 'Proxy routing compiled in — plugin HTTP clients accept a SOCKS5 proxy.'
                  : 'Proxy routing is not compiled into this build.'}
              </span>
            </dd>
          </div>
          <div class="tor-row">
            <dt>Proxy</dt>
            <dd data-testid="tor-proxy">
              {#if tor.enabled}
                <code class="mono">{tor.proxy || 'Not reported'}</code>
              {:else}
                <span>None (direct connection)</span>
              {/if}
            </dd>
          </div>
          <div class="tor-row">
            <dt>Daemon</dt>
            <dd data-testid="tor-daemon">
              <Badge
                tone={tor.daemon_running ? 'verified' : 'warn'}
                label={tor.daemon_running ? 'Running' : 'Not running'}
              />
              <span>
                {#if tor.daemon_running}
                  {TOR_DAEMON_RUNNING_TEXT}
                {:else if tor.last_error}
                  {TOR_DAEMON_ERROR_PREFIX}{tor.last_error}
                {:else}
                  {TOR_DAEMON_MISSING_TEXT}
                {/if}
              </span>
            </dd>
          </div>
        </dl>
      </div>
      <p class="tor-copy" data-testid="tor-copy">{torCopy}</p>
      {#if tor.enabled && !tor.daemon_running}
        <div data-testid="tor-daemon-warning">
          <Callout tone="warn" title="Tor daemon not ready">
            Proxied requests will fail until a Tor daemon is listening on the configured SOCKS port.
          </Callout>
        </div>
      {/if}
    {/if}
    <div class="actions">
      <Button
        variant="secondary"
        label="Refresh Tor status"
        icon="refresh"
        busy={torLoading}
        onclick={() => void loadTor()}
      />
    </div>
  </Card>

  <Card title="IPC connection" lede="WebSocket link to the local vault service.">
    <div class="status-line" data-testid="ipc-status">
      <Badge
        tone={vault.connected ? 'verified' : 'warn'}
        label={vault.connected ? 'Connected' : 'Disconnected'}
      />
      <span>{vault.vaultStatus || (vault.connected ? 'Connected' : 'Disconnected')}</span>
    </div>
    <div class="actions">
      <Button
        variant="secondary"
        label="Reconnect"
        icon="refresh"
        busy={connecting}
        onclick={() => void reconnect()}
      />
    </div>
    {#if connectError}
      <Callout tone="error" title="Reconnect failed">{connectError}</Callout>
    {/if}
  </Card>

  <Card title="About" lede="Build identity and license.">
    <dl class="about" data-testid="about">
      <div class="about-row">
        <dt>Application</dt>
        <dd>{APP_NAME}</dd>
      </div>
      <div class="about-row">
        <dt>Version</dt>
        <dd data-testid="about-version">{version}</dd>
      </div>
      <div class="about-row">
        <dt>License</dt>
        <dd>{APP_LICENSE}</dd>
      </div>
    </dl>
    <p class="note" data-testid="about-note">
      Gullbúr Enclave is beta software under active development. Test networks are always safe to
      use; do not store personal funds on mainnet yet.
    </p>
  </Card>
</div>

<style>
  .diagnostics-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .actions {
    display: flex;
    gap: var(--g-space-8);
    flex-wrap: wrap;
  }
  .status-line {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex-wrap: wrap;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .report {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .tor-toggle {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .notifications-toggle {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .tor-status {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    margin: 0;
  }
  .tor-row {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  .tor-row dt {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .tor-row dd {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    flex-wrap: wrap;
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .tor-copy {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .mono {
    color: var(--g-text-primary);
    font-family: var(--g-font-mono);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    overflow-wrap: anywhere;
  }
  .action-link {
    display: inline-block;
    margin-block-start: var(--g-space-4);
    color: var(--g-accent);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    text-decoration: none;
  }
  .action-link:hover {
    text-decoration: underline;
  }
  .action-link:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .report-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-8);
  }
  .report-label {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .report-json {
    margin: 0;
    max-block-size: 320px;
    overflow: auto;
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    color: var(--g-text-primary);
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
  .update {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .release-link {
    color: var(--g-accent);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    text-decoration: none;
  }
  .release-link:hover {
    text-decoration: underline;
  }
  .release-link:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .about {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
    margin: 0;
  }
  .about-row {
    display: flex;
    align-items: baseline;
    gap: var(--g-space-12);
    flex-wrap: wrap;
  }
  .about-row dt {
    inline-size: 110px;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .about-row dd {
    margin: 0;
    color: var(--g-text-primary);
    font-family: var(--g-font-mono);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .note {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
</style>
