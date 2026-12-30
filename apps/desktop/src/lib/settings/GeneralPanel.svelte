<script lang="ts">
  /**
   * General &amp; Appearance settings panel.
   *
   * Real controls wired to the lean preference store (`lib/theme.svelte.ts`):
   * theme (dark / light), accent preset (5 swatches) and motion preference.
   * Selection is persisted in localStorage `gullbur_ui_prefs` and applied to
   * `<html data-theme data-accent data-motion>`.
   *
   * Also hosts the opt-in fiat price display switch: reads
   * `vault.get_fiat_settings` (Open), toggles via `vault.set_fiat_enabled`
   * (Protected), and shows the cached snapshot provenance (`CoinGecko · age`,
   * fetched_at, stale marker) from `vault.get_fiat_prices` (Open). No price
   * is requested while the toggle is off.
   */
  import { onMount } from 'svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import Card from '$lib/ui/Card.svelte';
  import Segmented from '$lib/ui/Segmented.svelte';
  import Switch from '$lib/ui/Switch.svelte';
  import { describeIpcError, type UserFacingError } from '$lib/errors';
  import {
    ACCENT_PRESETS,
    MOTION_PREFS,
    THEME_MODES,
    setAccent,
    setMotion,
    setTheme,
    uiPrefs,
    type AccentPreset,
    type MotionPref,
    type ThemeMode,
  } from '$lib/theme.svelte';
  import {
    getFiatPrices,
    getFiatSettings,
    setFiatEnabled as setFiatEnabledBackend,
    vault,
  } from '$lib/vault.svelte';
  import type { FiatPricesResponse } from '$lib/types';
  import {
    fiatProvenance,
    formatFiatTimestamp,
    hasUsableFiat,
    isFiatStale,
  } from '$lib/fiat';
  import {
    FIAT_CARD_LEDE,
    FIAT_CARD_TITLE,
    FIAT_DISABLED_COPY,
    FIAT_ENABLED_COPY,
    FIAT_NO_PRICES_COPY,
    FIAT_STALE_LABEL,
    FIAT_TOGGLE_HELP,
    FIAT_TOGGLE_LABEL,
  } from './settingsModel';

  const THEME_OPTIONS = THEME_MODES.map((value) => ({
    value,
    label: value === 'dark' ? 'Dark' : 'Light',
  }));

  const MOTION_OPTIONS = MOTION_PREFS.map((value) => ({
    value,
    label: value === 'normal' ? 'Normal' : value === 'reduced' ? 'Reduced' : 'Expressive',
  }));

  const ACCENT_LABELS: Record<AccentPreset, string> = {
    indigo: 'Indigo',
    emerald: 'Emerald',
    amber: 'Amber',
    cyan: 'Cyan',
    rose: 'Rose',
  };

  let theme = $state<ThemeMode>(uiPrefs.theme);
  let motion = $state<MotionPref>(uiPrefs.motion);
  let accent = $state<AccentPreset>(uiPrefs.accent);

  let fiatEnabled = $state(false);
  let fiatSettingsLoaded = $state(false);
  let fiatBusy = $state(false);
  let fiatRevision = $state(0);
  let fiatError = $state<UserFacingError | null>(null);
  let fiatPrices = $state<FiatPricesResponse | null>(null);
  let nowSeconds = $state(Math.floor(Date.now() / 1000));

  let fiatProvenanceText = $derived(
    fiatPrices ? fiatProvenance(fiatPrices, nowSeconds) : '',
  );
  let fiatStale = $derived(isFiatStale(fiatPrices, nowSeconds));
  let fiatTimestamp = $derived(fiatPrices ? formatFiatTimestamp(fiatPrices.fetched_at) : '');
  let fiatAvailable = $derived(hasUsableFiat(fiatPrices));

  $effect(() => {
    if (theme !== uiPrefs.theme) setTheme(theme);
  });

  $effect(() => {
    if (motion !== uiPrefs.motion) setMotion(motion);
  });

  function chooseAccent(preset: AccentPreset): void {
    accent = preset;
    setAccent(preset);
  }

  async function loadFiatPrices(force = false): Promise<void> {
    try {
      fiatPrices = await getFiatPrices(force);
      nowSeconds = Math.floor(Date.now() / 1000);
    } catch {
      // Price loading is non-fatal; keep the last snapshot / empty state.
    }
  }

  async function loadFiat(): Promise<void> {
    if (!vault.connected) {
      fiatSettingsLoaded = true;
      return;
    }
    try {
      const settings = await getFiatSettings();
      fiatEnabled = settings.enabled === true;
      fiatSettingsLoaded = true;
      if (fiatEnabled) await loadFiatPrices(false);
    } catch (e) {
      fiatSettingsLoaded = true;
      fiatError = describeIpcError(e);
    }
  }

  async function toggleFiat(next: boolean): Promise<void> {
    if (fiatBusy) return;
    fiatBusy = true;
    fiatError = null;
    try {
      const settings = await setFiatEnabledBackend(next);
      fiatEnabled = settings.enabled === true;
      if (fiatEnabled) {
        await loadFiatPrices(false);
      } else {
        fiatPrices = null;
      }
    } catch (e) {
      fiatError = describeIpcError(e);
      // Re-sync the switch with the unchanged backend preference.
      fiatRevision += 1;
    } finally {
      fiatBusy = false;
    }
  }

  onMount(() => {
    void loadFiat();
  });
</script>

<div class="general-panel" data-testid="general-panel">
  <Card
    title="Appearance"
    lede="Theme, accent and motion are saved on this device and applied immediately."
  >
    <div class="row" data-testid="theme-control">
      <div class="row-copy">
        <p class="row-label">Theme</p>
        <p class="row-help">Dark is the default; Light uses the ratified light palette.</p>
      </div>
      <Segmented options={THEME_OPTIONS} bind:value={theme} ariaLabel="Theme" />
    </div>

    <div class="row row-accent" data-testid="accent-control">
      <div class="row-copy">
        <p class="row-label">Accent</p>
        <p class="row-help" data-testid="accent-current">
          Current accent: {ACCENT_LABELS[accent]}
        </p>
      </div>
      <div class="swatches" role="radiogroup" aria-label="Accent preset">
        {#each ACCENT_PRESETS as preset (preset)}
          <button
            type="button"
            role="radio"
            class="swatch"
            class:active={accent === preset}
            aria-checked={accent === preset ? 'true' : 'false'}
            aria-label={`${ACCENT_LABELS[preset]} accent`}
            title={ACCENT_LABELS[preset]}
            data-accent={preset}
            data-testid={`accent-${preset}`}
            tabindex={accent === preset ? 0 : -1}
            onclick={() => chooseAccent(preset)}
          ></button>
        {/each}
      </div>
    </div>

    <div class="row" data-testid="motion-control">
      <div class="row-copy">
        <p class="row-label">Motion</p>
        <p class="row-help">
          Reduced suppresses non-essential choreography; Expressive lengthens transitions.
        </p>
      </div>
      <Segmented options={MOTION_OPTIONS} bind:value={motion} ariaLabel="Motion" />
    </div>
  </Card>

  <Card title={FIAT_CARD_TITLE} lede={FIAT_CARD_LEDE}>
    <div class="row fiat-row" data-testid="fiat-control">
      <div class="row-copy">
        <p class="row-label">{FIAT_TOGGLE_LABEL}</p>
        <p class="row-help" data-testid="fiat-toggle-help">{FIAT_TOGGLE_HELP}</p>
      </div>
      {#key fiatRevision}
        <Switch
          id="fiat-enabled-switch"
          label={FIAT_TOGGLE_LABEL}
          checked={fiatEnabled}
          disabled={fiatBusy || !fiatSettingsLoaded}
          onchange={(checked) => void toggleFiat(checked)}
        />
      {/key}
    </div>

    <div class="fiat-status" data-testid="fiat-status" aria-live="polite">
      {#if fiatEnabled}
        <p class="row-help" data-testid="fiat-enabled-copy">{FIAT_ENABLED_COPY}</p>
        {#if fiatProvenanceText}
          <p class="fiat-provenance" data-testid="fiat-provenance">
            <span>{fiatProvenanceText}</span>
            {#if fiatStale}
              <Badge tone="warn" label={FIAT_STALE_LABEL} />
            {/if}
          </p>
          {#if fiatTimestamp}
            <p class="fiat-timestamp" data-testid="fiat-fetched-at">
              Fetched {fiatTimestamp}
            </p>
          {/if}
          {#if fiatAvailable}
            <p class="fiat-note" data-testid="fiat-available">
              Approximate USD values are shown under balances on Home.
            </p>
          {/if}
        {:else}
          <p class="row-help" data-testid="fiat-no-prices">{FIAT_NO_PRICES_COPY}</p>
        {/if}
      {:else}
        <p class="row-help" data-testid="fiat-disabled-copy">{FIAT_DISABLED_COPY}</p>
      {/if}
    </div>

    {#if fiatError}
      <div data-testid="fiat-error">
        <Callout tone={fiatError.tone} title={fiatError.title}>
          <p>{fiatError.message}</p>
          {#if fiatError.action}
            <a class="action-link" href={fiatError.action.href} data-testid="fiat-error-action">
              {fiatError.action.label}
            </a>
          {/if}
        </Callout>
      </div>
    {/if}
  </Card>

  <Card title="Session" lede="Auto-lock is managed by the vault engine.">
    <p class="row-help" data-testid="general-autolock-note">
      The engine locks an idle session after 30 seconds. A configurable timeout is not exposed in
      this build.
    </p>
  </Card>
</div>

<style>
  .general-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-16);
    flex-wrap: wrap;
  }
  .row-accent {
    align-items: flex-start;
  }
  .row-copy {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .row-label {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  .row-help {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .fiat-status {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  .fiat-provenance {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  .fiat-timestamp,
  .fiat-note {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .action-link {
    color: var(--g-accent);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    text-decoration: none;
  }
  .action-link:hover {
    color: var(--g-accent-hover);
  }
  .action-link:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .swatches {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
  }
  .swatch {
    inline-size: var(--g-space-24);
    block-size: var(--g-space-24);
    padding: 0;
    border: 2px solid var(--g-hairline);
    border-radius: var(--g-radius-xl);
    background: var(--g-accent);
    cursor: pointer;
    transition:
      border-color var(--g-dur-fast) var(--g-ease-std),
      transform var(--g-dur-fast) var(--g-ease-std);
  }
  .swatch:hover {
    transform: translateY(-1px);
  }
  .swatch.active {
    border-color: var(--g-text-primary);
  }
  .swatch:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
</style>
