<script lang="ts">
  /**
   * Home / Dashboard route (P1b).
   *
   * Owns data loading: connect (if needed), refresh balances on mount, recent
   * activity preview (latest 4 across accounts), per-chain retry, Refresh and
   * the Add Account callback. Cold start stays in `loading` until the first
   * balance pass resolves so WalletHome paints skeletons instead of the old
   * "Offline" + "No funds yet" lie.
   */
  import { onMount } from 'svelte';
  import WalletHome from '$lib/wallet/WalletHome.svelte';
  import {
    chainFamily,
    chainGroupsFromVault,
    recentActivityFromHistories,
    sampleChainGroups,
    sampleRecentActivity,
    type ChainGroup,
    type RecentActivityItem,
  } from '$lib/wallet/walletModel';
  import {
    connect,
    getFiatPrices,
    getFiatSettings,
    getTransactionHistory,
    refreshBalances,
    refreshLabels,
    refreshNetworkBalance,
    vault,
  } from '$lib/vault.svelte';
  import type { FiatPricesResponse } from '$lib/types';
  import { describeIpcErrorMessage } from '$lib/errors';
  import { DEMO_BUILD } from '$lib/demo/env';

  type ForcedMode = '' | 'default' | 'empty' | 'loading' | 'error' | 'offline';

  const CONNECT_ERROR_TEXT =
    'We couldn’t reach the vault. Check that the app is running, then try again.';

  // Screenshot/deep-link harness — dev or compile-time demo build only.
  const HARNESS = import.meta.env.DEV || DEMO_BUILD;
  const query =
    HARNESS && typeof window !== 'undefined'
      ? new URLSearchParams(window.location.search)
      : null;
  const rawWallet = query?.get('wallet') ?? '';
  const forced: ForcedMode = (
    ['default', 'empty', 'loading', 'error', 'offline'] as const
  ).includes(rawWallet as ForcedMode)
    ? (rawWallet as ForcedMode)
    : '';
  const fieldOff = query?.get('field') === 'off';

  const SAMPLE_TIME = '14:02';

  function clockNow(): string {
    const d = new Date();
    return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  }

  let loading = $state(!forced || forced === 'loading');
  let busy = $state(false);
  let lastUpdated = $state(forced ? SAMPLE_TIME : '');
  let connectError = $state<string | null>(forced === 'error' ? CONNECT_ERROR_TEXT : null);
  let recent = $state<RecentActivityItem[]>([]);
  let recentLoading = $state(false);

  let groups = $derived.by((): ChainGroup[] | null => {
    if (forced) {
      if (forced === 'loading') return null;
      if (forced === 'empty') return chainGroupsFromVault([], [], null);
      return sampleChainGroups(SAMPLE_TIME);
    }
    if (loading) return null;
    return chainGroupsFromVault(
      vault.networks,
      vault.accounts,
      lastUpdated || null,
      vault.labels ?? {},
    );
  });

  let forcedRecent = $derived<RecentActivityItem[]>(
    forced === 'empty' || forced === 'error' || forced === 'loading' ? [] : sampleRecentActivity(),
  );
  let shownRecent = $derived(forced ? forcedRecent : recent);
  let shownRecentLoading = $derived(forced ? false : recentLoading);

  let offline = $derived(
    forced === 'offline' || (!forced && !loading && !vault.connected && !connectError),
  );

  // Opt-in fiat display: only when the user enabled it and the backend
  // returned a usable snapshot. Disabled/unavailable hides everything.
  let fiatSnapshot = $derived.by((): FiatPricesResponse | null => {
    if (forced) return null;
    if (!vault.fiatEnabled) return null;
    const snapshot = vault.fiatPrices;
    if (!snapshot || !snapshot.enabled) return null;
    return snapshot;
  });

  async function refreshFiat(force = false): Promise<void> {
    if (!vault.connected) return;
    try {
      const settings = await getFiatSettings();
      if (!settings.enabled) return;
      await getFiatPrices(force);
    } catch {
      // Fiat prices are opt-in and non-fatal; hide on failure.
    }
  }

  async function loadRecent(): Promise<void> {
    if (!vault.connected) {
      recent = [];
      return;
    }
    recentLoading = true;
    try {
      const accounts = [...vault.accounts];
      const entries = await Promise.all(
        accounts.map(async (account) => {
          try {
            const transactions = await getTransactionHistory(account.address, account.network, 4);
            return { account, transactions };
          } catch {
            return { account, transactions: [] };
          }
        }),
      );
      recent = recentActivityFromHistories(entries, 4);
    } catch {
      recent = [];
    } finally {
      recentLoading = false;
    }
  }

  onMount(() => {
    if (forced) return;
    let cancelled = false;
    void (async () => {
      loading = true;
      connectError = null;
      try {
        if (!vault.connected) await connect();
        if (cancelled) return;
        if (!vault.connected) {
          connectError = CONNECT_ERROR_TEXT;
          loading = false;
          return;
        }
        await refreshBalances();
        if (cancelled) return;
        await refreshLabels();
        if (cancelled) return;
        await refreshFiat();
        if (cancelled) return;
        lastUpdated = clockNow();
        loading = false;
        void loadRecent();
      } catch (e) {
        if (cancelled) return;
        connectError = describeIpcErrorMessage(e, { action: 'general' });
        loading = false;
      }
    })();
    return () => {
      cancelled = true;
    };
  });

  async function handleRefresh(): Promise<void> {
    if (busy) return;
    busy = true;
    connectError = null;
    try {
      if (!vault.connected) await connect();
      if (vault.connected) {
        await refreshBalances();
        await refreshLabels();
        await refreshFiat(true);
        lastUpdated = clockNow();
        await loadRecent();
      } else {
        connectError = CONNECT_ERROR_TEXT;
      }
    } catch (e) {
      connectError = describeIpcErrorMessage(e, { action: 'general' });
    } finally {
      busy = false;
    }
  }

  async function handleRetry(chain: string): Promise<void> {
    if (!vault.connected) {
      await handleRefresh();
      return;
    }
    try {
      const networkIds = vault.networks
        .map((network) => network.id)
        .filter((id) => chainFamily(id) === chain);
      if (networkIds.length > 0) {
        await Promise.all(networkIds.map((id) => refreshNetworkBalance(id)));
      } else {
        await refreshBalances();
      }
      lastUpdated = clockNow();
    } catch (e) {
      connectError = describeIpcErrorMessage(e, { action: 'general' });
    }
  }

  function handleAccountAdded(): void {
    void (async () => {
      if (!vault.connected) return;
      await refreshBalances();
      lastUpdated = clockNow();
      await loadRecent();
    })();
  }
</script>

<WalletHome
  {groups}
  {loading}
  {offline}
  {lastUpdated}
  {busy}
  error={connectError}
  testnetOnly={vault.testnetOnly}
  recent={shownRecent}
  recentLoading={shownRecentLoading}
  fiat={fiatSnapshot}
  onretry={handleRetry}
  onrefresh={handleRefresh}
  onaccountadded={handleAccountAdded}
  fieldActive={!fieldOff}
/>
