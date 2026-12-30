/**
 * Reactive mock vault store for component tests.
 *
 * Lives in a .svelte.ts file so the `$state` rune is compiled — a plain .ts
 * mock object is NOT reactive, so Svelte `$derived` values (nextIndex,
 * filteredAccounts) would go stale and tests would read wrong state.
 */
export const mockVault = $state({
  accounts: [] as any[],
  networks: [] as any[],
  selectedNetwork: 'litecoin-testnet',
  connected: true,
  initialized: true,
  testnetOnly: false,
  error: null as string | null,
  vaultStatus: 'Connected',
  theme: 'dark',
  accent: 'emerald' as string,
  authStatus: 'biometric_unlocked' as string,
  authTimeout: 30,
  authStartedAt: 0,
  showBetaWarning: false,
  torEnabled: false,
  fiatEnabled: false,
  fiatPrices: null as unknown,
  labels: {} as Record<string, string>,
  addressBook: [] as Array<Record<string, unknown>>,
});

export function resetMockVault(): void {
  mockVault.accounts = [];
  mockVault.networks = [];
  mockVault.selectedNetwork = 'litecoin-testnet';
  mockVault.connected = true;
  mockVault.initialized = true;
  mockVault.testnetOnly = false;
  mockVault.error = null;
  mockVault.vaultStatus = 'Connected';
  mockVault.theme = 'dark';
  mockVault.accent = 'emerald';
  mockVault.authStatus = 'biometric_unlocked';
  mockVault.authTimeout = 30;
  mockVault.authStartedAt = 0;
  mockVault.showBetaWarning = false;
  mockVault.torEnabled = false;
  mockVault.fiatEnabled = false;
  mockVault.fiatPrices = null;
  mockVault.labels = {};
  mockVault.addressBook = [];
}
