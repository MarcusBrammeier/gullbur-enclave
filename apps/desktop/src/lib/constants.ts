/**
 * Application constants for Gullbúr Enclave Core.
 */

/**
 * Dev-only demo mode flag.
 *
 * True only in a dev/test build (`import.meta.env.DEV`) when `window.__DEMO__`
 * was explicitly set (test harness / devtools). The old `?demo=true` URL param
 * and `localStorage.gullbur_demo` production runtime switches were removed:
 * production builds can never swap in `MockIpcClient`. The shipped web demo is
 * the separate compile-time `build:demo` target (`vite.demo.config.ts` aliases
 * `vault.svelte.ts` to `lib/demo/vault.demo.svelte.ts`).
 */
export const IS_DEMO: boolean =
  import.meta.env.DEV === true &&
  typeof window !== 'undefined' &&
  (window as any).__DEMO__ === true;

/** Default IPC port for vault-core WebSocket server */
export const VAULT_IPC_PORT = 19876;
