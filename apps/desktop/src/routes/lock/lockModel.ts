/**
 * Pure helpers for the lock route (no DOM rendering, easy to unit-test).
 */
export const MAX_ATTEMPTS = 3;
export const RATE_LIMIT_SECONDS = 30;

/** True when running inside the Tauri webview (biometric commands only exist there). */
export function isTauriEnv(): boolean {
  if (typeof window === 'undefined') return false;
  const scope = window as unknown as { __TAURI_INTERNALS__?: unknown; __TAURI__?: unknown };
  return scope.__TAURI_INTERNALS__ !== undefined || scope.__TAURI__ !== undefined;
}

/**
 * Ask the backend whether biometric unlock is usable. `get_security_stats`
 * may expose `biometric_available` / `biometry_enabled`; when it does not we
 * fall back to the Tauri biometric plugin's `isAvailable()`. Any failure is a
 * quiet "unsupported" so the button simply stays hidden.
 */
export async function detectBiometricSupport(): Promise<boolean> {
  if (!isTauriEnv()) return false;
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    const stats = await invoke<Record<string, unknown>>('get_security_stats');
    const flag = stats?.biometric_available ?? stats?.biometry_enabled;
    if (typeof flag === 'boolean') return flag;
  } catch {
    // fall through to the plugin probe
  }
  try {
    const mod = (await import('@tauri-apps/plugin-biometric')) as unknown as {
      isAvailable?: () => Promise<boolean> | boolean;
      default?: { isAvailable?: () => Promise<boolean> | boolean };
    };
    const check = mod.isAvailable ?? mod.default?.isAvailable;
    if (typeof check === 'function') return Boolean(await check());
  } catch {
    // plugin unavailable (browser / demo build)
  }
  return false;
}

/** Backend lockout wording (kept broad because transport can strip the code). */
export function isRateLimitMessage(message: string): boolean {
  const lower = message.toLowerCase();
  return lower.includes('lockout') || lower.includes('brute') || lower.includes('too many');
}

/** Calm attempt counter shown after failures, e.g. "2 of 3 attempts left". */
export function attemptCounterText(failedAttempts: number, maxAttempts = MAX_ATTEMPTS): string {
  const remaining = Math.max(0, maxAttempts - failedAttempts);
  return `${remaining} of ${maxAttempts} attempts left`;
}
