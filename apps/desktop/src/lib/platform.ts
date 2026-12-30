/**
 * Platform helpers for the live SvelteKit tree.
 *
 * These are the small non-UI pieces rescued from the deleted legacy tree
 * (QrScanner, LockScreen, DebugReport, UpdateBanner) before P0a removed it.
 * The Tauri command names and return shapes mirror `src-tauri/src/commands.rs`
 * exactly so the later Settings/Diagnostics, Update check and Lock screens can
 * call them without rediscovering the contract:
 *
 *   - `biometric_unlock_vault`  → `VaultStatus` + `capability` token
 *   - `generate_debug_report`   → `DebugReport`
 *   - `check_for_updates`       → `UpdateCheckResult` (`UpdateInfo`)
 *
 * Every Tauri call uses a dynamic import of `@tauri-apps/api/core` (same
 * pattern as the vault store and lock route) so importing this module in a
 * browser/demo build stays side-effect free.
 */
import jsQR from 'jsqr';

// ── QR scanning (jsQR) ───────────────────────────────────────────────────────

/** RGBA bitmap accepted by `decodeQr` (camera frame / canvas ImageData). */
export interface QrBitmap {
  data: Uint8ClampedArray;
  width: number;
  height: number;
}

/**
 * Decode a QR code from an RGBA bitmap with jsQR.
 *
 * Returns the trimmed payload text, or `null` when no code was found / the
 * payload is empty. This is the pure decode step of the deleted
 * `QrScanner.svelte`; camera capture and the scan loop belong to the UI layer.
 */
export function decodeQr(data: Uint8ClampedArray, width: number, height: number): string | null {
  if (!data || width <= 0 || height <= 0) return null;
  const code = jsQR(data, width, height);
  const text = code?.data?.trim();
  return text ? text : null;
}

/** Convenience wrapper accepting a `{data, width, height}` bitmap object. */
export function decodeQrBitmap(bitmap: QrBitmap): string | null {
  return decodeQr(bitmap.data, bitmap.width, bitmap.height);
}

// ── Tauri: biometric unlock ───────────────────────────────────────────────────

/** Result of the `biometric_unlock_vault` Tauri command (`VaultStatus`). */
export interface BiometricUnlockResult {
  initialized: boolean;
  connected: boolean;
  tor_enabled: boolean;
  active_plugins: string[];
  /** Per-call capability token minted by the unlocked vault. */
  capability?: string | null;
}

/**
 * Prompt for biometric (Touch ID / fingerprint) verification and unlock the
 * vault. Callers should store `capability` and set the auth status themselves
 * (same contract the lock route uses for `password_unlock_vault`).
 */
export async function biometricUnlockVault(): Promise<BiometricUnlockResult> {
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<BiometricUnlockResult>('biometric_unlock_vault');
}

// ── Tauri: diagnostics report ────────────────────────────────────────────────

/** Privacy-safe diagnostics report returned by `generate_debug_report`. */
export interface DebugReport {
  version: string;
  os: string;
  arch: string;
  build_date: string;
  plugins: { id: string; name: string; networks: string[]; capabilities: string[] }[];
  accounts: { network: string; address: string; path: string | null }[];
  env_config: { testnet_only: boolean; tor_enabled: boolean; auto_lock_seconds: number };
  recent_crashes: Record<string, unknown>[];
}

/**
 * Generate the diagnostics report (never includes seed phrase, private keys or
 * balances). Uses the Rust command name `generate_debug_report` unchanged.
 */
export async function generateDebugReport(): Promise<DebugReport> {
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<DebugReport>('generate_debug_report');
}

// ── Tauri: update check ──────────────────────────────────────────────────────

/** Result of the `check_for_updates` Tauri command (`UpdateCheckResult`). */
export interface UpdateInfo {
  local_version: string;
  latest_version: string;
  up_to_date: boolean;
  release_url: string | null;
  release_notes: string | null;
  prerelease: boolean;
  error: string | null;
}

/**
 * Query the release feed for a newer build. Non-critical: callers should
 * swallow errors (the legacy UpdateBanner logged and ignored them).
 */
export async function checkForUpdates(): Promise<UpdateInfo> {
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<UpdateInfo>('check_for_updates');
}
