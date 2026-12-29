import { describe, it, expect, vi, beforeEach } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { biometricUnlockVault, checkForUpdates, decodeQr, decodeQrBitmap, generateDebugReport } from './platform';
import { qrMatrix, qrRgba } from './receive/qr';

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }));

const invokeMock = vi.mocked(invoke);

beforeEach(() => {
  invokeMock.mockReset();
});

describe('platform — Tauri command wrappers', () => {
  it('biometricUnlockVault invokes biometric_unlock_vault and returns its result', async () => {
    invokeMock.mockResolvedValue({
      initialized: true,
      connected: true,
      tor_enabled: false,
      active_plugins: ['btc', 'evm', 'ltc', 'xmr'],
      capability: 'tok-1',
    });
    const result = await biometricUnlockVault();
    expect(invokeMock).toHaveBeenCalledWith('biometric_unlock_vault');
    expect(result.capability).toBe('tok-1');
  });

  it('generateDebugReport invokes generate_debug_report', async () => {
    const report = {
      version: '1.0.0-beta.1',
      os: 'linux',
      arch: 'x86_64',
      build_date: '1',
      plugins: [],
      accounts: [],
      env_config: { testnet_only: true, tor_enabled: false, auto_lock_seconds: 30 },
      recent_crashes: [],
    };
    invokeMock.mockResolvedValue(report);
    const result = await generateDebugReport();
    expect(invokeMock).toHaveBeenCalledWith('generate_debug_report');
    expect(result.version).toBe('1.0.0-beta.1');
  });

  it('checkForUpdates invokes check_for_updates', async () => {
    invokeMock.mockResolvedValue({
      local_version: '1.0.0-beta.1',
      latest_version: '1.0.0-beta.2',
      up_to_date: false,
      release_url: 'https://example.com/release',
      release_notes: 'notes',
      prerelease: true,
      error: null,
    });
    const result = await checkForUpdates();
    expect(invokeMock).toHaveBeenCalledWith('check_for_updates');
    expect(result.up_to_date).toBe(false);
  });
});

describe('platform — jsQR decode helper', () => {
  it('decodes a rendered QR bitmap back to its payload', () => {
    const address = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
    const rgba = qrRgba(qrMatrix(address));
    expect(decodeQr(rgba.data, rgba.width, rgba.height)).toBe(address);
    expect(decodeQrBitmap(rgba)).toBe(address);
  });

  it('returns null for a blank bitmap and invalid dimensions', () => {
    const blank = new Uint8ClampedArray(64 * 64 * 4).fill(255);
    expect(decodeQr(blank, 64, 64)).toBeNull();
    expect(decodeQr(blank, 0, 64)).toBeNull();
    expect(decodeQrBitmap({ data: blank, width: 64, height: 0 })).toBeNull();
  });
});
