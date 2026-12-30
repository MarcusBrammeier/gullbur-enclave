import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

const mocks = vi.hoisted(() => ({
  mockVault: {
    networks: [] as Array<Record<string, unknown>>,
    accounts: [] as Array<Record<string, unknown>>,
  },
  ledgerStatusMock: vi.fn(),
  ledgerImportEvmAccountMock: vi.fn(),
  pushInfoMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  ledgerStatus: mocks.ledgerStatusMock,
  ledgerImportEvmAccount: mocks.ledgerImportEvmAccountMock,
}));

vi.mock('$lib/toasts.svelte', () => ({ pushInfo: mocks.pushInfoMock }));

import LedgerPanel from './LedgerPanel.svelte';
import {
  LEDGER_DEVICE_SIGNING_NOTE,
  LEDGER_HARDWARE_BADGE,
  LEDGER_L2_NOTE,
  LEDGER_LIVE_PATH,
  LEDGER_NONE_IMPORTED_TEXT,
} from './ledgerModel';

const NETWORKS = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', decimals: 8, is_testnet: false },
  { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', decimals: 18, is_testnet: false },
  { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', decimals: 18, is_testnet: true },
];

const HARDWARE_ACCOUNT = {
  id: 'hw:ledger:0x3333333333333333333333333333333333333333',
  network: 'ethereum',
  address: '0x3333333333333333333333333333333333333333',
  index: 0,
  label: 'Ledger 1',
  balance: null,
  hardware: { kind: 'ledger', path: "m/44'/60'/0'/0/0", pubkey: '04' },
};

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

beforeEach(() => {
  mocks.mockVault.networks = NETWORKS;
  mocks.mockVault.accounts = [];
  mocks.ledgerStatusMock.mockReset();
  mocks.ledgerStatusMock.mockResolvedValue({ available: true, kind: 'ledger' });
  mocks.ledgerImportEvmAccountMock.mockReset();
  mocks.ledgerImportEvmAccountMock.mockResolvedValue({
    ...HARDWARE_ACCOUNT,
    address: '0x4444444444444444444444444444444444444444',
    id: 'hw:ledger:0x4444444444444444444444444444444444444444',
  });
  mocks.pushInfoMock.mockReset();
});

afterEach(() => {
  cleanup();
});

describe('LedgerPanel — probe states', () => {
  it('probes on mount, shows probing then connected with the L2 read-only note', async () => {
    const pending = deferred<{ available: boolean; kind: 'ledger' }>();
    mocks.ledgerStatusMock.mockReturnValueOnce(pending.promise);
    const { getByTestId, queryByTestId } = render(LedgerPanel);

    expect(getByTestId('ledger-probing')).toBeInTheDocument();
    expect(getByTestId('ledger-l2-note').textContent).toContain(LEDGER_L2_NOTE);
    expect(getByTestId('ledger-l2-note').textContent).toContain(LEDGER_DEVICE_SIGNING_NOTE);

    await act(async () => {
      pending.resolve({ available: true, kind: 'ledger' });
      await flush();
    });

    expect(queryByTestId('ledger-probing')).toBeNull();
    expect(getByTestId('ledger-available').textContent).toContain('Device connected');
    expect(mocks.ledgerStatusMock).toHaveBeenCalledTimes(1);
  });

  it('shows unavailable guidance and allows re-checking the device', async () => {
    mocks.ledgerStatusMock.mockResolvedValue({ available: false, kind: 'ledger' });
    const { getByTestId, getByRole, queryByTestId } = render(LedgerPanel);
    await flush();

    expect(getByTestId('ledger-unavailable').textContent).toContain('No Ledger detected');
    expect(getByTestId('ledger-unavailable').textContent).toContain('open the Ethereum app');
    expect(queryByTestId('ledger-network')).toBeNull();

    await fireEvent.click(getByRole('button', { name: 'Check device' }));
    await flush();
    expect(mocks.ledgerStatusMock).toHaveBeenCalledTimes(2);
  });

  it('surfaces a probe error with the backend message', async () => {
    mocks.ledgerStatusMock.mockRejectedValue(new Error('Ledger device error: hidraw unavailable'));
    const { getByTestId } = render(LedgerPanel);
    await flush();

    expect(getByTestId('ledger-probe-error').textContent).toContain('hidraw unavailable');
  });
});

describe('LedgerPanel — EVM import', () => {
  it('imports with the Ledger Live path, display flag and label', async () => {
    const { getByRole, getByTestId, getByLabelText } = render(LedgerPanel);
    await flush();

    await fireEvent.click(getByRole('switch', { name: /Confirm on device screen/ }));
    await fireEvent.input(getByLabelText('Label (optional)'), { target: { value: 'Treasury' } });
    await fireEvent.click(getByRole('button', { name: 'Import Address' }));
    await flush();

    expect(mocks.ledgerImportEvmAccountMock).toHaveBeenCalledWith({
      network: 'ethereum',
      path: LEDGER_LIVE_PATH,
      display: true,
      label: 'Treasury',
    });
    expect(mocks.pushInfoMock).toHaveBeenCalledWith('Account added');
    expect(getByTestId('ledger-imported').textContent).toContain('Address imported');
  });

  it('supports the custom derivation path and passes it through', async () => {
    const { getByRole, getByLabelText, getByTestId } = render(LedgerPanel);
    await flush();

    await fireEvent.change(getByLabelText('Derivation path'), { target: { value: 'custom' } });
    await flush();
    const custom = getByLabelText('Custom derivation path');
    await fireEvent.input(custom, { target: { value: "m/44'/60'/1'/0/0" } });
    await flush();

    expect(getByTestId('ledger-resolved-path').textContent).toContain("m/44'/60'/1'/0/0");
    await fireEvent.click(getByRole('button', { name: 'Import Address' }));
    await flush();

    expect(mocks.ledgerImportEvmAccountMock).toHaveBeenCalledWith({
      network: 'ethereum',
      path: "m/44'/60'/1'/0/0",
      display: false,
      label: undefined,
    });
  });

  it('shows an import error for duplicate or device failures and keeps the form', async () => {
    mocks.ledgerImportEvmAccountMock.mockRejectedValue(new Error('account already exists'));
    const { getByRole, getByTestId } = render(LedgerPanel);
    await flush();

    await fireEvent.click(getByRole('button', { name: 'Import Address' }));
    await flush();

    expect(getByTestId('ledger-error').textContent.toLowerCase()).toContain('already exists');
    expect(mocks.pushInfoMock).not.toHaveBeenCalled();
  });

  it('shows a no-EVM-networks hint when only non-EVM networks exist', async () => {
    mocks.mockVault.networks = [NETWORKS[0]];
    const { getByTestId } = render(LedgerPanel);
    await flush();
    expect(getByTestId('ledger-no-evm').textContent).toContain('No EVM networks');
  });
});

describe('LedgerPanel — imported account list', () => {
  it('lists hardware accounts with the read-only L2 badge and account link', async () => {
    mocks.mockVault.accounts = [HARDWARE_ACCOUNT];
    const { getByTestId, queryByTestId } = render(LedgerPanel);
    await flush();

    expect(queryByTestId('ledger-none')).toBeNull();
    const row = getByTestId('ledger-account-row');
    expect(row.textContent).toContain('Ledger 1');
    expect(row.textContent).toContain(LEDGER_HARDWARE_BADGE);
    expect(row.textContent).toContain(HARDWARE_ACCOUNT.address);
    expect(row.textContent).toContain("m/44'/60'/0'/0/0");
    const link = getByTestId('ledger-account-link');
    expect(link.getAttribute('href')).toBe(
      `/account?id=${encodeURIComponent(HARDWARE_ACCOUNT.id)}`,
    );
  });

  it('shows the empty list message when no Ledger accounts are imported', async () => {
    const { getByTestId } = render(LedgerPanel);
    await flush();
    expect(getByTestId('ledger-none').textContent).toBe(LEDGER_NONE_IMPORTED_TEXT);
  });
});
