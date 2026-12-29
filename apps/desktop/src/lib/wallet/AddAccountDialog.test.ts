import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';

const mocks = vi.hoisted(() => ({
  mockVault: {
    connected: true,
    initialized: true,
    networks: [
      { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, is_testnet: false },
      { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: false },
      { id: 'sepolia', name: 'Sepolia', symbol: 'ETH', unit: 'ETH', decimals: 18, is_testnet: true },
    ],
    accounts: [] as unknown[],
  },
  createAccountMock: vi.fn(),
  addWatchOnlyAccountMock: vi.fn(),
  validateAddressMock: vi.fn(),
  ledgerStatusMock: vi.fn(),
  ledgerImportEvmAccountMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  createAccount: mocks.createAccountMock,
  addWatchOnlyAccount: mocks.addWatchOnlyAccountMock,
  validateAddress: mocks.validateAddressMock,
  ledgerStatus: mocks.ledgerStatusMock,
  ledgerImportEvmAccount: mocks.ledgerImportEvmAccountMock,
}));

import AddAccountDialog from './AddAccountDialog.svelte';
import { clearToasts, currentToast } from '../toasts.svelte';

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

const ACCOUNT = {
  id: 'ethereum-2',
  network: 'ethereum',
  address: '0x9858EfFD232B4033E47d90003D41EC34EcaEda94',
  index: 2,
  balance: null,
};

beforeEach(() => {
  clearToasts();
  mocks.mockVault.accounts = [];
  mocks.createAccountMock.mockReset();
  mocks.addWatchOnlyAccountMock.mockReset();
  mocks.validateAddressMock.mockReset();
  mocks.ledgerStatusMock.mockReset();
  mocks.ledgerImportEvmAccountMock.mockReset();
  mocks.ledgerStatusMock.mockResolvedValue({ available: true, kind: 'ledger' });
  mocks.validateAddressMock.mockResolvedValue(true);
});

afterEach(cleanup);

async function openDialog(onadded = vi.fn()) {
  const utils = render(AddAccountDialog, { props: { open: true, onadded } });
  await flush();
  return { ...utils, onadded };
}

describe('AddAccountDialog derived tab', () => {
  it('renders nothing while closed and opens as an accessible dialog with three tabs', async () => {
    const closed = render(AddAccountDialog, { props: { open: false } });
    expect(closed.queryByRole('dialog')).toBeNull();
    cleanup();

    const { getByRole } = await openDialog();
    const dialog = getByRole('dialog', { name: 'Add Account' });
    expect(dialog).toBeInTheDocument();
    const derived = within(dialog).getByRole('radio', { name: 'Derive from Seed' });
    expect(derived).toHaveAttribute('aria-checked', 'true');
    expect(within(dialog).getByRole('radio', { name: 'Watch-Only' })).toBeInTheDocument();
    expect(within(dialog).getByRole('radio', { name: 'Ledger Hardware' })).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Network')).toBeInTheDocument();
  });

  it('auto-increments the next derivation index per network, ignoring non-derived accounts', async () => {
    mocks.mockVault.accounts = [
      { id: 'bitcoin-0', network: 'bitcoin', address: 'bc1qa', index: 0, balance: null },
      { id: 'ethereum-0', network: 'ethereum', address: '0x1', index: 0, balance: null },
      { id: 'ethereum-1', network: 'ethereum', address: '0x2', index: 1, balance: null },
      {
        id: 'watch-only:ethereum:0x9',
        network: 'ethereum',
        address: '0x9',
        index: 0,
        balance: null,
        watch_only: true,
      },
      {
        id: 'hw:ledger:0x8',
        network: 'ethereum',
        address: '0x8',
        index: 0,
        balance: null,
        hardware: { kind: 'ledger', path: "m/44'/60'/0'/0/0", pubkey: '04' },
      },
    ];
    const { getByTestId, getByLabelText } = await openDialog();

    // Default network is the first vault network (bitcoin) — index 0 used → next 1.
    expect(getByTestId('derived-next-index').textContent).toContain('1');

    const select = getByLabelText('Network') as HTMLSelectElement;
    expect(select.value).toBe('bitcoin');
    await fireEvent.change(select, { target: { value: 'ethereum' } });
    await flush();
    // ethereum has derived indices 0 and 1; watch-only/hardware never consume an index.
    expect(getByTestId('derived-next-index').textContent).toContain('2');

    await fireEvent.change(select, { target: { value: 'sepolia' } });
    await flush();
    expect(getByTestId('derived-next-index').textContent).toContain('0');
  });

  it('creates the account at the next index, notifies the parent, closes and toasts', async () => {
    mocks.mockVault.accounts = [
      { id: 'ethereum-0', network: 'ethereum', address: '0x1', index: 0, balance: null },
    ];
    mocks.createAccountMock.mockResolvedValue(ACCOUNT);
    const { getByLabelText, getByRole, queryByRole, onadded } = await openDialog();
    await fireEvent.change(getByLabelText('Network'), { target: { value: 'ethereum' } });
    await flush();

    await fireEvent.click(getByRole('button', { name: 'Create Account' }));
    await flush();

    expect(mocks.createAccountMock).toHaveBeenCalledTimes(1);
    expect(mocks.createAccountMock).toHaveBeenCalledWith('ethereum', 1);
    expect(onadded).toHaveBeenCalledWith(ACCOUNT);
    expect(queryByRole('dialog')).toBeNull();
    expect(currentToast()?.message).toBe('Account added');
  });

  it('surfaces mapped error copy and keeps the dialog open on failure', async () => {
    mocks.createAccountMock.mockRejectedValue(
      new Error('network is mainnet; disable testnet-only mode to use it'),
    );
    const { getByRole, getByTestId, queryByRole, onadded } = await openDialog();
    await fireEvent.click(getByRole('button', { name: 'Create Account' }));
    await flush();

    expect(getByTestId('derived-error').textContent).toContain('Testnet-only mode is enabled');
    expect(queryByRole('dialog')).toBeInTheDocument();
    expect(onadded).not.toHaveBeenCalled();
  });
});

describe('AddAccountDialog watch-only tab', () => {
  async function openWatchOnly() {
    const utils = await openDialog();
    await fireEvent.click(utils.getByRole('radio', { name: 'Watch-Only' }));
    await flush();
    return utils;
  }

  it('requires a valid address: validateAddress false blocks addWatchOnlyAccount', async () => {
    mocks.validateAddressMock.mockResolvedValue(false);
    const { getByLabelText, getByRole, getByTestId } = await openWatchOnly();
    await fireEvent.change(getByLabelText('Network'), { target: { value: 'ethereum' } });
    await fireEvent.input(getByLabelText('Address'), { target: { value: 'not-an-address' } });
    await fireEvent.click(getByRole('button', { name: 'Add Watch-Only Account' }));
    await flush();

    expect(mocks.validateAddressMock).toHaveBeenCalledWith('not-an-address', 'ethereum');
    expect(mocks.addWatchOnlyAccountMock).not.toHaveBeenCalled();
    expect(getByTestId('watch-only-error').textContent).toContain("isn't valid for Ethereum");
  });

  it('validates then adds the trimmed address and optional label', async () => {
    const added = {
      id: 'watch-only:ethereum:0xabc',
      network: 'ethereum',
      address: '0xabc',
      label: 'Treasury',
      index: 0,
      watch_only: true,
    };
    mocks.addWatchOnlyAccountMock.mockResolvedValue(added);
    const { getByLabelText, getByRole, queryByRole, onadded } = await openWatchOnly();
    await fireEvent.change(getByLabelText('Network'), { target: { value: 'ethereum' } });
    await fireEvent.input(getByLabelText('Address'), { target: { value: '  0xabc  ' } });
    await fireEvent.input(getByLabelText('Label (optional)'), { target: { value: ' Treasury ' } });
    await fireEvent.click(getByRole('button', { name: 'Add Watch-Only Account' }));
    await flush();

    expect(mocks.validateAddressMock).toHaveBeenCalledWith('0xabc', 'ethereum');
    expect(mocks.addWatchOnlyAccountMock).toHaveBeenCalledWith({
      network: 'ethereum',
      address: '0xabc',
      label: 'Treasury',
    });
    expect(onadded).toHaveBeenCalledWith(added);
    expect(queryByRole('dialog')).toBeNull();
  });

  it('maps duplicate-account errors to a clear message', async () => {
    mocks.addWatchOnlyAccountMock.mockRejectedValue(
      new Error('account already exists for this network and address'),
    );
    const { getByLabelText, getByRole, getByTestId } = await openWatchOnly();
    await fireEvent.input(getByLabelText('Address'), { target: { value: '0xabc' } });
    await fireEvent.click(getByRole('button', { name: 'Add Watch-Only Account' }));
    await flush();

    expect(getByTestId('watch-only-error').textContent).toContain(
      'already exists on this network',
    );
  });

  it('disables the submit button until an address is entered', async () => {
    const { getByRole } = await openWatchOnly();
    expect(getByRole('button', { name: 'Add Watch-Only Account' })).toBeDisabled();
  });
});

describe('AddAccountDialog Ledger tab', () => {
  async function openLedger() {
    const utils = await openDialog();
    await fireEvent.click(utils.getByRole('radio', { name: 'Ledger Hardware' }));
    await flush();
    return utils;
  }

  it('probes ledgerStatus when the tab opens and shows the connected import form', async () => {
    const { getByTestId, getByLabelText } = await openLedger();

    expect(mocks.ledgerStatusMock).toHaveBeenCalledTimes(1);
    expect(getByTestId('ledger-available')).toBeInTheDocument();
    expect(getByTestId('ledger-l2-note').textContent).toContain(
      'hardware signing is not implemented yet',
    );
    expect((getByLabelText('EVM Network') as HTMLSelectElement).value).toBe('ethereum');
    expect((getByLabelText('Derivation path') as HTMLSelectElement).value).toBe('live');
    expect(getByLabelText('Label (optional)')).toBeInTheDocument();
  });

  it('shows not-detected guidance and retries the probe from Check device', async () => {
    mocks.ledgerStatusMock.mockResolvedValueOnce({ available: false, kind: 'ledger' });
    const { getByTestId, getByRole, queryByRole } = await openLedger();

    expect(getByTestId('ledger-unavailable').textContent).toContain('No Ledger detected');
    expect(queryByRole('button', { name: 'Import Address' })).toBeNull();

    await fireEvent.click(getByRole('button', { name: 'Check device' }));
    await flush();
    expect(mocks.ledgerStatusMock).toHaveBeenCalledTimes(2);
    expect(getByTestId('ledger-available')).toBeInTheDocument();
  });

  it('shows probe errors with retry', async () => {
    mocks.ledgerStatusMock.mockRejectedValueOnce(new Error('Ledger device error: no device found'));
    const { getByTestId } = await openLedger();
    expect(getByTestId('ledger-probe-error').textContent).toContain('Ledger device error');
  });

  it('imports with the default Ledger Live path, network, display flag and label', async () => {
    const imported = {
      id: 'hw:ledger:0xabc',
      network: 'sepolia',
      address: '0xabc',
      path: "m/44'/60'/0'/0/0",
      label: 'My Ledger',
      index: 0,
      hardware: { kind: 'ledger', path: "m/44'/60'/0'/0/0", pubkey: '04' },
    };
    mocks.ledgerImportEvmAccountMock.mockResolvedValue(imported);
    const { getByLabelText, getByRole, getByTestId, queryByRole, onadded } = await openLedger();

    await fireEvent.change(getByLabelText('EVM Network'), { target: { value: 'sepolia' } });
    await fireEvent.input(getByLabelText('Label (optional)'), { target: { value: 'My Ledger' } });
    const display = document.getElementById('ledger-display') as HTMLInputElement;
    await fireEvent.click(display);
    await flush();
    expect(display.checked).toBe(true);
    await fireEvent.click(getByRole('button', { name: 'Import Address' }));
    await flush();

    expect(mocks.ledgerImportEvmAccountMock).toHaveBeenCalledWith({
      network: 'sepolia',
      path: "m/44'/60'/0'/0/0",
      display: true,
      label: 'My Ledger',
    });
    expect(onadded).toHaveBeenCalledWith(imported);
    expect(queryByRole('dialog')).toBeNull();
    expect(currentToast()?.message).toBe('Account added');
  });

  it('supports the legacy derivation path preset', async () => {
    mocks.ledgerImportEvmAccountMock.mockResolvedValue({
      ...ACCOUNT,
      id: 'hw:ledger:0x2',
      network: 'ethereum',
      hardware: { kind: 'ledger', path: "m/44'/60'/0'/0", pubkey: '04' },
    });
    const { getByLabelText, getByRole } = await openLedger();
    const preset = getByLabelText('Derivation path') as HTMLSelectElement;
    await fireEvent.change(preset, { target: { value: 'legacy' } });
    await flush();

    await fireEvent.click(getByRole('button', { name: 'Import Address' }));
    await flush();
    expect(mocks.ledgerImportEvmAccountMock).toHaveBeenLastCalledWith({
      network: 'ethereum',
      path: "m/44'/60'/0'/0",
      display: false,
      label: undefined,
    });
  });

  it('supports a custom derivation path', async () => {
    mocks.ledgerImportEvmAccountMock.mockResolvedValue({
      ...ACCOUNT,
      id: 'hw:ledger:0x3',
      network: 'ethereum',
      hardware: { kind: 'ledger', path: "m/44'/60'/0'/0/7", pubkey: '04' },
    });
    const { getByLabelText, getByRole } = await openLedger();
    const preset = getByLabelText('Derivation path') as HTMLSelectElement;
    await fireEvent.change(preset, { target: { value: 'custom' } });
    await flush();
    await fireEvent.input(getByLabelText('Custom derivation path'), {
      target: { value: "m/44'/60'/0'/0/7" },
    });
    await fireEvent.click(getByRole('button', { name: 'Import Address' }));
    await flush();
    expect(mocks.ledgerImportEvmAccountMock).toHaveBeenLastCalledWith({
      network: 'ethereum',
      path: "m/44'/60'/0'/0/7",
      display: false,
      label: undefined,
    });
  });

  it('shows import errors from describeIpcError and keeps the dialog open', async () => {
    mocks.ledgerImportEvmAccountMock.mockRejectedValue(new Error('account already exists'));
    const { getByRole, getByTestId, queryByRole, onadded } = await openLedger();

    await fireEvent.click(getByRole('button', { name: 'Import Address' }));
    await flush();

    expect(getByTestId('ledger-error').textContent).toContain('already exists');
    expect(queryByRole('dialog')).toBeInTheDocument();
    expect(onadded).not.toHaveBeenCalled();
  });
});
