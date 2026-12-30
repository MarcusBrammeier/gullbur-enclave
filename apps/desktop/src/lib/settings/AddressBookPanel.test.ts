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
  addressBookListMock: vi.fn(),
  addressBookAddMock: vi.fn(),
  addressBookRemoveMock: vi.fn(),
  refreshAddressBookMock: vi.fn(),
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  addressBookList: mocks.addressBookListMock,
  addressBookAdd: mocks.addressBookAddMock,
  addressBookRemove: mocks.addressBookRemoveMock,
  refreshAddressBook: mocks.refreshAddressBookMock,
}));

import AddressBookPanel from './AddressBookPanel.svelte';

const ALICE = {
  id: 'a1b2c3d4e5f60718',
  network: 'bitcoin',
  address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
  name: 'Alice',
  created_at: 1735689600,
};
const BOB = {
  id: 'b2c3d4e5f6071829',
  network: 'sepolia',
  address: '0x' + '11'.repeat(20),
  name: 'Bob',
  created_at: 1735689600,
};

async function settled(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 12; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

async function renderPanel() {
  const utils = render(AddressBookPanel);
  await settled();
  return utils;
}

function ipcError(code: number, message: string): Error {
  return Object.assign(new Error(message), { code });
}

beforeEach(() => {
  mocks.addressBookListMock.mockReset();
  mocks.addressBookListMock.mockResolvedValue([ALICE, BOB]);
  mocks.addressBookAddMock.mockReset();
  mocks.addressBookAddMock.mockImplementation(
    async (params: { network: string; address: string; name: string }) => ({
      id: 'f0e1d2c3b4a59687',
      network: params.network,
      address: params.address,
      name: params.name,
      created_at: 1735689600,
    }),
  );
  mocks.addressBookRemoveMock.mockReset();
  mocks.addressBookRemoveMock.mockResolvedValue({ success: true, id: ALICE.id });
  mocks.refreshAddressBookMock.mockReset();
  mocks.refreshAddressBookMock.mockResolvedValue([ALICE, BOB]);
});

afterEach(() => {
  cleanup();
});

describe('AddressBookPanel — list', () => {
  it('lists saved entries with name, network badge, Identicon and CopyButton', async () => {
    const { getByTestId, getAllByTestId, container } = await renderPanel();

    expect(mocks.addressBookListMock).toHaveBeenCalledTimes(1);
    const rows = getAllByTestId('address-book-row');
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveAttribute('data-entry-id', ALICE.id);
    expect(rows[0].textContent).toContain('Alice');
    expect(rows[0].textContent).toContain('Bitcoin');
    expect(rows[1].textContent).toContain('Bob');
    expect(rows[1].textContent).toContain('Sepolia');
    expect(rows[1].textContent).toContain('Testnet');
    expect(container.querySelectorAll('svg.identicon')).toHaveLength(2);
    expect(within(rows[0]).getByRole('button', { name: 'Copy Alice address' })).toBeInTheDocument();
    expect(within(rows[1]).getByRole('button', { name: 'Remove Bob' })).toBeInTheDocument();
    expect(getByTestId('address-book-list')).toBeInTheDocument();
  });

  it('shows an empty state when the address book has no entries', async () => {
    mocks.addressBookListMock.mockResolvedValue([]);
    const { getByTestId, queryByTestId } = await renderPanel();
    expect(getByTestId('address-book-empty').textContent).toContain('No saved addresses yet');
    expect(queryByTestId('address-book-list')).toBeNull();
  });

  it('shows a load error callout when the address book cannot be read', async () => {
    mocks.addressBookListMock.mockRejectedValue(new Error('Not connected to vault'));
    const { getByTestId } = await renderPanel();
    expect(getByTestId('address-book-load-error').textContent).toContain('Not connected to vault');
  });
});

describe('AddressBookPanel — add', () => {
  it('adds an entry via addressBookAdd and appends it to the list', async () => {
    const { getByLabelText, getByRole, getByTestId, getAllByTestId } = await renderPanel();

    const network = getByLabelText('Network') as HTMLSelectElement;
    expect(network.value).toBe('bitcoin');
    await fireEvent.change(network, { target: { value: 'sepolia' } });
    await fireEvent.input(getByLabelText('Address'), {
      target: { value: `  ${BOB.address}  ` },
    });
    await fireEvent.input(getByLabelText('Name'), { target: { value: '  Carol  ' } });
    await settled();
    await fireEvent.click(getByRole('button', { name: 'Add address' }));
    await settled();

    expect(mocks.addressBookAddMock).toHaveBeenCalledWith({
      network: 'sepolia',
      address: BOB.address,
      name: 'Carol',
    });
    const rows = getAllByTestId('address-book-row');
    expect(rows).toHaveLength(3);
    expect(rows.some((row) => row.textContent?.includes('Carol'))).toBe(true);
    expect((getByLabelText('Address') as HTMLInputElement).value).toBe('');
    expect((getByLabelText('Name') as HTMLInputElement).value).toBe('');
    expect(getByTestId('address-book-add-form')).toBeInTheDocument();
  });

  it('shows validation errors from the backend through errors.ts', async () => {
    mocks.addressBookAddMock.mockRejectedValueOnce(
      ipcError(-32602, "Invalid params: address is not valid for network 'sepolia'"),
    );
    const { getByLabelText, getByRole, getByTestId } = await renderPanel();

    await fireEvent.change(getByLabelText('Network'), { target: { value: 'sepolia' } });
    await fireEvent.input(getByLabelText('Address'), { target: { value: '0x1234' } });
    await fireEvent.input(getByLabelText('Name'), { target: { value: 'Bad' } });
    await settled();
    await fireEvent.click(getByRole('button', { name: 'Add address' }));
    await settled();

    expect(getByTestId('address-book-add-error').textContent).toContain(
      "Address is not valid for network 'sepolia'.",
    );
  });

  it('maps a locked-vault error (-32002) to the unlock copy', async () => {
    mocks.addressBookAddMock.mockRejectedValueOnce(
      ipcError(-32002, 'Authentication required: biometric_unlocked'),
    );
    const { getByLabelText, getByRole, getByTestId } = await renderPanel();

    await fireEvent.input(getByLabelText('Address'), { target: { value: BOB.address } });
    await fireEvent.input(getByLabelText('Name'), { target: { value: 'Carol' } });
    await settled();
    await fireEvent.click(getByRole('button', { name: 'Add address' }));
    await settled();

    expect(getByTestId('address-book-add-error').textContent).toContain(
      'Vault is locked — unlock to continue.',
    );
  });

  it('requires network, address and name before calling the vault', async () => {
    const { getByLabelText, getByRole, getByTestId } = await renderPanel();
    await fireEvent.input(getByLabelText('Address'), { target: { value: '0xabc' } });
    await settled();
    await fireEvent.click(getByRole('button', { name: 'Add address' }));
    await settled();
    expect(getByTestId('address-book-add-error').textContent).toContain('Enter a name');
    expect(mocks.addressBookAddMock).not.toHaveBeenCalled();

    await fireEvent.input(getByLabelText('Name'), { target: { value: 'Carol' } });
    await fireEvent.input(getByLabelText('Address'), { target: { value: '' } });
    await settled();
    await fireEvent.click(getByRole('button', { name: 'Add address' }));
    await settled();
    expect(getByTestId('address-book-add-error').textContent).toContain('Enter a recipient address');
    expect(mocks.addressBookAddMock).not.toHaveBeenCalled();
  });
});

describe('AddressBookPanel — remove with confirmation', () => {
  it('asks for confirmation in a Dialog, then removes the entry', async () => {
    const { getByRole, getByTestId, getAllByTestId, queryByRole } = await renderPanel();

    await fireEvent.click(getByRole('button', { name: 'Remove Alice' }));
    await settled();
    const dialog = getByRole('dialog');
    expect(getByTestId('address-book-remove-dialog')).toBeInTheDocument();
    expect(dialog.textContent).toContain(ALICE.address);

    // Cancel keeps the entry and closes the dialog.
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await settled();
    expect(queryByRole('dialog')).toBeNull();
    expect(getAllByTestId('address-book-row')).toHaveLength(2);
    expect(mocks.addressBookRemoveMock).not.toHaveBeenCalled();

    await fireEvent.click(getByRole('button', { name: 'Remove Alice' }));
    await settled();
    const confirmDialog = getByRole('dialog');
    await fireEvent.click(within(confirmDialog).getByRole('button', { name: 'Remove address' }));
    await settled();

    expect(mocks.addressBookRemoveMock).toHaveBeenCalledWith(ALICE.id);
    expect(queryByRole('dialog')).toBeNull();
    const rows = getAllByTestId('address-book-row');
    expect(rows).toHaveLength(1);
    expect(rows[0].textContent).toContain('Bob');
  });

  it('keeps the dialog open and shows the locked-vault error when removal fails', async () => {
    mocks.addressBookRemoveMock.mockRejectedValueOnce(
      ipcError(-32002, 'Authentication required: biometric_unlocked'),
    );
    const { getByRole, getByTestId } = await renderPanel();

    await fireEvent.click(getByRole('button', { name: 'Remove Alice' }));
    await settled();
    const dialog = getByRole('dialog');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove address' }));
    await settled();

    expect(getByRole('dialog')).toBeInTheDocument();
    expect(getByTestId('address-book-remove-error').textContent).toContain(
      'Vault is locked — unlock to continue.',
    );
  });
});
