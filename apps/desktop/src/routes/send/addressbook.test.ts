import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

import { mockVault, resetMockVault } from '../../test/mockVault.svelte.ts';
import { approvalBridge } from '$lib/send/approvalBridge.svelte';
import { resetBetaGateState } from '$lib/beta/betaGate.svelte';
import { resetTokenStore } from '$lib/tokens/tokenStore.svelte';
import type { AddressBookEntry, FeeEstimate } from '$lib/types';
import {
  INVALID_ADDRESS_TEXT,
  INSUFFICIENT_TEXT,
  POISONING_CONFIRM_LABEL,
  POISONING_TITLE,
} from '$lib/send/sendModel';
import type { ChainId } from '$lib/wallet/walletModel';

const mocks = vi.hoisted(() => ({
  invokeMock: vi.fn(),
  sendTransactionMock: vi.fn(),
  sendTokenMock: vi.fn(),
  estimateFeeMock: vi.fn(),
  validateAddressMock: vi.fn(),
  tokenMetadataMock: vi.fn(),
  tokenBalanceMock: vi.fn(),
  getBetaGateMock: vi.fn(),
  setBetaGateMock: vi.fn(),
  connectMock: vi.fn(),
  addressBookListMock: vi.fn(),
  addressBookAddMock: vi.fn(),
  getTransactionHistoryMock: vi.fn(),
}));

vi.mock('@tauri-apps/api/core', () => ({ invoke: mocks.invokeMock }));
vi.mock('$lib/vault.svelte', () => ({
  vault: mockVault,
  sendTransaction: mocks.sendTransactionMock,
  sendToken: mocks.sendTokenMock,
  estimateFee: mocks.estimateFeeMock,
  validateAddress: mocks.validateAddressMock,
  tokenMetadata: mocks.tokenMetadataMock,
  tokenBalance: mocks.tokenBalanceMock,
  getBetaGate: mocks.getBetaGateMock,
  setBetaGate: mocks.setBetaGateMock,
  connect: mocks.connectMock,
  addressBookList: mocks.addressBookListMock,
  addressBookAdd: mocks.addressBookAddMock,
  getTransactionHistory: mocks.getTransactionHistoryMock,
}));

const { default: SendPage } = await import('./+page.svelte');

const OWN_BTC = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
const OWN_EVM = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const LOOKALIKE_BTC = 'bc1qar0spoisonpoisonpoisonpoisonpoison5mdq';
const DIFFERENT_BTC = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
const BOOK_BTC = 'bc1qbookaddress0000000000000000000000000000';
const BOOK_EVM = '0x71C7656EC7ab88b098defB751B7401B5f6d8976F';
const BOOK_LOOKALIKE = 'bc1qdifpoisonpoisonpoisonpoisonpoison5mdq';

const BOOK_ENTRIES: AddressBookEntry[] = [
  { id: 'a1b2c3d4e5f60718', network: 'bitcoin', address: BOOK_BTC, name: 'Alice', created_at: 1 },
  { id: 'b2c3d4e5f6071829', network: 'ethereum', address: BOOK_EVM, name: 'Bob', created_at: 1 },
];

const FEE_ESTIMATES: FeeEstimate[] = [
  { level: 'slow', fee: '0.000005', estimatedTime: '~60 min' },
  { level: 'medium', fee: '0.00001', estimatedTime: '~30 min' },
  { level: 'fast', fee: '0.00002', estimatedTime: '~10 min' },
];

const ADDRESSES: Record<ChainId, string> = {
  btc: OWN_BTC,
  evm: OWN_EVM,
  ltc: 'ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p',
  xmr: '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A',
};

function seedAccounts(): void {
  mockVault.connected = true;
  mockVault.initialized = true;
  mockVault.testnetOnly = false;
  mockVault.networks = [
    { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', unit: 'BTC', decimals: 8, active: true, is_testnet: false },
    { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', unit: 'ETH', decimals: 18, active: true, is_testnet: false },
  ];
  mockVault.accounts = [
    { id: 'btc-0', network: 'bitcoin', address: ADDRESSES.btc, index: 0, balance: { confirmed: '0.345' } },
    { id: 'evm-0', network: 'ethereum', address: ADDRESSES.evm, index: 0, balance: { confirmed: '12.452' } },
  ];
}

async function settled(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 16; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

async function renderAt(search: string) {
  window.history.replaceState({}, '', search);
  const utils = render(SendPage);
  await settled();
  return utils;
}

function recipientInput(utils: Awaited<ReturnType<typeof renderAt>>): HTMLInputElement {
  return utils.getByLabelText('Recipient address') as HTMLInputElement;
}

async function typeRecipient(
  utils: Awaited<ReturnType<typeof renderAt>>,
  address: string,
): Promise<void> {
  await fireEvent.input(recipientInput(utils), { target: { value: address } });
  await settled();
}

beforeEach(() => {
  resetMockVault();
  resetTokenStore();
  resetBetaGateState();
  approvalBridge.reset();
  seedAccounts();
  window.history.replaceState({}, '', '/send');
  (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

  vi.clearAllMocks();
  mocks.sendTransactionMock.mockReturnValue(new Promise(() => {}));
  mocks.sendTokenMock.mockReturnValue(new Promise(() => {}));
  mocks.estimateFeeMock.mockResolvedValue(FEE_ESTIMATES);
  mocks.validateAddressMock.mockResolvedValue(true);
  mocks.tokenMetadataMock.mockResolvedValue({ name: 'USD Coin', symbol: 'USDC', decimals: 6, address: BOOK_EVM });
  mocks.tokenBalanceMock.mockResolvedValue('2500000');
  mocks.getBetaGateMock.mockResolvedValue({ mainnet_acknowledged: true, notice: 'beta notice' });
  mocks.setBetaGateMock.mockResolvedValue({ mainnet_acknowledged: true, notice: 'beta notice' });
  mocks.connectMock.mockResolvedValue(undefined);
  mocks.invokeMock.mockImplementation(async (command: string) =>
    command === 'approval_list' ? [] : true,
  );
  mocks.addressBookListMock.mockReset();
  mocks.addressBookListMock.mockResolvedValue([]);
  mocks.addressBookAddMock.mockReset();
  mocks.addressBookAddMock.mockImplementation(async (params: { network: string; address: string; name: string }) => ({
    id: 'f0e1d2c3b4a59687',
    network: params.network,
    address: params.address,
    name: params.name,
    created_at: 1735689600,
  }));
  mocks.getTransactionHistoryMock.mockReset();
  mocks.getTransactionHistoryMock.mockResolvedValue([]);
});

afterEach(() => {
  cleanup();
  approvalBridge.reset();
  resetBetaGateState();
  resetTokenStore();
  delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  window.history.replaceState({}, '', '/');
});

describe('Send recipient step — address book picker', () => {
  it('lists only entries for the selected network and fills the address on click', async () => {
    mocks.addressBookListMock.mockResolvedValue(BOOK_ENTRIES);
    const utils = await renderAt('/send?chain=btc');

    const picker = utils.getByTestId('address-book-picker');
    expect(picker.textContent).toContain('Address book');
    const aliceButton = utils.getByTestId('address-book-entry-a1b2c3d4e5f60718');
    expect(aliceButton.textContent).toContain('Alice');
    expect(aliceButton.textContent).toContain(BOOK_BTC.slice(0, 6));
    // Ethereum entry is filtered out for a Bitcoin send.
    expect(utils.queryByTestId('address-book-entry-b2c3d4e5f6071829')).toBeNull();

    await fireEvent.click(aliceButton);
    await settled();
    expect(recipientInput(utils).value).toBe(BOOK_BTC);
  });

  it('hides the picker when the network has no saved entries', async () => {
    mocks.addressBookListMock.mockResolvedValue(BOOK_ENTRIES);
    const utils = await renderAt('/send?chain=ltc');
    expect(utils.queryByTestId('address-book-picker')).toBeNull();
  });
});

describe('Send recipient step — save to address book', () => {
  it('saves the entered recipient with a name via addressBookAdd', async () => {
    const utils = await renderAt('/send?chain=btc');
    expect(utils.queryByTestId('save-address-book-form')).toBeNull();

    await typeRecipient(utils, DIFFERENT_BTC);
    const form = utils.getByTestId('save-address-book-form');
    expect(form).toBeInTheDocument();
    const saveButton = utils.getByRole('button', { name: 'Save to address book' }) as HTMLButtonElement;
    expect(saveButton).toBeDisabled();

    const nameInput = utils.getByLabelText('Name') as HTMLInputElement;
    await fireEvent.input(nameInput, { target: { value: '  Carol  ' } });
    await settled();
    expect(saveButton).toBeEnabled();

    await fireEvent.click(saveButton);
    await settled();

    expect(mocks.addressBookAddMock).toHaveBeenCalledWith({
      network: 'bitcoin',
      address: DIFFERENT_BTC,
      name: 'Carol',
    });
    expect(utils.getByTestId('save-address-book-status').textContent).toContain('Carol');
    expect(utils.getByTestId('save-address-book-status').textContent).toContain('address book');
  });

  it('surfaces addressBookAdd errors through the error copy map', async () => {
    mocks.addressBookAddMock.mockRejectedValueOnce(
      Object.assign(new Error('Invalid params: name must be 1 to 64 characters'), { code: -32602 }),
    );
    const utils = await renderAt('/send?chain=btc');
    await typeRecipient(utils, DIFFERENT_BTC);
    await fireEvent.input(utils.getByLabelText('Name'), { target: { value: 'Carol' } });
    await settled();
    await fireEvent.click(utils.getByRole('button', { name: 'Save to address book' }));
    await settled();

    expect(utils.getByTestId('save-address-book-error').textContent).toContain(
      'Name must be 1 to 64 characters.',
    );
  });
});

describe('Send recipient step — anti-poisoning guard', () => {
  it('warns about a look-alike of an own account and blocks Continue until confirmed', async () => {
    const utils = await renderAt('/send?chain=btc');
    await typeRecipient(utils, LOOKALIKE_BTC);

    const warning = utils.getByTestId('poisoning-warning');
    expect(warning.textContent).toContain(POISONING_TITLE);
    expect(utils.getByTestId('poisoning-message').textContent).toContain(OWN_BTC);
    expect(utils.getByTestId('poisoning-similar-address').textContent).toBe(OWN_BTC);

    const cont = utils.getByTestId('recipient-continue') as HTMLButtonElement;
    expect(cont).toBeDisabled();
    await fireEvent.click(cont);
    await settled();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'recipient');

    const confirm = utils.getByRole('checkbox', { name: POISONING_CONFIRM_LABEL });
    await fireEvent.click(confirm);
    await settled();
    expect(cont).toBeEnabled();

    await fireEvent.click(cont);
    await settled();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'amount');
    expect(mocks.validateAddressMock).toHaveBeenCalledWith(LOOKALIKE_BTC, 'bitcoin');
  });

  it('names an address-book entry when it is the look-alike', async () => {
    mocks.addressBookListMock.mockResolvedValue([
      {
        id: 'c3d4e5f60718293a',
        network: 'bitcoin',
        address: BOOK_LOOKALIKE,
        name: 'Alice',
        created_at: 1,
      },
    ]);
    const candidate = 'bc1q' + 'different'.repeat(3) + '5mdq';
    const utils = await renderAt('/send?chain=btc');
    await typeRecipient(utils, candidate);

    const message = utils.getByTestId('poisoning-message').textContent ?? '';
    expect(message).toContain('Alice');
    expect(message).toContain(BOOK_LOOKALIKE);
  });

  it('does not warn when the recipient is identical to a known address', async () => {
    const utils = await renderAt('/send?chain=btc');
    await typeRecipient(utils, OWN_BTC);
    expect(utils.queryByTestId('poisoning-warning')).toBeNull();
    const cont = utils.getByTestId('recipient-continue') as HTMLButtonElement;
    expect(cont).toBeEnabled();
    await fireEvent.click(cont);
    await settled();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'amount');
  });

  it('does not warn when the recipient differs in the first or last 4 characters', async () => {
    const utils = await renderAt('/send?chain=btc');
    await typeRecipient(utils, DIFFERENT_BTC);
    expect(utils.queryByTestId('poisoning-warning')).toBeNull();
    const cont = utils.getByTestId('recipient-continue') as HTMLButtonElement;
    expect(cont).toBeEnabled();
    await fireEvent.click(cont);
    await settled();
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'amount');
  });

  it('resets the confirmation when the recipient changes afterwards', async () => {
    const utils = await renderAt('/send?chain=btc');
    await typeRecipient(utils, LOOKALIKE_BTC);
    const confirm = utils.getByRole('checkbox', { name: POISONING_CONFIRM_LABEL });
    await fireEvent.click(confirm);
    await settled();
    expect(utils.getByTestId('recipient-continue')).toBeEnabled();

    await typeRecipient(utils, OWN_BTC);
    expect(utils.queryByTestId('poisoning-warning')).toBeNull();
    await typeRecipient(utils, LOOKALIKE_BTC);
    expect(utils.getByTestId('recipient-continue')).toBeDisabled();
    expect(utils.getByRole('checkbox', { name: POISONING_CONFIRM_LABEL })).not.toBeChecked();
  });

  it('does not warn when only the constant bc1q prefix and suffix match', async () => {
    const utils = await renderAt('/send?chain=btc');
    await typeRecipient(utils, 'bc1qzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz5mdq');
    expect(utils.queryByTestId('poisoning-warning')).toBeNull();
  });

  it('compares against recent history counterparties', async () => {
    const HISTORY_TARGET = 'bc1qhist' + '0'.repeat(30) + '5mdq';
    const HISTORY_LOOKALIKE = 'bc1qhis' + 'poison'.repeat(4) + '5mdq';
    mocks.getTransactionHistoryMock.mockResolvedValue([
      { txid: 'a'.repeat(64), from: OWN_BTC, to: HISTORY_TARGET, amount: '0.01', status: 'confirmed', timestamp: 1735689600 },
    ]);
    const utils = await renderAt('/send?chain=btc');
    await typeRecipient(utils, HISTORY_LOOKALIKE);

    expect(mocks.getTransactionHistoryMock).toHaveBeenCalledWith(OWN_BTC, 'bitcoin', 20);
    const message = utils.getByTestId('poisoning-message').textContent ?? '';
    expect(message).toContain(HISTORY_TARGET);
    expect(message).toContain('Recent recipient');
  });
});

describe('Send — deep-link URL params still pass the recipient/amount gates', () => {
  it('blocks a deep link to a poison look-alike on Recipient without validating or reaching Fee', async () => {
    const utils = await renderAt(
      `/send?chain=btc&to=${encodeURIComponent(LOOKALIKE_BTC)}&amount=0.001`,
    );

    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'recipient');
    expect(utils.getByTestId('poisoning-warning')).toBeInTheDocument();
    expect(utils.getByTestId('recipient-continue')).toBeDisabled();
    expect(utils.queryByTestId('fee-continue')).toBeNull();
    expect(mocks.validateAddressMock).not.toHaveBeenCalled();
  });

  it('blocks a deep link whose address fails validate_address', async () => {
    mocks.validateAddressMock.mockResolvedValue(false);
    const utils = await renderAt(
      `/send?chain=btc&to=${encodeURIComponent(DIFFERENT_BTC)}&amount=0.001`,
    );

    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'recipient');
    expect(utils.getByText(INVALID_ADDRESS_TEXT)).toBeInTheDocument();
    expect(mocks.validateAddressMock).toHaveBeenCalledWith(DIFFERENT_BTC, 'bitcoin');
    expect(utils.queryByTestId('fee-continue')).toBeNull();
  });

  it('blocks a deep link with an insufficient amount before Fee', async () => {
    mocks.validateAddressMock.mockResolvedValue(true);
    const utils = await renderAt(
      `/send?chain=btc&to=${encodeURIComponent(DIFFERENT_BTC)}&amount=9999`,
    );

    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'amount');
    expect(utils.getByText(INSUFFICIENT_TEXT)).toBeInTheDocument();
    expect(utils.queryByTestId('fee-continue')).toBeNull();
  });

  it('still advances a valid deep link only after validation and amount checks pass', async () => {
    mocks.validateAddressMock.mockResolvedValue(true);
    const utils = await renderAt(
      `/send?chain=btc&to=${encodeURIComponent(DIFFERENT_BTC)}&amount=0.001`,
    );

    expect(mocks.validateAddressMock).toHaveBeenCalledWith(DIFFERENT_BTC, 'bitcoin');
    expect(utils.getByTestId('send-flow')).toHaveAttribute('data-step', 'fee');
  });
});
