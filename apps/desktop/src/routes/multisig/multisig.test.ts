import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';

const mocks = vi.hoisted(() => ({
  createMultisigMock: vi.fn(),
  buildMultisigSpendMock: vi.fn(),
  signMultisigPsbtMock: vi.fn(),
  finalizeMultisigPsbtMock: vi.fn(),
  broadcastTransactionMock: vi.fn(),
  refreshAccountsMock: vi.fn(),
  mockVault: { accounts: [] as Array<Record<string, unknown>>, networks: [] as unknown[] },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
  createMultisig: mocks.createMultisigMock,
  buildMultisigSpend: mocks.buildMultisigSpendMock,
  signMultisigPsbt: mocks.signMultisigPsbtMock,
  finalizeMultisigPsbt: mocks.finalizeMultisigPsbtMock,
  broadcastTransaction: mocks.broadcastTransactionMock,
  refreshAccounts: mocks.refreshAccountsMock,
}));

import MultisigPage from './+page.svelte';

const PUBKEY_A = '02' + 'ab'.repeat(32);
const PUBKEY_B = '03' + 'cd'.repeat(32);
const WITNESS = '52' + '21' + PUBKEY_A + '21' + PUBKEY_B + '52ae';
const ADDRESS = 'bcrt1q' + 'q'.repeat(58);
const DEST = 'bcrt1qdest' + 'd'.repeat(50);
const UNSIGNED = '70736274ff01' + 'aa'.repeat(20);
const SIGNED = '70736274ff01' + 'bb'.repeat(20);
const TX_HEX = '020000000001' + 'cc'.repeat(20);
const TXID = 'dd'.repeat(32);

function bytes(hex: string): number[] {
  return (hex.match(/../g) ?? []).map((pair) => parseInt(pair, 16));
}

const MULTISIG_ACCOUNT = {
  id: `watch-only:bitcoin-regtest:${ADDRESS}`,
  network: 'bitcoin-regtest',
  address: ADDRESS,
  index: 0,
  label: 'Treasury',
  watch_only: true,
  multisig: { m: 2, n: 2, pubkeys: [PUBKEY_A, PUBKEY_B], witness_script: WITNESS },
};

// True Rust wire shape: wallet_plugin::MultisigSpec serialises pubkeys as
// Vec<Vec<u8>> and witness_script as Vec<u8> → JSON arrays of byte numbers.
const WIRE_SPEC = {
  m: 2,
  n: 2,
  pubkeys: [bytes(PUBKEY_A), bytes(PUBKEY_B)],
  witness_script: bytes(WITNESS),
  address: ADDRESS,
  network: 'bitcoin-regtest',
};

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 12; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

async function openTab(name: string): Promise<void> {
  const radios = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="radio"]'));
  const target = radios.find((el) => el.textContent?.trim() === name);
  if (!target) throw new Error(`tab not found: ${name}`);
  await fireEvent.click(target);
  await flush();
}

beforeEach(() => {
  mocks.createMultisigMock.mockReset();
  mocks.buildMultisigSpendMock.mockReset();
  mocks.signMultisigPsbtMock.mockReset();
  mocks.finalizeMultisigPsbtMock.mockReset();
  mocks.broadcastTransactionMock.mockReset();
  mocks.refreshAccountsMock.mockReset();
  mocks.refreshAccountsMock.mockResolvedValue(undefined);
  mocks.mockVault.accounts = [];
  mocks.mockVault.networks = [];
});

afterEach(cleanup);

describe('Multisig route — shell and tabs', () => {
  it('renders the five tabs with Create active by default and the cosigner note', () => {
    const { getByRole, getByTestId, getAllByRole } = render(MultisigPage);
    expect(getByRole('heading', { level: 1, name: 'Multisig' })).toBeInTheDocument();
    const radios = getAllByRole('radio').map((el) => el.textContent?.trim());
    expect(radios).toEqual([
      'Create',
      'Your multisigs',
      'Build spend PSBT',
      'Sign PSBT',
      'Finalize & broadcast',
    ]);
    expect(getByTestId('multisig-cosigner-note').textContent).toContain(
      'Sign on each cosigner device with the same PSBT, then finalize',
    );
    expect(getByTestId('multisig-panel-create')).toBeInTheDocument();
    const network = getByRole('combobox', { name: 'Network' }) as HTMLSelectElement;
    expect(network.value).toBe('bitcoin');
    expect(within(network).getByRole('option', { name: 'Bitcoin Regtest' })).toBeInTheDocument();
    expect((getByTestId('multisig-create-m') as HTMLInputElement).value).toBe('2');
  });
});

describe('Multisig route — Create tab', () => {
  it('creates a multisig, converts the byte-array spec to hex and hands the account to Build', async () => {
    mocks.createMultisigMock.mockResolvedValue({ spec: WIRE_SPEC, account: MULTISIG_ACCOUNT });
    const { getByLabelText, getByTestId, getByRole } = render(MultisigPage);

    await fireEvent.change(getByLabelText('Network'), { target: { value: 'bitcoin-regtest' } });
    await fireEvent.input(getByLabelText('Required signatures (m)'), { target: { value: '2' } });
    await fireEvent.input(getByLabelText('Public keys (compressed hex, one per line)'), {
      target: { value: `\n ${PUBKEY_B.toUpperCase()} \n\n ${PUBKEY_A} \n` },
    });
    await fireEvent.input(getByLabelText('Label (optional)'), { target: { value: ' Treasury ' } });
    await fireEvent.click(getByRole('button', { name: 'Create multisig' }));
    await flush();

    expect(mocks.createMultisigMock).toHaveBeenCalledWith({
      network: 'bitcoin-regtest',
      m: 2,
      pubkeys: [PUBKEY_B, PUBKEY_A],
      label: 'Treasury',
    });
    expect(getByTestId('multisig-create-success').textContent).toContain('2-of-2');
    expect(getByTestId('multisig-create-address').textContent?.trim()).toBe(ADDRESS);
    // WIRE_SPEC.witness_script is number[] — the UI must render hex, not commas.
    expect(getByTestId('multisig-create-witness').textContent?.trim()).toBe(WITNESS);
    expect(getByTestId('multisig-create-pubkeys-result').textContent).toContain(PUBKEY_A);
    expect(getByTestId('multisig-create-pubkeys-result').textContent).toContain(PUBKEY_B);

    await fireEvent.click(getByRole('button', { name: /Continue to Build Spend/ }));
    await flush();
    expect(getByTestId('multisig-panel-build')).toBeInTheDocument();
    const accountSelect = getByLabelText('Multisig account') as HTMLSelectElement;
    expect(accountSelect.value).toBe(`bitcoin-regtest:${ADDRESS}`);
    expect(within(accountSelect).getByRole('option', { name: /Treasury/ })).toBeInTheDocument();
  });

  it('rejects invalid pubkeys and m greater than n before calling the vault', async () => {
    const { getByLabelText, getByTestId, getByRole } = render(MultisigPage);
    await fireEvent.input(getByLabelText('Public keys (compressed hex, one per line)'), {
      target: { value: 'zz' },
    });
    await fireEvent.click(getByRole('button', { name: 'Create multisig' }));
    await flush();
    expect(getByTestId('multisig-create-error').textContent).toContain('not valid hex');
    expect(mocks.createMultisigMock).not.toHaveBeenCalled();

    await fireEvent.input(getByLabelText('Public keys (compressed hex, one per line)'), {
      target: { value: PUBKEY_A },
    });
    await fireEvent.click(getByRole('button', { name: 'Create multisig' }));
    await flush();
    expect(getByTestId('multisig-create-error').textContent).toContain('cannot exceed');
    expect(mocks.createMultisigMock).not.toHaveBeenCalled();
  });

  it('surfaces a vault creation error without a result', async () => {
    mocks.createMultisigMock.mockRejectedValue(
      new Error('account already exists for this network and address'),
    );
    const { getByLabelText, getByTestId, getByRole, queryByTestId } = render(MultisigPage);
    await fireEvent.input(getByLabelText('Public keys (compressed hex, one per line)'), {
      target: { value: `${PUBKEY_A}\n${PUBKEY_B}` },
    });
    await fireEvent.click(getByRole('button', { name: 'Create multisig' }));
    await flush();
    expect(getByTestId('multisig-create-error').textContent).toContain('already exists');
    expect(queryByTestId('multisig-create-result')).toBeNull();
  });

  it('validates m is present, whole and between 1 and 16', async () => {
    const { getByLabelText, getByTestId, getByRole } = render(MultisigPage);
    await fireEvent.input(getByLabelText('Public keys (compressed hex, one per line)'), {
      target: { value: `${PUBKEY_A}\n${PUBKEY_B}` },
    });
    await fireEvent.input(getByLabelText('Required signatures (m)'), { target: { value: '' } });
    await fireEvent.click(getByRole('button', { name: 'Create multisig' }));
    await flush();
    expect(getByTestId('multisig-create-error').textContent).toContain(
      'Enter the number of signatures required',
    );

    await fireEvent.input(getByLabelText('Required signatures (m)'), { target: { value: 'two' } });
    await fireEvent.click(getByRole('button', { name: 'Create multisig' }));
    await flush();
    expect(getByTestId('multisig-create-error').textContent).toContain('whole number');

    await fireEvent.input(getByLabelText('Required signatures (m)'), { target: { value: '17' } });
    await fireEvent.click(getByRole('button', { name: 'Create multisig' }));
    await flush();
    expect(getByTestId('multisig-create-error').textContent).toContain('between 1 and 16');
    expect(mocks.createMultisigMock).not.toHaveBeenCalled();
  });
});

describe('Multisig route — Your multisigs tab', () => {
  it('lists only multisig accounts, refreshes and jumps to Build with the account selected', async () => {
    mocks.mockVault.accounts = [
      { id: 'bitcoin-0', network: 'bitcoin', address: 'bc1qderived', index: 0 },
      {
        id: 'watch-only:bitcoin:bc1qwatch',
        network: 'bitcoin',
        address: 'bc1qwatch',
        index: 0,
        watch_only: true,
      },
      MULTISIG_ACCOUNT,
    ];
    const { getByTestId, getAllByTestId, getByLabelText, getByRole } = render(MultisigPage);
    await openTab('Your multisigs');

    expect(getAllByTestId('multisig-account')).toHaveLength(1);
    expect(getByTestId('multisig-account-label').textContent?.trim()).toBe('Treasury');
    expect(getByTestId('multisig-account-mofn').textContent?.trim()).toBe('2-of-2');
    expect(getByTestId('multisig-account-network').textContent?.trim()).toBe('Bitcoin Regtest');
    expect(getByTestId('multisig-account-address').textContent?.trim()).toBe(ADDRESS);
    expect(getByTestId('multisig-account-pubkeys').textContent).toContain(PUBKEY_A);
    expect(getByTestId('multisig-account-witness').textContent?.trim()).toBe(WITNESS);

    await fireEvent.click(
      within(getByTestId('multisig-accounts-section')).getByRole('button', { name: 'Refresh accounts' }),
    );
    await flush();
    expect(mocks.refreshAccountsMock).toHaveBeenCalledTimes(1);

    await fireEvent.click(getByRole('button', { name: 'Build spend from Treasury' }));
    await flush();
    expect(getByTestId('multisig-panel-build')).toBeInTheDocument();
    expect((getByLabelText('Multisig account') as HTMLSelectElement).value).toBe(
      `bitcoin-regtest:${ADDRESS}`,
    );
  });

  it('shows the empty state and routes the CTA back to Create', async () => {
    const { getByTestId } = render(MultisigPage);
    await openTab('Your multisigs');
    expect(getByTestId('multisig-list-empty').textContent).toContain('No multisig accounts yet');
    await fireEvent.click(within(getByTestId('multisig-accounts-section')).getByRole('button', { name: 'Create multisig' }));
    await flush();
    expect(getByTestId('multisig-panel-create')).toBeInTheDocument();
  });
});

describe('Multisig route — Build spend PSBT tab', () => {
  it('shows the empty prompt and blocks building when no multisig account exists', async () => {
    const { getByTestId, getByRole, getByLabelText } = render(MultisigPage);
    await openTab('Build spend PSBT');
    expect(getByTestId('multisig-spend-empty').textContent).toContain(
      'Create a multisig account before building a spend',
    );
    expect((getByLabelText('Multisig account') as HTMLSelectElement).disabled).toBe(true);
    await fireEvent.click(getByRole('button', { name: 'Build spend PSBT' }));
    await flush();
    expect(getByTestId('multisig-spend-error').textContent).toContain('Select a multisig account');
    expect(mocks.buildMultisigSpendMock).not.toHaveBeenCalled();
  });

  it('validates recipient, amount and fee before calling the vault', async () => {
    mocks.mockVault.accounts = [MULTISIG_ACCOUNT];
    const { getByLabelText, getByTestId, getByRole } = render(MultisigPage);
    await openTab('Build spend PSBT');

    await fireEvent.click(getByRole('button', { name: 'Build spend PSBT' }));
    await flush();
    expect(getByTestId('multisig-spend-error').textContent).toContain('recipient address');
    expect(mocks.buildMultisigSpendMock).not.toHaveBeenCalled();

    await fireEvent.input(getByLabelText('Recipient address'), { target: { value: DEST } });
    await fireEvent.input(getByLabelText('Amount (sats)'), { target: { value: '1.5' } });
    await fireEvent.input(getByLabelText('Fee (sats)'), { target: { value: '1000' } });
    await fireEvent.click(getByRole('button', { name: 'Build spend PSBT' }));
    await flush();
    expect(getByTestId('multisig-spend-error').textContent).toContain('whole number of satoshis');

    await fireEvent.input(getByLabelText('Amount (sats)'), { target: { value: '0' } });
    await fireEvent.click(getByRole('button', { name: 'Build spend PSBT' }));
    await flush();
    expect(getByTestId('multisig-spend-error').textContent).toContain('greater than zero');
    expect(mocks.buildMultisigSpendMock).not.toHaveBeenCalled();
  });

  it('builds the PSBT, shows the BTC preview and surfaces vault errors', async () => {
    mocks.mockVault.accounts = [MULTISIG_ACCOUNT];
    mocks.buildMultisigSpendMock.mockRejectedValueOnce(
      new Error('hardware-account signing is not implemented yet'),
    );
    const { getByLabelText, getByTestId, getByRole } = render(MultisigPage);
    await openTab('Build spend PSBT');

    await fireEvent.input(getByLabelText('Recipient address'), { target: { value: ` ${DEST} ` } });
    await fireEvent.input(getByLabelText('Amount (sats)'), { target: { value: ' 50000 ' } });
    await fireEvent.input(getByLabelText('Fee (sats)'), { target: { value: '1000' } });
    expect(getByTestId('multisig-spend-btc-preview').textContent).toContain('0.0005 BTC');

    await fireEvent.click(getByRole('button', { name: 'Build spend PSBT' }));
    await flush();
    expect(getByTestId('multisig-spend-error').textContent).toContain('hardware-account signing');
    expect(getByTestId('multisig-spend-btc-preview').textContent).toContain('0.0005 BTC');

    mocks.buildMultisigSpendMock.mockResolvedValueOnce({ psbt_hex: UNSIGNED });
    await fireEvent.click(getByRole('button', { name: 'Build spend PSBT' }));
    await flush();
    expect(mocks.buildMultisigSpendMock).toHaveBeenLastCalledWith({
      network: 'bitcoin-regtest',
      multisig_address: ADDRESS,
      to: DEST,
      amount: '50000',
      fee: '1000',
    });
    expect(getByTestId('multisig-spend-psbt').textContent?.trim()).toBe(UNSIGNED);
  });
});

describe('Multisig route — Sign PSBT tab', () => {
  it('validates network/PSBT/account index before calling the vault', async () => {
    const { getByLabelText, getByTestId, getByRole } = render(MultisigPage);
    await openTab('Sign PSBT');

    await fireEvent.click(getByRole('button', { name: 'Sign PSBT' }));
    await flush();
    expect(getByTestId('multisig-sign-error').textContent).toContain('Enter the PSBT hex');

    await fireEvent.input(getByLabelText('PSBT hex to sign'), { target: { value: '0xab' } });
    await fireEvent.click(getByRole('button', { name: 'Sign PSBT' }));
    await flush();
    expect(getByTestId('multisig-sign-error').textContent).toContain('without a 0x prefix');

    await fireEvent.input(getByLabelText('PSBT hex to sign'), { target: { value: 'abc' } });
    await fireEvent.click(getByRole('button', { name: 'Sign PSBT' }));
    await flush();
    expect(getByTestId('multisig-sign-error').textContent).toContain('even number');

    await fireEvent.input(getByLabelText('PSBT hex to sign'), { target: { value: 'ab12' } });
    await fireEvent.input(getByLabelText('Account index'), { target: { value: '-1' } });
    await fireEvent.click(getByRole('button', { name: 'Sign PSBT' }));
    await flush();
    expect(getByTestId('multisig-sign-error').textContent).toContain('Account index must be a whole number');
    expect(mocks.signMultisigPsbtMock).not.toHaveBeenCalled();
  });

  it('signs with an explicit account index, shows the signed PSBT and surfaces errors', async () => {
    mocks.signMultisigPsbtMock.mockResolvedValue({ psbt_hex: SIGNED });
    const { getByLabelText, getByTestId, getByRole } = render(MultisigPage);
    await openTab('Sign PSBT');

    await fireEvent.input(getByLabelText('PSBT hex to sign'), { target: { value: UNSIGNED } });
    await fireEvent.input(getByLabelText('Account index'), { target: { value: '2' } });
    await fireEvent.click(getByRole('button', { name: 'Sign PSBT' }));
    await flush();
    expect(mocks.signMultisigPsbtMock).toHaveBeenCalledWith({
      network: 'bitcoin',
      psbt_hex: UNSIGNED,
      account_index: 2,
    });
    expect(getByTestId('multisig-sign-result-psbt').textContent?.trim()).toBe(SIGNED);
    expect((getByLabelText('PSBT hex to sign') as HTMLTextAreaElement).value).toBe(SIGNED);

    mocks.signMultisigPsbtMock.mockRejectedValueOnce(
      new Error('Multisig signing failed: key not in witness script'),
    );
    await fireEvent.click(getByRole('button', { name: 'Sign PSBT' }));
    await flush();
    expect(getByTestId('multisig-sign-error').textContent).toContain('key not in witness script');
  });

  it('surfaces approval denial and timeout copy verbatim', async () => {
    const { getByLabelText, getByTestId, getByRole } = render(MultisigPage);
    await openTab('Sign PSBT');
    await fireEvent.input(getByLabelText('PSBT hex to sign'), { target: { value: UNSIGNED } });

    mocks.signMultisigPsbtMock.mockRejectedValueOnce(
      new Error('User denied: User denied the request'),
    );
    await fireEvent.click(getByRole('button', { name: 'Sign PSBT' }));
    await flush();
    expect(getByTestId('multisig-sign-error').textContent).toContain('User denied');

    mocks.signMultisigPsbtMock.mockRejectedValueOnce(
      new Error('Approval request timed out'),
    );
    await fireEvent.click(getByRole('button', { name: 'Sign PSBT' }));
    await flush();
    expect(getByTestId('multisig-sign-error').textContent).toContain(
      'Approval request timed out',
    );
  });
});

describe('Multisig route — Finalize & broadcast tab', () => {
  it('validates finalize input, requires broadcast confirmation and surfaces errors', async () => {
    mocks.finalizeMultisigPsbtMock.mockResolvedValue({ tx_hex: TX_HEX });
    mocks.broadcastTransactionMock.mockRejectedValueOnce(
      new Error('Broadcast failed: insufficient fee'),
    );
    const { getByLabelText, getByTestId, getByRole, queryByRole } = render(MultisigPage);
    await openTab('Finalize & broadcast');

    await fireEvent.click(getByRole('button', { name: 'Finalize PSBT' }));
    await flush();
    expect(getByTestId('multisig-finalize-error').textContent).toContain('Enter the PSBT hex');
    expect(mocks.finalizeMultisigPsbtMock).not.toHaveBeenCalled();

    await fireEvent.input(getByLabelText('PSBT hex to finalize'), {
      target: { value: `0x${'ab'.repeat(8)}` },
    });
    await fireEvent.click(getByRole('button', { name: 'Finalize PSBT' }));
    await flush();
    expect(getByTestId('multisig-finalize-error').textContent).toContain('without a 0x prefix');

    await fireEvent.input(getByLabelText('PSBT hex to finalize'), {
      target: { value: 'AB'.repeat(8) },
    });
    await fireEvent.click(getByRole('button', { name: 'Finalize PSBT' }));
    await flush();
    expect(mocks.finalizeMultisigPsbtMock).toHaveBeenCalledWith({
      network: 'bitcoin',
      psbt_hex: 'ab'.repeat(8),
    });
    expect(getByTestId('multisig-tx-hex').textContent?.trim()).toBe(TX_HEX);

    await fireEvent.click(getByRole('button', { name: 'Broadcast transaction' }));
    await flush();
    expect(getByRole('dialog')).toBeInTheDocument();
    expect(mocks.broadcastTransactionMock).not.toHaveBeenCalled();

    await fireEvent.click(within(getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    await flush();
    expect(queryByRole('dialog')).toBeNull();
    expect(mocks.broadcastTransactionMock).not.toHaveBeenCalled();

    await fireEvent.click(getByRole('button', { name: 'Broadcast transaction' }));
    await flush();
    await fireEvent.click(within(getByRole('dialog')).getByRole('button', { name: 'Confirm broadcast' }));
    await flush();
    expect(mocks.broadcastTransactionMock).toHaveBeenCalledWith({
      network: 'bitcoin',
      tx_hex: TX_HEX,
    });
    expect(getByTestId('multisig-broadcast-error').textContent).toContain('insufficient fee');
  });

  it('finalizes and broadcasts on confirmation, showing the txid', async () => {
    mocks.finalizeMultisigPsbtMock.mockResolvedValue({ tx_hex: TX_HEX });
    mocks.broadcastTransactionMock.mockResolvedValue({ txid: TXID });
    const { getByLabelText, getByTestId, getByRole } = render(MultisigPage);
    await openTab('Finalize & broadcast');
    await fireEvent.input(getByLabelText('PSBT hex to finalize'), {
      target: { value: 'cd'.repeat(8) },
    });
    await fireEvent.click(getByRole('button', { name: 'Finalize PSBT' }));
    await flush();
    await fireEvent.click(getByRole('button', { name: 'Broadcast transaction' }));
    await flush();
    await fireEvent.click(within(getByRole('dialog')).getByRole('button', { name: 'Confirm broadcast' }));
    await flush();
    expect(mocks.broadcastTransactionMock).toHaveBeenCalledWith({
      network: 'bitcoin',
      tx_hex: TX_HEX,
    });
    expect(getByTestId('multisig-txid').textContent?.trim()).toBe(TXID);
  });

  it('surfaces a finalize failure without offering broadcast', async () => {
    mocks.finalizeMultisigPsbtMock.mockRejectedValue(
      new Error('Multisig finalisation failed: not enough signatures'),
    );
    const { getByLabelText, getByTestId, getByRole, queryByRole } = render(MultisigPage);
    await openTab('Finalize & broadcast');
    await fireEvent.input(getByLabelText('PSBT hex to finalize'), {
      target: { value: 'ef'.repeat(8) },
    });
    await fireEvent.click(getByRole('button', { name: 'Finalize PSBT' }));
    await flush();
    expect(getByTestId('multisig-finalize-error').textContent).toContain('not enough signatures');
    expect(queryByRole('button', { name: 'Broadcast transaction' })).toBeNull();
  });
});

describe('Multisig route — full Create → Build → Sign → Finalize handoff', () => {
  it('carries the created account, built PSBT and signed PSBT across tabs', async () => {
    mocks.mockVault.accounts = [];
    mocks.createMultisigMock.mockResolvedValue({ spec: WIRE_SPEC, account: MULTISIG_ACCOUNT });
    mocks.buildMultisigSpendMock.mockResolvedValue({ psbt_hex: UNSIGNED });
    mocks.signMultisigPsbtMock.mockResolvedValue({ psbt_hex: SIGNED });
    mocks.finalizeMultisigPsbtMock.mockResolvedValue({ tx_hex: TX_HEX });
    mocks.broadcastTransactionMock.mockResolvedValue({ txid: TXID });

    const { getByLabelText, getByTestId, getByRole } = render(MultisigPage);

    // 1. Create
    await fireEvent.change(getByLabelText('Network'), { target: { value: 'bitcoin-regtest' } });
    await fireEvent.input(getByLabelText('Public keys (compressed hex, one per line)'), {
      target: { value: `${PUBKEY_A}\n${PUBKEY_B}` },
    });
    await fireEvent.click(getByRole('button', { name: 'Create multisig' }));
    await flush();
    await fireEvent.click(getByRole('button', { name: /Continue to Build Spend/ }));
    await flush();

    // 2. Build — the just-created account is selected even though vault.accounts is empty.
    expect((getByLabelText('Multisig account') as HTMLSelectElement).value).toBe(
      `bitcoin-regtest:${ADDRESS}`,
    );
    await fireEvent.input(getByLabelText('Recipient address'), { target: { value: DEST } });
    await fireEvent.input(getByLabelText('Amount (sats)'), { target: { value: '50000' } });
    await fireEvent.input(getByLabelText('Fee (sats)'), { target: { value: '1000' } });
    await fireEvent.click(getByRole('button', { name: 'Build spend PSBT' }));
    await flush();
    expect(mocks.buildMultisigSpendMock).toHaveBeenCalledWith({
      network: 'bitcoin-regtest',
      multisig_address: ADDRESS,
      to: DEST,
      amount: '50000',
      fee: '1000',
    });
    await fireEvent.click(getByRole('button', { name: /Continue to Sign/ }));
    await flush();

    // 3. Sign — prefilled with the built PSBT + network, handoff happens on sign.
    expect(getByTestId('multisig-panel-sign')).toBeInTheDocument();
    expect((getByLabelText('PSBT hex to sign') as HTMLTextAreaElement).value).toBe(UNSIGNED);
    expect((getByLabelText('PSBT network') as HTMLSelectElement).value).toBe('bitcoin-regtest');
    await fireEvent.click(getByRole('button', { name: 'Sign PSBT' }));
    await flush();
    expect(mocks.signMultisigPsbtMock).toHaveBeenCalledWith({
      network: 'bitcoin-regtest',
      psbt_hex: UNSIGNED,
      account_index: 0,
    });
    await fireEvent.click(getByRole('button', { name: /Continue to Finalize/ }));
    await flush();

    // 4. Finalize — prefilled with the signed PSBT and the same network.
    expect(getByTestId('multisig-panel-finalize')).toBeInTheDocument();
    expect((getByLabelText('PSBT hex to finalize') as HTMLTextAreaElement).value).toBe(SIGNED);
    expect((getByLabelText('PSBT network') as HTMLSelectElement).value).toBe('bitcoin-regtest');
    await fireEvent.click(getByRole('button', { name: 'Finalize PSBT' }));
    await flush();
    expect(mocks.finalizeMultisigPsbtMock).toHaveBeenCalledWith({
      network: 'bitcoin-regtest',
      psbt_hex: SIGNED,
    });

    // 5. Explicit broadcast confirmation.
    await fireEvent.click(getByRole('button', { name: 'Broadcast transaction' }));
    await flush();
    await fireEvent.click(within(getByRole('dialog')).getByRole('button', { name: 'Confirm broadcast' }));
    await flush();
    expect(mocks.broadcastTransactionMock).toHaveBeenCalledWith({
      network: 'bitcoin-regtest',
      tx_hex: TX_HEX,
    });
    expect(getByTestId('multisig-txid').textContent?.trim()).toBe(TXID);
  });

  it('prefills Finalize when signing directly after pasting a PSBT and switching tabs', async () => {
    mocks.signMultisigPsbtMock.mockResolvedValue({ psbt_hex: SIGNED });
    const { getByLabelText, getByRole } = render(MultisigPage);
    await openTab('Sign PSBT');
    await fireEvent.input(getByLabelText('PSBT hex to sign'), { target: { value: UNSIGNED } });
    await fireEvent.click(getByRole('button', { name: 'Sign PSBT' }));
    await flush();
    await openTab('Finalize & broadcast');
    expect((getByLabelText('PSBT hex to finalize') as HTMLTextAreaElement).value).toBe(SIGNED);
  });
});
