import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup } from '@testing-library/svelte';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
  mockVault: { accounts: [] as unknown[] },
}));

vi.mock('$lib/vault.svelte', () => ({
  vault: mocks.mockVault,
}));

import MultisigCard from './MultisigCard.svelte';

const gotoMock = vi.mocked(goto);
const PUBKEY_A = '02' + 'ab'.repeat(32);
const PUBKEY_B = '03' + 'cd'.repeat(32);
const ADDRESS = 'bcrt1q' + 'q'.repeat(58);
const MULTISIG_ACCOUNT = {
  id: `watch-only:bitcoin-regtest:${ADDRESS}`,
  network: 'bitcoin-regtest',
  address: ADDRESS,
  index: 0,
  label: 'Treasury',
  watch_only: true,
  multisig: {
    m: 2,
    n: 2,
    pubkeys: [PUBKEY_A, PUBKEY_B],
    witness_script: '52' + '21' + PUBKEY_A + '21' + PUBKEY_B + '52ae',
  },
};

beforeEach(() => {
  gotoMock.mockClear();
  mocks.mockVault.accounts = [];
});

afterEach(cleanup);

describe('MultisigCard (capabilities page wrapper)', () => {
  it('is a slim entry point that links to /multisig and keeps no inline forms', async () => {
    const { getByTestId, getByRole, queryByTestId } = render(MultisigCard);
    expect(getByTestId('multisig-card')).toBeInTheDocument();
    expect(getByTestId('multisig-card-count').textContent).toContain('No multisig accounts yet');
    expect(getByTestId('multisig-cosigner-note').textContent).toContain(
      'Sign on each cosigner device with the same PSBT, then finalize',
    );
    expect(queryByTestId('multisig-create-submit')).toBeNull();
    expect(queryByTestId('multisig-spend-submit')).toBeNull();

    await fireEvent.click(getByRole('button', { name: 'Open multisig workbench' }));
    expect(gotoMock).toHaveBeenCalledWith('/multisig');
  });

  it('reports how many multisig accounts are saved', () => {
    mocks.mockVault.accounts = [
      { id: 'bitcoin-0', network: 'bitcoin', address: 'bc1qderived', index: 0 },
      MULTISIG_ACCOUNT,
    ];
    const { getByTestId } = render(MultisigCard);
    expect(getByTestId('multisig-card-count').textContent).toContain('1 multisig account saved');
  });
});
