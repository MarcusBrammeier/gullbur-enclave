import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import type { Account, NetworkSpec, TxRecord } from '$lib/types';
import AppShell from '$lib/shell/AppShell.svelte';
import { inspector, openEvidence } from '$lib/shell/inspector.svelte';
import { resetEscapeStack } from '$lib/shortcuts';
import { resetBetaGateState } from '$lib/beta/betaGate.svelte';
import { resetPalette } from '$lib/shell/palette.svelte';
import { approvalWatch } from '$lib/approval/approvalWatch.svelte';
import { defaultTrustSnapshot } from '$lib/shell/snapshot';
import { vault } from '$lib/vault.svelte';
import { activityItemFromRecord } from './activityModel';
import {
  activityInspector,
  closeTxInspector,
  openTxInspector,
} from './inspectorState.svelte';

const NETWORKS: NetworkSpec[] = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', decimals: 8, is_testnet: false },
];
const ACCOUNT: Account = {
  id: 'bitcoin-0',
  network: 'bitcoin',
  address: 'bc1qaccount',
  index: 0,
  balance: null,
};
const RECORD: TxRecord = {
  txid: 'c'.repeat(64),
  from: 'bc1qaccount',
  to: 'bc1qdest',
  amount: '0.5',
  status: 'pending',
  timestamp: Math.floor(Date.now() / 1000) - 120,
  blockHeight: null,
};

function item() {
  return activityItemFromRecord(RECORD, ACCOUNT, NETWORKS);
}

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 10; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  resetBetaGateState();
  resetPalette();
  resetEscapeStack();
  approvalWatch.reset();
  closeTxInspector();
  inspector.fact = null;
  inspector.open = false;
  vault.connected = true;
  vault.initialized = true;
  vault.authStatus = 'password_unlocked';
  vault.capability = null;
  vault.error = null;
  vault.networks = NETWORKS;
  vault.accounts = [ACCOUNT];
});

afterEach(() => {
  cleanup();
  closeTxInspector();
  inspector.fact = null;
  inspector.open = false;
  resetEscapeStack();
});

describe('TxInspector in the AppShell inspector', () => {
  it('opens the transaction in the shell inspector drawer when the shared state is set', () => {
    openTxInspector(item());
    expect(inspector.open).toBe(true);
    expect(activityInspector.item?.txid).toBe(RECORD.txid);

    const { getByTestId } = render(AppShell, {
      props: { viewportWidth: 1440, inspectorOpen: inspector.open },
    });
    const panel = getByTestId('inspector-panel');
    expect(within(panel).getByTestId('tx-inspector')).toBeInTheDocument();
    expect(within(panel).getByTestId('inspector-txid').textContent).toBe(RECORD.txid);
    expect(within(panel).getByTestId('inspector-speedup')).toBeInTheDocument();
  });

  it('closes the inspector and clears the transaction on Escape (inspector layer)', async () => {
    openTxInspector(item(), { speedUp: true });
    const { getByTestId, queryByTestId } = render(AppShell, {
      props: { viewportWidth: 1440, inspectorOpen: inspector.open },
    });
    expect(getByTestId('speedup-panel').dataset.mode).toBe('contextual');

    await fireEvent.keyDown(window, { key: 'Escape' });
    await flush();

    expect(queryByTestId('inspector-panel')).toBeNull();
    expect(activityInspector.item).toBeNull();
    expect(activityInspector.speedUp).toBe(false);
  });

  it('closes the inspector and clears the transaction from the Close button', async () => {
    openTxInspector(item());
    const { getByTestId, queryByTestId } = render(AppShell, {
      props: { viewportWidth: 1024, inspectorOpen: inspector.open },
    });
    const drawer = getByTestId('inspector-drawer');
    expect(within(drawer).getByTestId('tx-inspector')).toBeInTheDocument();

    await fireEvent.click(within(drawer).getByRole('button', { name: 'Close' }));
    await flush();

    expect(queryByTestId('inspector-drawer')).toBeNull();
    expect(activityInspector.item).toBeNull();
  });

  it('opening a transaction clears a previously selected trust fact', () => {
    openEvidence(defaultTrustSnapshot[0]);
    expect(inspector.fact).not.toBeNull();
    openTxInspector(item());
    expect(inspector.fact).toBeNull();
    expect(inspector.open).toBe(true);
    expect(activityInspector.item?.txid).toBe(RECORD.txid);
  });
});
