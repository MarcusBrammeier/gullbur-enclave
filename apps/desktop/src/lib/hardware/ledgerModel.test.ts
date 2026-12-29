import { describe, it, expect } from 'vitest';
import {
  LEDGER_HARDWARE_BADGE,
  LEDGER_L2_NOTE,
  LEDGER_LEGACY_PATH,
  LEDGER_LIVE_PATH,
  ledgerAccounts,
  ledgerNetworkLabel,
  resolveLedgerPath,
} from './ledgerModel';

describe('ledger model', () => {
  it('resolves path presets and custom derivations', () => {
    expect(resolveLedgerPath('live', 'm/0')).toBe(LEDGER_LIVE_PATH);
    expect(resolveLedgerPath('legacy', 'm/0')).toBe(LEDGER_LEGACY_PATH);
    expect(resolveLedgerPath('custom', "  m/44'/60'/1'/0/0  ")).toBe("m/44'/60'/1'/0/0");
    expect(resolveLedgerPath('custom', '   ')).toBe('');
  });

  it('filters only Ledger hardware accounts', () => {
    const accounts = [
      { id: 'a', network: 'ethereum', address: '0x1', index: 0, balance: null },
      {
        id: 'hw:ledger:0x2',
        network: 'ethereum',
        address: '0x2',
        index: 0,
        balance: null,
        hardware: { kind: 'ledger' as const, path: "m/44'/60'/0'/0/0", pubkey: '04' },
      },
    ];
    expect(ledgerAccounts(accounts).map((account) => account.id)).toEqual(['hw:ledger:0x2']);
    expect(ledgerAccounts([])).toEqual([]);
  });

  it('labels networks with testnet suffix and L2 copy is explicit', () => {
    const networks = [
      { id: 'ethereum', name: 'Ethereum', is_testnet: false },
      { id: 'sepolia', name: 'Sepolia', is_testnet: true },
    ];
    expect(ledgerNetworkLabel('ethereum', networks)).toBe('Ethereum');
    expect(ledgerNetworkLabel('sepolia', networks)).toBe('Sepolia (testnet)');
    expect(ledgerNetworkLabel('unknown', networks)).toBe('unknown');
    expect(LEDGER_HARDWARE_BADGE).toContain('Read-only (L2)');
    expect(LEDGER_L2_NOTE).toContain('hardware signing is not implemented yet');
  });
});
