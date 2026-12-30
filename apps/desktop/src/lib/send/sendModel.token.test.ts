import { describe, it, expect } from 'vitest';
import {
  MISMATCH_TEXT,
  SEND_APPROVAL_METHOD,
  SEND_TOKEN_APPROVAL_METHOD,
  TESTNET_ONLY_BLOCK_TEXT,
  HARDWARE_SEND_TEXT,
  WATCH_ONLY_SEND_TEXT,
  accountForNetwork,
  approvalMethodForIntent,
  approvalSummaryError,
  findApprovalForIntent,
  freezeIntent,
  isInsufficient,
  networkIsMainnet,
  parseDecimal,
  parseScannedRecipient,
  sampleApprovalRequest,
  type ApprovalRequest,
  type SendIntent,
} from './sendModel';

const TO = '0x9858EfFD232B4033E47d90003D41EC34EcaEda94';
const FROM = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const TOKEN = '0xA0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const DIGEST = '0123456789abcdef'.repeat(4);

function tokenIntent(overrides: Partial<Parameters<typeof freezeIntent>[0]> = {}): SendIntent {
  return freezeIntent({
    chain: 'evm',
    network: 'ethereum',
    from: FROM,
    to: TO,
    amount: '1.5',
    feeLevel: 'medium',
    fee: '0.00001',
    total: '1.5',
    symbol: 'USDC',
    assetKind: 'erc20',
    token: TOKEN,
    tokenDecimals: 6,
    approvalMethod: SEND_TOKEN_APPROVAL_METHOD,
    feeSymbol: 'ETH',
    accountIndex: 0,
    ...overrides,
  });
}

function tokenRequest(intent: SendIntent, summary: Record<string, string> = {}): ApprovalRequest {
  return {
    id: 'approval-token-1',
    origin: 'gullbur://desktop',
    method: SEND_TOKEN_APPROVAL_METHOD,
    digest: DIGEST,
    description: 'Approve sending tokens',
    summary: {
      network: intent.network,
      token: intent.token ?? TOKEN,
      from: FROM,
      to: TO,
      amount: intent.amountBaseUnits,
      method: SEND_TOKEN_APPROVAL_METHOD,
      ...summary,
    },
    created_at: Math.floor(Date.now() / 1000),
  };
}

function nativeRequest(intent: SendIntent): ApprovalRequest {
  return {
    id: 'approval-native-1',
    origin: 'gullbur://desktop',
    method: SEND_APPROVAL_METHOD,
    digest: DIGEST,
    description: 'Approve sending funds',
    summary: {
      network: intent.network,
      to: intent.to,
      amount: intent.amountBaseUnits,
      method: SEND_APPROVAL_METHOD,
    },
    created_at: Math.floor(Date.now() / 1000),
  };
}

describe('sendModel — ERC-20 intents', () => {
  it('uses token decimals for amountBaseUnits and carries token binding fields', () => {
    const intent = tokenIntent();
    expect(intent.amountBaseUnits).toBe('1500000');
    expect(intent.token).toBe(TOKEN);
    expect(intent.tokenDecimals).toBe(6);
    expect(intent.assetKind).toBe('erc20');
    expect(intent.approvalMethod).toBe(SEND_TOKEN_APPROVAL_METHOD);
    expect(intent.feeSymbol).toBe('ETH');
    expect(Object.isFrozen(intent)).toBe(true);
  });

  it('uses network decimals for native intents even when decimals are 18', () => {
    const intent = freezeIntent({
      chain: 'evm',
      network: 'ethereum',
      from: FROM,
      to: TO,
      amount: '0.25',
      feeLevel: 'fast',
      fee: '0.0002',
      total: '0.2502',
      symbol: 'ETH',
    });
    expect(intent.amountBaseUnits).toBe('250000000000000000');
    expect(intent.token).toBeUndefined();
    expect(intent.approvalMethod).toBeUndefined();
    expect(approvalMethodForIntent(intent)).toBe(SEND_APPROVAL_METHOD);
  });

  it('approvalMethodForIntent picks vault.send_token when a token is present', () => {
    expect(approvalMethodForIntent(tokenIntent())).toBe(SEND_TOKEN_APPROVAL_METHOD);
    expect(approvalMethodForIntent(tokenIntent({ approvalMethod: undefined }))).toBe(
      SEND_TOKEN_APPROVAL_METHOD,
    );
    expect(approvalMethodForIntent({ token: undefined })).toBe(SEND_APPROVAL_METHOD);
  });

  it('sampleApprovalRequest for a token carries the token method and summary token', () => {
    const intent = tokenIntent();
    const request = sampleApprovalRequest(intent, 1_700_000_000_000);
    expect(request.method).toBe(SEND_TOKEN_APPROVAL_METHOD);
    expect(request.description).toBe('Approve sending tokens');
    expect(request.summary.token).toBe(TOKEN);
    expect(request.summary.amount).toBe('1500000');
    expect(request.summary.method).toBe(SEND_TOKEN_APPROVAL_METHOD);
  });
});

describe('sendModel — token approval cross-check', () => {
  it('accepts a token request whose summary token matches case-insensitively', () => {
    const intent = tokenIntent();
    expect(approvalSummaryError(intent, tokenRequest(intent))).toBe('');
    expect(
      approvalSummaryError(intent, tokenRequest(intent, { token: TOKEN.toUpperCase() })),
    ).toBe('');
  });

  it('rejects a token request with a different or missing token contract', () => {
    const intent = tokenIntent();
    expect(
      approvalSummaryError(
        intent,
        tokenRequest(intent, { token: '0x1111111111111111111111111111111111111111' }),
      ),
    ).toBe(MISMATCH_TEXT);
    const request = tokenRequest(intent);
    delete request.summary.token;
    expect(approvalSummaryError(intent, request)).toBe(MISMATCH_TEXT);
  });

  it('rejects a token request whose amount or recipient differs', () => {
    const intent = tokenIntent();
    expect(approvalSummaryError(intent, tokenRequest(intent, { amount: '1500001' }))).toBe(
      MISMATCH_TEXT,
    );
    expect(
      approvalSummaryError(intent, tokenRequest(intent, { to: '0x0000000000000000000000000000000000000001' })),
    ).toBe(MISMATCH_TEXT);
  });

  it('findApprovalForIntent is method-aware: token intent ignores native requests', () => {
    const intent = tokenIntent();
    const native = nativeRequest(intent);
    expect(findApprovalForIntent([native], intent)).toBeNull();
    const token = tokenRequest(intent);
    expect(findApprovalForIntent([native, token], intent)?.id).toBe('approval-token-1');
  });

  it('native intent still ignores a token request', () => {
    const native = freezeIntent({
      chain: 'btc',
      network: 'bitcoin',
      from: FROM,
      to: TO,
      amount: '0.001',
      feeLevel: 'medium',
      fee: '0.00001',
      total: '0.00101',
      symbol: 'BTC',
    });
    const nativeReq = nativeRequest(native);
    const tokenReq = tokenRequest(tokenIntent());
    expect(findApprovalForIntent([tokenReq], native)).toBeNull();
    expect(findApprovalForIntent([tokenReq, nativeReq], native)?.id).toBe('approval-native-1');
  });
});

describe('sendModel — scanned QR payloads', () => {
  it('parses a plain address unchanged', () => {
    expect(parseScannedRecipient(`  ${TO}  `)).toEqual({ address: TO });
  });

  it('parses BIP-21 bitcoin and litecoin URIs with amount', () => {
    expect(parseScannedRecipient('bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?amount=0.001')).toEqual({
      address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
      amount: '0.001',
    });
    expect(parseScannedRecipient('litecoin:ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p?amount=2.5')).toEqual({
      address: 'ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p',
      amount: '2.5',
    });
  });

  it('parses EIP-681 ethereum URIs (strips @chainId, converts value wei)', () => {
    expect(parseScannedRecipient(`ethereum:${TO}@1?value=1500000000000000000`)).toEqual({
      address: TO,
      amount: '1.5',
    });
    expect(parseScannedRecipient(`ethereum:${TO}?value=0`)).toEqual({ address: TO });
  });

  it('parses monero URIs with tx_amount', () => {
    expect(parseScannedRecipient(`monero:${TO}?tx_amount=0.25`)).toEqual({
      address: TO,
      amount: '0.25',
    });
  });

  it('drops invalid or zero amounts but keeps the address', () => {
    expect(parseScannedRecipient('bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?amount=0')).toEqual({
      address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
    });
    expect(parseScannedRecipient('bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?amount=abc')).toEqual({
      address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
    });
  });

  it('routes EIP-681 ERC-20 transfer QR codes to the token flow instead of native send to the contract', () => {
    const parsed = parseScannedRecipient(
      `ethereum:${TOKEN}@1/transfer?address=${TO}&uint256=1500000`,
    );
    expect(parsed).toEqual({
      address: TO,
      token: TOKEN,
      tokenAmountRaw: '1500000',
      network: 'ethereum',
    });
    expect(parsed.address.toLowerCase()).not.toBe(TOKEN.toLowerCase());
  });

  it('returns an explicit unsupported hint for other EIP-681 contract calls and bad token QRs', () => {
    const approve = parseScannedRecipient(
      `ethereum:${TOKEN}@1/approve?spender=${TO}&uint256=1`,
    );
    expect(approve.address).toBe('');
    expect(approve.unsupported).toContain('approve');

    const missingRecipient = parseScannedRecipient(
      `ethereum:${TOKEN}@1/transfer?uint256=1500000`,
    );
    expect(missingRecipient.address).toBe('');
    expect(missingRecipient.unsupported).toContain('recipient');
  });
});

describe('sendModel — dynamic decimals', () => {
  it('parses and compares amounts beyond 18 decimals with BigInt precision', () => {
    expect(parseDecimal('1.000000000000000000000001', 24)).not.toBeNull();
    expect(parseDecimal('1.1234567', 6)).toBeNull();
    expect(isInsufficient('0.123456789012345678901', '0', '0.1', 24)).toBe(true);
    expect(isInsufficient('0.123456789012345678901', '0', '0.2', 24)).toBe(false);
    // 18-decimal default is unchanged.
    expect(isInsufficient('1.000000000000000001', '0', '1')).toBe(true);
  });
});

describe('sendModel — network/account guards', () => {
  const networks = [
    { id: 'bitcoin', is_testnet: false },
    { id: 'bitcoin-testnet', is_testnet: true },
    { id: 'ethereum', is_testnet: false },
  ];

  it('networkIsMainnet is true only for explicit is_testnet:false specs', () => {
    expect(networkIsMainnet('bitcoin', networks)).toBe(true);
    expect(networkIsMainnet('bitcoin-testnet', networks)).toBe(false);
    expect(networkIsMainnet('unknown', networks)).toBe(false);
    expect(networkIsMainnet('bitcoin', [{ id: 'bitcoin' }])).toBe(false);
  });

  it('accountForNetwork prefers an exact network account then falls back to the chain family', () => {
    const accounts = [
      { id: 'btc-0', network: 'bitcoin', address: 'bc1qfirst', index: 0, watch_only: false, hardware: null },
      { id: 'eth-0', network: 'ethereum', address: FROM, index: 0, watch_only: false, hardware: null },
      { id: 'sep-0', network: 'sepolia', address: '0xsep', index: 0, watch_only: false, hardware: null },
    ];
    expect(accountForNetwork(accounts, 'sepolia', 'evm')?.id).toBe('sep-0');
    expect(accountForNetwork(accounts, 'base', 'evm')?.id).toBe('eth-0');
    expect(accountForNetwork(accounts, 'bitcoin-testnet', 'btc')?.id).toBe('btc-0');
    expect(accountForNetwork([], 'ethereum', 'evm')).toBeNull();
  });

  it('exports the guard copy used by the UI pre-checks', () => {
    expect(TESTNET_ONLY_BLOCK_TEXT).toContain('Testnet-only mode is enabled');
    expect(HARDWARE_SEND_TEXT).toContain('device signing arrives in a future release');
    expect(WATCH_ONLY_SEND_TEXT).toBe('Watch-only accounts cannot send.');
  });
});
