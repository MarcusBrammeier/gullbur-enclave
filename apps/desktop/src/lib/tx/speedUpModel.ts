/**
 * RBF fee-bump (speed-up) UI model helpers (pure, testable).
 *
 * Mirrors vault.replace_transaction: {network, tx_hex, fee_rate?,
 * account_index?, broadcast?}. Only unconfirmed RBF-signalling transactions
 * can be bumped.
 */

/** Networks with RBF fee-bump support (plugin-btc + plugin-ltc). */
export const RBF_NETWORKS = [
  { id: 'bitcoin', label: 'Bitcoin' },
  { id: 'bitcoin-testnet', label: 'Bitcoin Testnet' },
  { id: 'bitcoin-regtest', label: 'Bitcoin Regtest' },
  { id: 'litecoin', label: 'Litecoin' },
  { id: 'litecoin-testnet3', label: 'Litecoin Testnet3' },
  { id: 'litecoin-testnet4', label: 'Litecoin Testnet4' },
] as const;

export type RbfNetwork = (typeof RBF_NETWORKS)[number]['id'];

export const RBF_NETWORK_IDS: readonly string[] = RBF_NETWORKS.map((network) => network.id);

export const RBF_NOTE =
  'Only unconfirmed transactions that signal replace-by-fee (RBF) can be bumped. A confirmed transaction, or one that does not signal RBF, is refused by the vault.';

export const RBF_BROADCAST_NOTE =
  'When on, the vault broadcasts the replacement transaction right away. When off, the replacement hex is returned for you to broadcast yourself.';

export const RBF_FEE_RATE_HELPER =
  'Leave blank to bump the current fee by 25% (at least 1 sat/vB).';

/** In-flight copy while replace_transaction waits for approval / broadcast. */
export const RBF_PENDING_TEXT = 'Waiting for approval… Replacing the transaction at a higher fee.';

/** Approval timeout copy (-32003): the original transaction was not replaced. */
export const RBF_TIMEOUT_COPY =
  'Fee bump not approved: approval expired after 120 seconds. The original transaction is unchanged.';

/** Contextual speed-up form seeded from an Activity row / TxInspector. */
export interface SpeedUpContext {
  /** Network id of the pending transaction (must be BTC/LTC to be eligible). */
  network: string;
  txid?: string;
  /** Source account address (for display and account_index derivation). */
  from?: string;
  accountIndex?: number;
  accountLabel?: string;
  /** Optional pre-filled raw transaction hex when the caller already has it. */
  txHex?: string;
}

export function isRbfNetwork(value: string): value is RbfNetwork {
  return RBF_NETWORK_IDS.includes(value);
}

export function rbfNetworkLabel(network: string): string {
  return RBF_NETWORKS.find((entry) => entry.id === network)?.label ?? network;
}

/** Strip whitespace (line wraps in pasted hex are common). */
export function normalizeTxHex(value: string): string {
  return value.replace(/\s+/g, '');
}

/**
 * Parse the optional fee-rate field. Blank means "let the vault choose"
 * (current fee +25%, at least 1 sat/vB); otherwise a positive decimal.
 */
export function parseFeeRate(
  value: string,
): { ok: true; value: number | undefined } | { ok: false; error: string } {
  const text = value.trim();
  if (!text) return { ok: true, value: undefined };
  if (!/^\d+(?:\.\d+)?$/.test(text)) {
    return { ok: false, error: 'Fee rate must be a positive number in sat/vB.' };
  }
  const rate = Number(text);
  if (!Number.isFinite(rate) || rate <= 0) {
    return { ok: false, error: 'Fee rate must be greater than zero.' };
  }
  return { ok: true, value: rate };
}

export interface SpeedUpRequest {
  network: RbfNetwork;
  tx_hex: string;
  fee_rate?: number;
  broadcast: boolean;
}

export type SpeedUpFormValidation =
  | { ok: true; request: SpeedUpRequest }
  | { ok: false; error: string };

export function validateSpeedUpForm(input: {
  network: string;
  tx_hex: string;
  fee_rate: string;
  broadcast: boolean;
}): SpeedUpFormValidation {
  if (!isRbfNetwork(input.network)) {
    return { ok: false, error: 'Choose a Bitcoin or Litecoin network.' };
  }

  const hex = normalizeTxHex(input.tx_hex);
  if (!hex) return { ok: false, error: 'Paste the signed transaction hex.' };
  if (/^0x/i.test(hex)) {
    return { ok: false, error: 'Paste raw transaction hex without a 0x prefix.' };
  }
  if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
    return {
      ok: false,
      error: 'Transaction hex must be hex characters with an even number of digits.',
    };
  }

  const fee = parseFeeRate(input.fee_rate);
  if (!fee.ok) return fee;

  const request: SpeedUpRequest = {
    network: input.network,
    tx_hex: hex,
    broadcast: input.broadcast,
  };
  if (fee.value !== undefined) request.fee_rate = fee.value;
  return { ok: true, request };
}

/** Turn a replace_transaction IPC error into card/panel copy. */
export function describeSpeedUpError(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error ?? '');
  const text = message.trim() || 'Fee bump request failed.';
  const code =
    error && typeof error === 'object' && typeof (error as { code?: unknown }).code === 'number'
      ? (error as { code: number }).code
      : null;
  const timeoutText = /approval request timed out|approval_timeout|approval window closed|expired/i;
  if (code === -32003 || timeoutText.test(text)) {
    return RBF_TIMEOUT_COPY;
  }
  if (/user denied|denied/i.test(text)) {
    return `Fee bump not approved: ${text}. The original transaction is unchanged.`;
  }
  if (/replace-by-fee|rbf/i.test(text)) {
    return `${text}. Only unconfirmed RBF-signalling transactions can be bumped; the original transaction is unchanged.`;
  }
  return text;
}
