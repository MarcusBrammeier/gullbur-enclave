/**
 * Vault transaction and settings actions: Tor/fiat/plugin settings, validation,
 * fee estimation, sign/send/broadcast, ERC-20, x402, RBF, multisig, simulation,
 * and the beta gate.
 *
 * Re-exported through `../vault.svelte.ts`.
 */
import type {
  Account,
  FeeEstimate,
  TokenMetadata,
  TorStatusResponse,
  FiatSettingsResponse,
  FiatPricesResponse,
  VaultListPluginsResponse,
  VaultSetPluginEnabledResponse,
  VaultValidateAddressResponse,
  VaultEstimateFeeResponse,
  VaultBroadcastTransactionResponse,
  VaultTokenBalanceResponse,
  VaultEthCallResponse,
  VaultSendTokenResponse,
  VaultX402PayResponse,
  VaultReplaceTransactionResponse,
  VaultCreateMultisigResponse,
  VaultMultisigPsbtResponse,
  VaultMultisigFinalizeResponse,
  VaultSimulateTransferResponse,
} from '../types';
import { IS_DEMO } from '../constants';
import { authed, getClient, setVaultError, vault } from './state.svelte';

// ── Tor SOCKS5 proxy status ────────────────────────────────────────────────

/**
 * Read honest Tor proxy status (`vault.get_tor_status`, Open — works before
 * unlock). Reports the persisted preference, whether proxy routing is wired,
 * the active SOCKS5 URL and a probed `daemon_running` + optional `last_error`.
 */
export async function getTorStatus(): Promise<TorStatusResponse> {
  const c = await getClient();
  return (await c.call('vault.get_tor_status', {})) as TorStatusResponse;
}

/**
 * Enable or disable Tor SOCKS5 routing (`vault.set_tor_enabled`, protected —
 * requires an unlocked vault; the backend answers -32002 when locked).
 * Persists the preference, reconfigures plugin HTTP clients and returns the
 * honest status snapshot. `vault.error` is set on failure for global lock
 * handling and the error is rethrown for the caller to render via errors.ts.
 */
export async function setTorEnabled(enabled: boolean): Promise<TorStatusResponse> {
  const c = await getClient();
  vault.error = null;
  try {
    const result = (await c.call('vault.set_tor_enabled', authed({ enabled }))) as TorStatusResponse;
    vault.torEnabled = result?.enabled === true;
    return result;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

// ── Opt-in fiat price display ──────────────────────────────────────────────

/**
 * Read the persisted opt-in fiat-display preference
 * (`vault.get_fiat_settings`, Open — works before unlock).
 */
export async function getFiatSettings(): Promise<FiatSettingsResponse> {
  const c = await getClient();
  const result = (await c.call('vault.get_fiat_settings', {})) as FiatSettingsResponse;
  vault.fiatEnabled = result?.enabled === true;
  return result;
}

/**
 * Enable or disable fiat price display (`vault.set_fiat_enabled`, protected —
 * requires an unlocked vault; the backend answers -32002 when locked).
 */
export async function setFiatEnabled(enabled: boolean): Promise<FiatSettingsResponse> {
  const c = await getClient();
  vault.error = null;
  try {
    const result = (await c.call(
      'vault.set_fiat_enabled',
      authed({ enabled }),
    )) as FiatSettingsResponse;
    vault.fiatEnabled = result?.enabled === true;
    if (!vault.fiatEnabled) vault.fiatPrices = null;
    return result;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

/**
 * Read cached fiat prices (`vault.get_fiat_prices`, Open — no unlock needed).
 * The backend fetches on demand only when fiat display is enabled and the
 * 5-minute cache is stale (or `force` is true). Errors are non-fatal and
 * return the stale/empty snapshot; the result is mirrored on `vault.fiatPrices`.
 */
export async function getFiatPrices(force = false): Promise<FiatPricesResponse> {
  const c = await getClient();
  const result = (await c.call(
    'vault.get_fiat_prices',
    force ? { force: true } : {},
  )) as FiatPricesResponse;
  vault.fiatEnabled = result?.enabled === true;
  vault.fiatPrices = result ?? null;
  return result;
}

/** List loaded plugins and persisted external disable flags (Open). */
export async function listPlugins(): Promise<VaultListPluginsResponse> {
  const c = await getClient();
  return (await c.call('vault.list_plugins', {})) as VaultListPluginsResponse;
}

/**
 * Enable or disable an external plugin (`vault.set_plugin_enabled`,
 * protected — needs an unlocked vault). Persists to disabled.txt and returns
 * `effective: "next_start"`; loaded plugins stay registered until restart.
 */
export async function setPluginEnabled(
  id: string,
  enabled: boolean,
): Promise<VaultSetPluginEnabledResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.set_plugin_enabled', authed({ id, enabled }))) as VaultSetPluginEnabledResponse;
}

// ── Transaction pipeline actions ───────────────────────────────────────────

export async function validateAddress(address: string, network: string): Promise<boolean> {
  const c = await getClient();
  vault.error = null;
  const result = (await c.call('vault.validate_address', authed({ address, network }))) as VaultValidateAddressResponse;
  return result.valid;
}

export async function estimateFee(
  network: string,
  recipient: string,
  amount: string,
): Promise<FeeEstimate[]> {
  const c = await getClient();
  vault.error = null;
  // Backend shape: `{ fast, medium, slow, unit }` (wallet_plugin::FeeEstimate).
  const result = (await c.call('vault.estimate_fee', authed({ network, recipient, amount }))) as VaultEstimateFeeResponse;
  const levels: ReadonlyArray<{ level: FeeEstimate['level']; fee: unknown }> = [
    { level: 'fast', fee: result.fast },
    { level: 'medium', fee: result.medium },
    { level: 'slow', fee: result.slow },
  ];
  return levels
    .filter((entry): entry is { level: FeeEstimate['level']; fee: string | number } =>
      typeof entry.fee === 'string' || typeof entry.fee === 'number',
    )
    .map((entry) => ({ level: entry.level, fee: entry.fee }));
}

export async function signTransaction(params: {
  from: string;
  to: string;
  amount: string;
  network: string;
  feeLevel: string;
}): Promise<unknown> {
  const c = await getClient();
  vault.error = null;
  return await c.call('vault.sign_transaction', authed({ ...params }));
}

/**
 * Build, sign, finalise and broadcast a payment in one call.
 *
 * `amount` must be an integer string in the chain's base unit — convert with
 * `toBaseUnits()` at the call site. This is the product send path; the old
 * sign/broadcast pair could never succeed because nothing produced a tx_hex.
 */
export async function sendTransaction(params: {
  from: string;
  to: string;
  amount: string;
  network: string;
  feeLevel: 'fast' | 'medium' | 'slow';
  accountIndex?: number;
}): Promise<{ txid: string; raw_tx_hex: string; network: string }> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.send_transaction', authed({
    from: params.from,
    to: params.to,
    amount: params.amount,
    network: params.network,
    fee_level: params.feeLevel,
    account_index: params.accountIndex ?? 0,
  }))) as { txid: string; raw_tx_hex: string; network: string };
}

/**
 * Broadcast a finalized raw transaction (`vault.broadcast_transaction`).
 *
 * The backend requires the network alongside the signed transaction bytes and
 * accepts `signed_tx_hex` (or `signed_tx`). Protected: needs an unlocked vault.
 */
export async function broadcastTransaction(params: {
  network: string;
  tx_hex: string;
}): Promise<VaultBroadcastTransactionResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.broadcast_transaction', authed({
    network: params.network,
    signed_tx_hex: params.tx_hex.trim(),
  }))) as VaultBroadcastTransactionResponse;
}

// ── ERC-20 tokens + read-only contract calls ───────────────────────────────

/** Read token metadata (name/symbol/decimals) from a contract (Open). */
export async function tokenMetadata(network: string, token: string): Promise<TokenMetadata> {
  const c = await getClient();
  return (await c.call('vault.token_metadata', { network, token: token.trim() })) as TokenMetadata;
}

/** Raw base-unit token balance for an owner address (protected, mirrors get_balance). */
export async function tokenBalance(
  network: string,
  token: string,
  owner: string,
): Promise<string> {
  const c = await getClient();
  const result = (await c.call('vault.token_balance', authed({
    network,
    token: token.trim(),
    owner: owner.trim(),
  }))) as VaultTokenBalanceResponse;
  return result.balance;
}

/** Read-only contract call: returns the raw hex result (Open). */
export async function ethCall(network: string, to: string, data?: string): Promise<string> {
  const c = await getClient();
  const params: Record<string, unknown> = { network, to: to.trim() };
  if (data && data.trim()) params.data = data.trim();
  const result = (await c.call('vault.eth_call', params)) as VaultEthCallResponse;
  return result.result;
}

/**
 * Build, sign, finalise and broadcast an ERC-20 `transfer(address,uint256)`.
 *
 * `amount` must be an integer string in the token's raw units — convert with
 * `toBaseUnits()` using the token's decimals. Mirrors `sendTransaction`.
 */
export async function sendToken(params: {
  network: string;
  token: string;
  from: string;
  to: string;
  amount: string;
  accountIndex?: number;
}): Promise<VaultSendTokenResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.send_token', authed({
    network: params.network,
    token: params.token.trim(),
    from: params.from,
    to: params.to.trim(),
    amount: params.amount,
    account_index: params.accountIndex ?? 0,
  }))) as VaultSendTokenResponse;
}

// ── x402 payments + RBF fee bump ──────────────────────────────────────────

/**
 * Pay an HTTP 402 (x402) resource with the vault's EVM key.
 *
 * Always approval-gated: the call blocks until the user approves or denies
 * the payment in the vault approval prompt, so denial arrives as a rejected
 * promise (engine error, e.g. "User denied: …") and nothing is signed.
 * A response that never challenges (not 402) resolves with paid: false.
 */
export async function x402Pay(params: {
  url: string;
  method?: 'GET' | 'POST';
  body?: string;
  headers?: Record<string, string>;
  network?: 'base-sepolia' | 'base';
}): Promise<VaultX402PayResponse> {
  const c = await getClient();
  vault.error = null;
  const payload: Record<string, unknown> = {
    url: params.url.trim(),
    method: params.method ?? 'GET',
  };
  if (params.body) payload.body = params.body;
  if (params.headers && Object.keys(params.headers).length > 0) payload.headers = params.headers;
  if (params.network) payload.network = params.network;
  return (await c.call('vault.x402_pay', authed(payload))) as VaultX402PayResponse;
}

/**
 * Rebuild and re-sign an unconfirmed RBF-signalling transaction at a higher
 * fee (vault.replace_transaction).
 *
 * `broadcast` is opt-in: true relays the replacement immediately and returns
 * its txid; false/omitted returns the signed replacement hex only.
 */
export async function replaceTransaction(params: {
  network: string;
  tx_hex: string;
  fee_rate?: number;
  account_index?: number;
  broadcast?: boolean;
}): Promise<VaultReplaceTransactionResponse> {
  const c = await getClient();
  vault.error = null;
  const payload: Record<string, unknown> = {
    network: params.network,
    tx_hex: params.tx_hex.trim(),
  };
  if (typeof params.fee_rate === 'number' && Number.isFinite(params.fee_rate)) {
    payload.fee_rate = params.fee_rate;
  }
  if (typeof params.account_index === 'number') payload.account_index = params.account_index;
  if (typeof params.broadcast === 'boolean') payload.broadcast = params.broadcast;
  return (await c.call('vault.replace_transaction', authed(payload))) as VaultReplaceTransactionResponse;
}

// ── Bitcoin multisig (P2WSH) ──────────────────────────────────────────────

/**
 * Create an m-of-n P2WSH multisig descriptor. The vault canonicalizes the
 * compressed public keys (BIP-67), derives the witness script and address,
 * and stores it as a watch-only account carrying `multisig` metadata.
 */
export async function createMultisig(params: {
  network: string;
  m: number;
  pubkeys: string[];
  label?: string;
}): Promise<VaultCreateMultisigResponse> {
  const c = await getClient();
  vault.error = null;
  try {
    const payload: Record<string, unknown> = {
      network: params.network,
      m: params.m,
      pubkeys: params.pubkeys,
    };
    if (params.label && params.label.trim()) payload.label = params.label.trim();
    const result = (await c.call('vault.create_multisig', authed(payload))) as VaultCreateMultisigResponse;
    const account = result.account;
    if (account) {
      const exists = vault.accounts.some(
        (a: Account) => a.network === account.network && a.address === account.address,
      );
      if (!exists) vault.accounts = [...vault.accounts, account];
    }
    return result;
  } catch (e) {
    setVaultError(e);
    throw e;
  }
}

/**
 * Build an unsigned spend PSBT for a stored multisig account. `amount` and
 * `fee` are integer satoshi strings.
 */
export async function buildMultisigSpend(params: {
  network: string;
  multisig_address: string;
  to: string;
  amount: string;
  fee: string;
}): Promise<VaultMultisigPsbtResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.build_multisig_spend', authed({
    network: params.network,
    multisig_address: params.multisig_address.trim(),
    to: params.to.trim(),
    amount: params.amount.trim(),
    fee: params.fee.trim(),
  }))) as VaultMultisigPsbtResponse;
}

/**
 * Partially sign a multisig PSBT with the key derived at `account_index`
 * (default 0). Repeat on each cosigner device with the same PSBT, then
 * finalize once enough signatures are present.
 */
export async function signMultisigPsbt(params: {
  network: string;
  psbt_hex: string;
  account_index?: number;
}): Promise<VaultMultisigPsbtResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.sign_multisig_psbt', authed({
    network: params.network,
    psbt_hex: params.psbt_hex.trim(),
    account_index: params.account_index ?? 0,
  }))) as VaultMultisigPsbtResponse;
}

/** Finalize a sufficiently signed multisig PSBT into raw transaction hex. */
export async function finalizeMultisigPsbt(params: {
  network: string;
  psbt_hex: string;
}): Promise<VaultMultisigFinalizeResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.finalize_multisig_psbt', {
    network: params.network,
    psbt_hex: params.psbt_hex.trim(),
  })) as VaultMultisigFinalizeResponse;
}

// ── Simulation ────────────────────────────────────────────────────────────

export interface BetaGateResponse {
  mainnet_acknowledged: boolean;
  notice: string;
}

/** Read the persisted beta-gate state (Open: works before unlock). */
export async function getBetaGate(): Promise<BetaGateResponse> {
  const c = await getClient();
  return (await c.call('vault.get_beta_gate', {})) as BetaGateResponse;
}

/** Persist the beta-warning acknowledgement (protected: needs unlock + capability). */
export async function setBetaGate(acknowledged: boolean): Promise<BetaGateResponse> {
  const c = await getClient();
  vault.error = null;
  return (await c.call('vault.set_beta_gate', authed({ acknowledged }))) as BetaGateResponse;
}

export async function simulateTransfer(
  network: string,
  from: string,
  to: string,
  value: string,
): Promise<VaultSimulateTransferResponse> {
  vault.error = null;
  try {
    // Tauri invoke path (desktop)
    if (!IS_DEMO) {
      const { invoke } = await import('@tauri-apps/api/core');
      const result = await invoke('simulate_transfer', { network, from, to, value }) as VaultSimulateTransferResponse;
      return result;
    }
    // Demo mock path
    await new Promise(r => setTimeout(r, 500));
    return {
      success: true,
      gasUsed: 21000,
      gasEstimate: '21000',
      returnData: '0x',
      revertReason: null,
    };
  } catch (e) {
    setVaultError(e);
    return {
      success: false,
      gasUsed: 0,
      gasEstimate: '0',
      returnData: '',
      revertReason: vault.error,
    };
  }
}
