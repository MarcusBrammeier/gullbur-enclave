/**
 * Send flow controller (P1c).
 *
 * One reactive state machine shared by SendFlow.svelte and its step
 * subcomponents. Pure helpers live in sendModel.ts; the approval binding
 * stays in approvalBridge (single shared poller).
 *
 * Native sends call vault.sendTransaction; ERC-20 sends call vault.sendToken
 * through the same digest-bound ConfirmWindow (decision #10).
 */
import type { AddressBookEntry, FeeEstimate, TokenMetadata } from '$lib/types';
import { decimalsForNetwork, toBaseUnits } from '$lib/utils';
import { vault, sendTransaction, sendToken, estimateFee, validateAddress, tokenMetadata, tokenBalance, addressBookList, addressBookAdd, getTransactionHistory } from '$lib/vault.svelte';
import { describeIpcError } from '$lib/errors';
import { guardMainnetAction } from '$lib/beta/betaGate.svelte';
import { tokenStore } from '$lib/tokens/tokenStore.svelte';
import { fromBaseUnits, type SavedToken } from '$lib/tokens/tokenModel';
import { sampleAddress } from '$lib/receive/qr';
import { approvalBridge } from './approvalBridge.svelte';
import {
  ADDRESS_BOOK_NAME_REQUIRED_TEXT,
  BROADCASTING_TEXT,
  CHAIN_NETWORK,
  CHAIN_SYMBOL,
  DUST_TEXT,
  EMPTY_ADDRESS_TEXT,
  EXPIRED_TEXT,
  HARDWARE_SEND_TEXT,
  INSUFFICIENT_TEXT,
  INVALID_ADDRESS_TEXT,
  INVALID_AMOUNT_TEXT,
  NO_FEE_TEXT,
  REJECTED_TEXT,
  SEND_STEPS,
  SEND_TOKEN_APPROVAL_METHOD,
  TESTNET_ONLY_BLOCK_TEXT,
  TOKEN_ERROR_TEXT,
  WAITING_TEXT,
  WATCH_ONLY_SEND_TEXT,
  accountBalanceString,
  accountForNetwork,
  addressBookEntriesFor,
  addDecimals,
  currentFeeString,
  errorDetailsText,
  errorMessage,
  feeToDecimal,
  findSimilarKnownAddress,
  freezeIntent,
  isApprovalTimeout,
  isDust,
  isInsufficient,
  knownAddressesFor,
  looksLikeRecipientAddress,
  maxAmount,
  networkForChain,
  networkIsMainnet,
  parseDecimal,
  parseScannedRecipient,
  sampleApprovalRequest,
  sampleFeeEstimates,
  sendSelectable,
  type ApprovalRequest,
  type FeeLevel,
  type KnownAddress,
  type SendAccount,
  type SendIntent,
  type SendStep,
} from './sendModel';
import { chainFamily, sendChipFor, type ChainId } from '$lib/wallet/walletModel';

export type SendPhase = 'idle' | 'awaiting' | 'confirm' | 'broadcasting' | 'success' | 'error' | 'expired';

export interface SendFlowOptions {
  demo?: boolean;
  demoStep?: SendStep | null;
  initialChain?: ChainId | null;
  initialNetwork?: string | null;
  initialTo?: string;
  initialAmount?: string;
  initialToken?: string;
  initialFrom?: string;
}

export interface SendTokenOption {
  network: string;
  address: string;
  name: string;
  symbol: string;
  decimals: number;
}

function asTokenOption(token: SavedToken | TokenMetadata, network?: string): SendTokenOption {
  return {
    network: network ?? (token as SavedToken).network ?? '',
    address: token.address,
    name: token.name,
    symbol: token.symbol,
    decimals: token.decimals,
  };
}

function stepForSeed(
  demo: boolean,
  demoStep: SendStep | null,
  chain: ChainId | null,
  to: string,
  amount: string,
): SendStep {
  if (demo && demoStep) return demoStep;
  if (!chain) return 'asset';
  if (demo) {
    if (to && amount) return 'fee';
    if (to) return 'amount';
    return 'recipient';
  }
  // Deep links never skip the recipient gate: start on Recipient and let
  // onMountInit validate the address, poison check and amount before moving.
  return 'recipient';
}

export function createSendFlow(options: SendFlowOptions = {}) {
  const demo = options.demo ?? false;
  const demoStep = options.demoStep ?? null;
  const initialTo = options.initialTo ?? '';
  const initialAmount = options.initialAmount ?? '';
  const initialToken = (options.initialToken ?? '').trim();
  const initialChain: ChainId | null =
    options.initialChain ?? (initialToken ? 'evm' : null);
  const savedToken: SavedToken | undefined = initialToken
    ? tokenStore.tokens.find(
        (token) =>
          token.address.toLowerCase() === initialToken.toLowerCase() &&
          (!options.initialNetwork || token.network === options.initialNetwork),
      )
    : undefined;
  const initialNetwork = options.initialNetwork ?? savedToken?.network ?? null;
  // Deep-link source-account hint. Only valid for the exact network it was
  // seeded for; cleared on any asset switch / reset so a stale id from another
  // network can never shadow the account chosen for the new asset.
  let fromHint = $state(options.initialFrom ?? '');

  function seedNetwork(): string {
    if (!initialChain) return '';
    if (demo) return CHAIN_NETWORK[initialChain];
    if (
      initialNetwork &&
      chainFamily(initialNetwork) === initialChain &&
      (vault.networks.length === 0 || vault.networks.some((n) => n.id === initialNetwork))
    ) {
      return initialNetwork;
    }
    return networkForChain(initialChain, vault.networks);
  }

  let chain = $state<ChainId | null>(initialChain);
  let networkOverride = $state(seedNetwork());
  let step = $state<SendStep>(stepForSeed(demo, demoStep, initialChain, initialTo, initialAmount));
  let to = $state(
    initialTo || (demo && initialChain && stepForSeed(demo, demoStep, initialChain, '', '') !== 'asset' ? sampleAddress(initialChain) : ''),
  );
  let amount = $state(
    initialAmount ||
      (demo && demoStep && ['amount', 'fee', 'review', 'confirm'].includes(demoStep)
        ? '0.001'
        : ''),
  );
  let feeLevel = $state<FeeLevel>('medium');
  let feeEstimates = $state<FeeEstimate[]>(demo ? sampleFeeEstimates() : []);
  let feeLoading = $state(false);
  let feeError = $state('');
  let recipientError = $state('');
  let validating = $state(false);
  let intent = $state<SendIntent | null>(null);
  let request = $state<ApprovalRequest | null>(null);
  let phase = $state<SendPhase>('idle');
  let tx = $state<{ txid: string } | null>(null);
  let failure = $state('');
  let failureDetails = $state('');
  let busy = $state(false);
  let broadcastSeconds = $state(0);
  let betaApprovedNetwork = $state<string | null>(null);
  let tokenContract = $state(initialToken);
  let tokenMeta = $state<TokenMetadata | null>(savedToken ?? null);
  let tokenRawBalance = $state('');
  let tokenLoading = $state(false);
  let tokenError = $state('');
  let testnetNotice = $state('');
  let bookEntries = $state<AddressBookEntry[]>([]);
  let bookLoading = $state(false);
  let saveBusy = $state(false);
  let saveError = $state('');
  let saveMessage = $state('');
  let poisonAcknowledged = $state(false);
  let historyAddresses = $state<string[]>([]);
  let seedRecipientGate = !demo && Boolean(initialChain && initialTo.trim());
  let seedGateActive = seedRecipientGate;

  let destroyed = false;
  let broadcastTimer: ReturnType<typeof setInterval> | null = null;
  let feeSeq = 0;
  let lastFeeKey = '';

  function networkForCurrent(): string {
    if (!chain) return '';
    if (demo) return CHAIN_NETWORK[chain];
    const list = vault.networks;
    if (
      networkOverride &&
      chainFamily(networkOverride) === chain &&
      (list.length === 0 || list.some((n) => n.id === networkOverride))
    ) {
      return networkOverride;
    }
    return networkForChain(chain, list);
  }

  function currentAccount(): SendAccount | null {
    if (!chain || demo) return null;
    const accounts = vault.accounts as SendAccount[];
    const network = networkForCurrent();
    if (fromHint && network) {
      const match = accounts.find(
        (account) =>
          account.network === network &&
          (account.id === fromHint ||
            account.address.toLowerCase() === fromHint.trim().toLowerCase()),
      );
      if (match) return match;
    }
    return accountForNetwork(accounts, network, chain);
  }

  function watchedTokens(): SendTokenOption[] {
    const options = tokenStore.tokens.map((token) => asTokenOption(token));
    if (tokenContract && tokenMeta && !options.some((t) => t.address.toLowerCase() === tokenContract.toLowerCase() && t.network === networkForCurrent())) {
      options.unshift(asTokenOption(tokenMeta, networkForCurrent()));
    }
    return options;
  }

  function isTokenAsset(): boolean {
    return Boolean(tokenContract);
  }

  function symbol(): string {
    if (isTokenAsset()) return tokenMeta?.symbol ?? tokenContract.slice(0, 6);
    if (!chain) return '';
    if (demo) return CHAIN_SYMBOL[chain];
    const spec = vault.networks.find((n) => n.id === networkForCurrent());
    return spec?.unit ?? spec?.symbol ?? CHAIN_SYMBOL[chain];
  }

  function nativeSymbol(): string {
    if (!chain) return '';
    if (demo) return CHAIN_SYMBOL[chain];
    const spec = vault.networks.find((n) => n.id === networkForCurrent());
    return spec?.unit ?? spec?.symbol ?? CHAIN_SYMBOL[chain];
  }

  function decimals(): number {
    if (isTokenAsset()) return tokenMeta?.decimals ?? 18;
    return decimalsForNetwork(networkForCurrent() || (chain ? CHAIN_NETWORK[chain] : 'bitcoin'));
  }

  function from(): string {
    if (!chain) return '';
    if (demo) return sampleAddress(chain);
    return currentAccount()?.address ?? '';
  }

  function fromBalance(): string {
    if (!chain) return '0';
    if (isTokenAsset()) {
      if (demo) return '100';
      return tokenRawBalance ? fromBaseUnits(tokenRawBalance, decimals()) : '0';
    }
    if (demo) return '0.345';
    return accountBalanceString(currentAccount());
  }

  function fee(): string {
    return currentFeeString(feeEstimates, feeLevel);
  }

  function total(): string {
    if (isTokenAsset()) return amount.trim();
    return addDecimals(amount.trim(), fee(), decimals());
  }

  function amountBaseUnits(): string | null {
    if (!chain) return null;
    return toBaseUnits(amount.trim(), decimals());
  }

  function amountError(): string {
    const text = amount.trim();
    if (!text) return '';
    const places = decimals();
    const parsed = parseDecimal(text, places);
    if (parsed === null || parsed <= 0n) return INVALID_AMOUNT_TEXT;
    const base = toBaseUnits(text, places);
    if (base === null || BigInt(base) <= 0n) return INVALID_AMOUNT_TEXT;
    if (!isTokenAsset() && chain && isDust(text, networkForCurrent() || CHAIN_NETWORK[chain])) {
      return DUST_TEXT;
    }
    if (isTokenAsset()) {
      if (isInsufficient(text, '0', fromBalance(), places)) return INSUFFICIENT_TEXT;
    } else if (chain && isInsufficient(text, fee() || '0', fromBalance(), places)) {
      return INSUFFICIENT_TEXT;
    }
    return '';
  }

  function canContinueAmount(): boolean {
    if (!amount.trim() || amountError() !== '' || fee() === '' || feeLoading) return false;
    if (isTokenAsset() && (!tokenMeta || tokenLoading || tokenError !== '')) return false;
    return true;
  }

  function testnetOnlyBlocked(): boolean {
    if (demo || !chain) return false;
    return vault.testnetOnly === true && networkIsMainnet(networkForCurrent(), vault.networks);
  }

  function testnetBlockText(): string {
    return testnetNotice || (testnetOnlyBlocked() ? TESTNET_ONLY_BLOCK_TEXT : '');
  }

  function sourceBlockText(): string {
    const account = currentAccount();
    if (account?.watch_only) return WATCH_ONLY_SEND_TEXT;
    if (account?.hardware) return HARDWARE_SEND_TEXT;
    return '';
  }

  // ── Address book picker + anti-poisoning guard ──────────────────────────

  function currentBookEntries(): AddressBookEntry[] {
    return addressBookEntriesFor(bookEntries, networkForCurrent());
  }

  function knownForRecipient(): KnownAddress[] {
    const network = networkForCurrent();
    if (!network) return [];
    return knownAddressesFor(network, bookEntries, vault.accounts as SendAccount[], historyAddresses);
  }

  function similarAddress(): KnownAddress | null {
    if (!to.trim()) return null;
    return findSimilarKnownAddress(to, knownForRecipient());
  }

  function poisonBlocked(): boolean {
    return similarAddress() !== null && !poisonAcknowledged;
  }

  /** Single entry point for recipient edits so the poison ack resets on change. */
  function updateRecipient(value: string): void {
    if (value !== to) {
      poisonAcknowledged = false;
      saveError = '';
      saveMessage = '';
    }
    to = value;
  }

  async function loadAddressBook(): Promise<void> {
    if (bookLoading) return;
    bookLoading = true;
    try {
      const entries = await addressBookList();
      if (Array.isArray(entries)) bookEntries = entries;
    } catch {
      // keep whatever is loaded — the picker simply stays empty
    } finally {
      bookLoading = false;
    }
  }

  /**
   * Load recent counterparties for the selected network so the anti-poisoning
   * guard also compares against history (not just the address book + accounts).
   */
  async function loadRecipientHistory(): Promise<void> {
    if (demo || !chain) return;
    const network = networkForCurrent();
    if (!network) return;
    const accounts = (vault.accounts as SendAccount[]).filter(
      (account) => account.network === network && account.address,
    );
    if (accounts.length === 0) {
      historyAddresses = [];
      return;
    }
    if (typeof getTransactionHistory !== 'function') return;
    const own = new Set(accounts.map((account) => account.address.toLowerCase()));
    const histories = await Promise.all(
      accounts.map(async (account) => {
        try {
          return await getTransactionHistory(account.address, network, 20);
        } catch {
          return [];
        }
      }),
    );
    const seen = new Set<string>();
    const out: string[] = [];
    for (const transactions of histories) {
      for (const tx of transactions ?? []) {
        for (const candidate of [tx.to, tx.from]) {
          const value = typeof candidate === 'string' ? candidate.trim() : '';
          if (!value) continue;
          const lower = value.toLowerCase();
          if (own.has(lower) || seen.has(lower)) continue;
          seen.add(lower);
          out.push(value);
        }
      }
    }
    historyAddresses = out;
  }

  async function saveRecipientToBook(name: string): Promise<void> {
    if (saveBusy) return;
    const address = to.trim();
    const trimmedName = name.trim();
    const network = networkForCurrent();
    if (!address || !network) {
      saveError = EMPTY_ADDRESS_TEXT;
      return;
    }
    if (!trimmedName) {
      saveError = ADDRESS_BOOK_NAME_REQUIRED_TEXT;
      return;
    }
    saveBusy = true;
    saveError = '';
    saveMessage = '';
    try {
      const entry = await addressBookAdd({ network, address, name: trimmedName });
      const rest = bookEntries.filter((item) => item.id !== entry.id);
      bookEntries = [...rest, entry].sort((a, b) => {
        const an = a.name.toLowerCase();
        const bn = b.name.toLowerCase();
        if (an !== bn) return an < bn ? -1 : 1;
        if (a.name !== b.name) return a.name < b.name ? -1 : 1;
        return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
      });
      saveMessage = `Saved “${entry.name}” to the address book.`;
    } catch (e) {
      saveError = describeIpcError(e).message;
    } finally {
      saveBusy = false;
    }
  }

  function setPoisonAcknowledged(checked: boolean): void {
    poisonAcknowledged = checked;
  }

  function resetDraft(next: ChainId): void {
    recipientError = '';
    feeError = '';
    amount = demo ? '0.001' : '';
    feeEstimates = demo ? sampleFeeEstimates() : [];
    feeLevel = 'medium';
    feeLoading = false;
    if (demo) updateRecipient(sampleAddress(next));
  }

  async function ensureMainnetApproved(net: string): Promise<boolean> {
    if (demo) return true;
    if (betaApprovedNetwork === net) return true;
    const ok = await guardMainnetAction(net);
    if (ok) betaApprovedNetwork = net;
    return ok;
  }

  async function selectAsset(next: ChainId): Promise<boolean> {
    if (!sendSelectable(sendChipFor(next))) return false;
    if (demo) {
      networkOverride = CHAIN_NETWORK[next];
      chain = next;
      fromHint = '';
      tokenContract = '';
      tokenMeta = null;
      tokenRawBalance = '';
      resetDraft(next);
      step = 'recipient';
      return true;
    }
    const nextNetwork = networkForChain(next, vault.networks);
    if (vault.testnetOnly === true && networkIsMainnet(nextNetwork, vault.networks)) {
      testnetNotice = TESTNET_ONLY_BLOCK_TEXT;
      return false;
    }
    if (!(await ensureMainnetApproved(nextNetwork))) return false;
    testnetNotice = '';
    chain = next;
    networkOverride = nextNetwork;
    fromHint = '';
    tokenContract = '';
    tokenMeta = null;
    tokenRawBalance = '';
    tokenError = '';
    tokenLoading = false;
    resetDraft(next);
    step = 'recipient';
    void loadRecipientHistory();
    return true;
  }

  async function loadTokenBalance(): Promise<void> {
    if (!tokenContract) return;
    if (demo) {
      tokenRawBalance = '1000000';
      return;
    }
    const net = networkForCurrent();
    const owner = from();
    if (!net || !owner) {
      tokenRawBalance = '';
      return;
    }
    try {
      const raw = await tokenBalance(net, tokenContract, owner);
      tokenRawBalance = typeof raw === 'string' ? raw : '0';
      tokenError = '';
    } catch (e) {
      tokenRawBalance = '';
      tokenError = errorMessage(e) || TOKEN_ERROR_TEXT;
    }
  }

  async function selectTokenAsset(option: SendTokenOption): Promise<boolean> {
    if (demo) {
      chain = 'evm';
      networkOverride = option.network || CHAIN_NETWORK.evm;
      fromHint = '';
      tokenContract = option.address;
      tokenMeta = { name: option.name, symbol: option.symbol, decimals: option.decimals, address: option.address };
      tokenRawBalance = '1000000';
      resetDraft('evm');
      step = 'recipient';
      return true;
    }
    if (vault.testnetOnly === true && networkIsMainnet(option.network, vault.networks)) {
      testnetNotice = TESTNET_ONLY_BLOCK_TEXT;
      return false;
    }
    if (!(await ensureMainnetApproved(option.network))) return false;
    testnetNotice = '';
    chain = 'evm';
    networkOverride = option.network || networkForChain('evm', vault.networks);
    fromHint = '';
    tokenContract = option.address;
    tokenMeta = { name: option.name, symbol: option.symbol, decimals: option.decimals, address: option.address };
    tokenRawBalance = '';
    tokenError = '';
    tokenLoading = true;
    resetDraft('evm');
    step = 'recipient';
    void loadRecipientHistory();
    await loadTokenBalance();
    tokenLoading = false;
    return true;
  }

  async function loadTokenDetails(): Promise<void> {
    if (!tokenContract) return;
    if (demo) {
      tokenRawBalance = '1000000';
      if (!tokenMeta) {
        tokenMeta = { name: 'Demo Token', symbol: 'TKN', decimals: 6, address: tokenContract };
      }
      return;
    }
    tokenLoading = true;
    tokenError = '';
    const net = networkForCurrent();
    try {
      if (!tokenMeta) {
        const meta = await tokenMetadata(net, tokenContract);
        tokenMeta = {
          name: meta.name,
          symbol: meta.symbol,
          decimals: meta.decimals,
          address: meta.address || tokenContract,
        };
      }
      await loadTokenBalance();
    } catch (e) {
      tokenError = errorMessage(e) || TOKEN_ERROR_TEXT;
    } finally {
      tokenLoading = false;
    }
  }

  async function continueRecipient(): Promise<void> {
    const address = to.trim();
    if (!address) {
      recipientError = EMPTY_ADDRESS_TEXT;
      return;
    }
    // Anti-poisoning guard: a look-alike of a known address cannot be
    // continued until the user explicitly confirms it.
    if (poisonBlocked()) return;
    if (demo) {
      recipientError = '';
      step = 'amount';
      return;
    }
    validating = true;
    try {
      const ok = await validateAddress(address, networkForCurrent());
      if (!ok) {
        recipientError = INVALID_ADDRESS_TEXT;
        return;
      }
      recipientError = '';
      step = 'amount';
    } catch (e) {
      recipientError = errorMessage(e) || INVALID_ADDRESS_TEXT;
    } finally {
      validating = false;
    }
  }

  async function refreshFeeEstimates(): Promise<void> {
    if (!chain) return;
    if (demo) {
      if (feeEstimates.length === 0) feeEstimates = sampleFeeEstimates();
      feeLoading = false;
      return;
    }
    const net = networkForCurrent();
    const recipient = to.trim();
    if (!net || !recipient) return;
    const seq = ++feeSeq;
    feeLoading = true;
    try {
      const estimates = await estimateFee(net, recipient, amount.trim() || '0');
      if (seq !== feeSeq) return;
      feeEstimates = Array.isArray(estimates) ? estimates : [];
      feeError = feeEstimates.length === 0 ? NO_FEE_TEXT : '';
      if (!feeEstimates.some((estimate) => estimate.level === feeLevel) && feeEstimates.length > 0) {
        const preferred = feeEstimates.find((estimate) => estimate.level === 'medium') ?? feeEstimates[0];
        if (preferred) feeLevel = preferred.level;
      }
    } catch (e) {
      if (seq !== feeSeq) return;
      feeError = errorMessage(e);
    } finally {
      if (seq === feeSeq) feeLoading = false;
    }
  }

  async function setMax(): Promise<void> {
    if (!chain) return;
    if (isTokenAsset()) {
      if (!demo && tokenRawBalance === '') await loadTokenBalance();
      amount = fromBaseUnits(tokenRawBalance || '0', decimals());
      if (!demo) void refreshFeeEstimates();
      return;
    }
    let feeNow = currentFeeString(feeEstimates, feeLevel);
    if (!feeNow && !demo) {
      await refreshFeeEstimates();
      feeNow = currentFeeString(feeEstimates, feeLevel);
    }
    amount = maxAmount(fromBalance(), feeNow || '0', decimals());
    if (!demo) void refreshFeeEstimates();
  }

  function buildIntent(): SendIntent | null {
    if (!chain) return null;
    const text = amount.trim();
    const feeNow = fee();
    const totalNow = total();
    if (!text || !feeNow || !totalNow) return null;
    const base = amountBaseUnits() ?? toBaseUnits(text, decimals());
    if (!base) return null;
    if (isTokenAsset() && tokenMeta) {
      return freezeIntent({
        chain,
        network: networkForCurrent(),
        from: from(),
        to: to.trim(),
        amount: text,
        amountBaseUnits: base,
        feeLevel,
        fee: feeNow,
        total: totalNow,
        symbol: tokenMeta.symbol,
        accountIndex: currentAccount()?.index ?? 0,
        assetKind: 'erc20',
        token: tokenContract,
        tokenDecimals: tokenMeta.decimals,
        approvalMethod: SEND_TOKEN_APPROVAL_METHOD,
        feeSymbol: nativeSymbol(),
      });
    }
    return freezeIntent({
      chain,
      network: networkForCurrent(),
      from: from(),
      to: to.trim(),
      amount: text,
      amountBaseUnits: base,
      feeLevel,
      fee: feeNow,
      total: totalNow,
      symbol: symbol(),
      accountIndex: currentAccount()?.index ?? 0,
    });
  }

  function startBroadcastTimer(): void {
    stopBroadcastTimer();
    broadcastSeconds = 0;
    broadcastTimer = setInterval(() => {
      broadcastSeconds += 1;
    }, 1000);
  }

  function stopBroadcastTimer(): void {
    if (broadcastTimer) {
      clearInterval(broadcastTimer);
      broadcastTimer = null;
    }
  }

  async function startSigning(): Promise<void> {
    if (phase !== 'idle' || offline() || !chain || sourceBlockText() !== '' || testnetOnlyBlocked() || !from()) {
      return;
    }
    const frozen = buildIntent();
    if (!frozen) return;
    if (!(await ensureMainnetApproved(frozen.network))) return;
    intent = frozen;
    step = 'confirm';

    if (demo) {
      request = sampleApprovalRequest(frozen);
      phase = 'confirm';
      return;
    }

    phase = 'awaiting';
    approvalBridge.start();
    try {
      const pendingSend = frozen.token
        ? sendToken({
            network: frozen.network,
            token: frozen.token,
            from: frozen.from,
            to: frozen.to,
            amount: frozen.amountBaseUnits,
            accountIndex: frozen.accountIndex ?? 0,
          })
        : sendTransaction({
            from: frozen.from,
            to: frozen.to,
            amount: frozen.amountBaseUnits,
            network: frozen.network,
            feeLevel: frozen.feeLevel,
            accountIndex: frozen.accountIndex ?? 0,
          });
      void pendingSend
        .then((result) => {
          if (destroyed) return;
          if (phase === 'error' || phase === 'expired') return;
          stopBroadcastTimer();
          request = null;
          tx = { txid: result.txid };
          phase = 'success';
        })
        .catch((e) => {
          if (destroyed) return;
          stopBroadcastTimer();
          request = null;
          if (isApprovalTimeout(e)) {
            phase = 'expired';
            failure = EXPIRED_TEXT;
          } else if (phase !== 'error') {
            phase = 'error';
            failure = errorMessage(e);
            failureDetails = errorDetailsText(e, frozen);
          }
        });
    } catch (e) {
      request = null;
      phase = 'error';
      failure = errorMessage(e);
      failureDetails = errorDetailsText(e, frozen);
    }
  }

  function syncApproval(): void {
    if (!intent || (phase !== 'awaiting' && phase !== 'confirm')) return;
    const match = approvalBridge.requestForIntent(intent);
    if (!match) return;
    if (!request || request.id !== match.id) request = match;
    if (phase === 'awaiting') phase = 'confirm';
  }

  async function handleSign(): Promise<void> {
    if (!request || !intent || busy) return;
    const current = request;
    busy = true;
    try {
      if (demo) {
        request = null;
        tx = { txid: 'demo0000000000000000000000000000000000000000000000000000000000000001' };
        phase = 'success';
        return;
      }
      await approvalBridge.respond(current.id, true);
      if (phase === 'awaiting' || phase === 'confirm') {
        request = null;
        phase = 'broadcasting';
        startBroadcastTimer();
      }
    } catch (e) {
      stopBroadcastTimer();
      request = null;
      phase = 'error';
      failure = errorMessage(e);
      failureDetails = errorDetailsText(e, intent);
    } finally {
      busy = false;
    }
  }

  async function handleReject(): Promise<void> {
    if (!request || busy) return;
    const current = request;
    busy = true;
    try {
      if (demo) {
        request = null;
        phase = 'error';
        failure = REJECTED_TEXT;
        failureDetails = REJECTED_TEXT;
        return;
      }
      await approvalBridge.respond(current.id, false);
      stopBroadcastTimer();
      request = null;
      phase = 'error';
      failure = REJECTED_TEXT;
      failureDetails = `${REJECTED_TEXT}\napproval: ${current.id}`;
    } catch (e) {
      request = null;
      phase = 'error';
      failure = errorMessage(e);
      failureDetails = errorDetailsText(e, intent);
    } finally {
      busy = false;
    }
  }

  function goBack(): void {
    if (step === 'confirm' || phase !== 'idle') return;
    const index = SEND_STEPS.indexOf(step);
    if (index <= 0) return;
    step = SEND_STEPS[index - 1];
    if (step === 'recipient') recipientError = '';
  }

  function advance(): void {
    if (phase !== 'idle') return;
    if (step === 'asset') {
      if (chain && !testnetOnlyBlocked()) step = 'recipient';
      return;
    }
    if (step === 'recipient') {
      void continueRecipient();
      return;
    }
    if (step === 'amount') {
      if (canContinueAmount()) {
        if (!demo) void refreshFeeEstimates();
        step = 'fee';
      }
      return;
    }
    if (step === 'fee') {
      if (fee()) step = 'review';
      return;
    }
    if (step === 'review') {
      void startSigning();
    }
  }

  function backToReview(): void {
    stopBroadcastTimer();
    phase = 'idle';
    request = null;
    tx = null;
    failure = '';
    failureDetails = '';
    busy = false;
    step = 'review';
  }

  function resetFlow(): void {
    stopBroadcastTimer();
    phase = 'idle';
    intent = null;
    request = null;
    tx = null;
    failure = '';
    failureDetails = '';
    busy = false;
    broadcastSeconds = 0;
    recipientError = '';
    feeError = '';
    testnetNotice = '';
    chain = null;
    networkOverride = '';
    fromHint = '';
    tokenContract = '';
    tokenMeta = null;
    tokenRawBalance = '';
    tokenError = '';
    tokenLoading = false;
    to = '';
    poisonAcknowledged = false;
    saveError = '';
    saveMessage = '';
    amount = '';
    feeEstimates = demo ? sampleFeeEstimates() : [];
    feeLevel = 'medium';
    step = 'asset';
  }

  async function applyTokenScan(
    token: string,
    networkHint: string,
    rawAmount?: string,
    recipient?: string,
  ): Promise<void> {
    const network = networkHint || networkForChain('evm', vault.networks);
    if (!demo) {
      if (vault.networks.length > 0 && !vault.networks.some((n) => n.id === network)) {
        recipientError = `This token is on ${network}, which is not configured in this vault.`;
        return;
      }
      if (vault.testnetOnly === true && networkIsMainnet(network, vault.networks)) {
        testnetNotice = TESTNET_ONLY_BLOCK_TEXT;
        return;
      }
      if (!(await ensureMainnetApproved(network))) return;
    }
    chain = 'evm';
    networkOverride = network;
    fromHint = '';
    tokenContract = token;
    recipientError = '';
    if (recipient) updateRecipient(recipient);
    const saved = tokenStore.tokens.find(
      (entry) => entry.address.toLowerCase() === token.toLowerCase() && entry.network === network,
    );
    tokenMeta = saved ?? null;
    tokenRawBalance = '';
    tokenError = '';
    tokenLoading = !demo;
    if (demo) {
      tokenRawBalance = '1000000';
      if (!tokenMeta) {
        tokenMeta = { name: 'Demo Token', symbol: 'TKN', decimals: 6, address: token };
      }
    } else {
      await loadTokenDetails();
    }
    if (rawAmount && /^\d+$/.test(rawAmount) && tokenMeta) {
      amount = fromBaseUnits(rawAmount, tokenMeta.decimals);
    }
  }

  function applyScannedCode(payload: string): void {
    const parsed = parseScannedRecipient(payload);
    if (parsed.unsupported) {
      recipientError = parsed.unsupported;
      return;
    }
    if (!parsed.address) return;
    if (parsed.token) {
      // EIP-681 token transfer: route to the token flow, never native ETH to
      // the token contract. The recipient is only written once the token
      // scan guards (configured network / testnet-only / beta gate) pass.
      void applyTokenScan(
        parsed.token,
        parsed.network ?? '',
        parsed.tokenAmountRaw,
        parsed.address,
      );
      return;
    }
    updateRecipient(parsed.address);
    recipientError = '';
    if (parsed.amount && !amount.trim()) amount = parsed.amount;
  }

  /**
   * Deep-link seed gate: validate the seeded recipient, enforce the poisoning
   * guard, and only then advance to Amount/Fee when the amount is valid.
   */
  async function validateSeededRecipient(): Promise<void> {
    if (!seedRecipientGate) return;
    seedRecipientGate = false;
    if (demo || !chain || !to.trim()) {
      seedGateActive = false;
      return;
    }
    // Load the poison-check sources before validating the seeded recipient.
    await Promise.allSettled([loadAddressBook(), loadRecipientHistory()]);
    await continueRecipient();
    if (step !== 'amount') {
      seedGateActive = false;
      return;
    }
    if (!amount.trim()) {
      seedGateActive = false;
      // Preserve the old deep-link behaviour: fee estimates load on the
      // Amount step even before the user enters an amount.
      void refreshFeeEstimates();
      return;
    }
    if (amountError() !== '') {
      seedGateActive = false;
      return;
    }
    seedGateActive = false;
    step = 'fee';
    void refreshFeeEstimates();
  }

  function syncFeeEffectKey(): boolean {
    // Read every reactive dependency before any early return so the effect
    // keeps tracking step/amount even while the seed gate is active.
    const currentStep = step;
    const currentChain = chain;
    const key = `${networkForCurrent()}|${tokenContract}|${to}|${amount}`;
    // The seed gate drives its own single fee refresh once validation passes.
    if (seedGateActive) return false;
    if (currentStep !== 'amount' || !currentChain) return false;
    if (key === lastFeeKey) return false;
    lastFeeKey = key;
    return true;
  }

  function onMountInit(): void {
    if (!seedRecipientGate) {
      void loadAddressBook();
      void loadRecipientHistory();
    }
    if (demo && step === 'confirm' && !intent) {
      const frozen = buildIntent();
      if (frozen) {
        intent = frozen;
        request = sampleApprovalRequest(frozen);
        phase = 'confirm';
      }
    }
    if (!demo && step === 'confirm') {
      approvalBridge.start();
    }
    if (tokenContract) {
      // Load metadata/balance first so seeded token amounts are validated
      // against the real token decimals/balance before any step advance.
      void loadTokenDetails().then(() => validateSeededRecipient());
    } else {
      void validateSeededRecipient();
    }
    if (step === 'amount' || step === 'fee') {
      void refreshFeeEstimates();
    }
  }

  function destroy(): void {
    destroyed = true;
    stopBroadcastTimer();
    approvalBridge.stop();
  }

  function offline(): boolean {
    return !demo && !vault.connected;
  }

  return {
    // state getters
    get demo() { return demo; },
    get isToken() { return isTokenAsset(); },
    get chain() { return chain; },
    get network() { return networkForCurrent(); },
    get step() { return step; },
    get to() { return to; },
    get amount() { return amount; },
    get feeLevel() { return feeLevel; },
    get feeEstimates() { return feeEstimates; },
    get feeLoading() { return feeLoading; },
    get fee() { return fee(); },
    get feeError() { return feeError; },
    get total() { return total(); },
    get symbol() { return symbol(); },
    get feeSymbol() { return nativeSymbol(); },
    get decimals() { return decimals(); },
    get from() { return from(); },
    get fromBalance() { return fromBalance(); },
    get amountBaseUnits() { return amountBaseUnits(); },
    get amountError() { return amountError(); },
    get canContinueAmount() { return canContinueAmount(); },
    get recipientError() { return recipientError; },
    get validating() { return validating; },
    get watchOnlySource() { return Boolean(currentAccount()?.watch_only); },
    get hardwareSource() { return Boolean(currentAccount()?.hardware); },
    get sourceBlockText() { return sourceBlockText(); },
    get testnetOnlyBlocked() { return testnetOnlyBlocked(); },
    get testnetBlockText() { return testnetBlockText(); },
    get offline() { return offline(); },
    get locked() { return phase !== 'idle'; },
    get phase() { return phase; },
    get intent() { return intent; },
    get request() { return request; },
    get tx() { return tx; },
    get failure() { return failure; },
    get failureDetails() { return failureDetails; },
    get busy() { return busy; },
    get broadcastSeconds() { return broadcastSeconds; },
    get tokenMeta() { return tokenMeta; },
    get tokenContract() { return tokenContract; },
    get tokenLoading() { return tokenLoading; },
    get tokenError() { return tokenError; },
    get tokenBalance() { return fromBalance(); },
    get accountIndex() { return currentAccount()?.index ?? 0; },
    get tokenOptions() { return watchedTokens(); },
    get addressBookEntries() { return currentBookEntries(); },
    get similarAddress() { return similarAddress(); },
    get poisonAcknowledged() { return poisonAcknowledged; },
    get poisonBlocked() { return poisonBlocked(); },
    get canSaveRecipient() { return looksLikeRecipientAddress(to); },
    get saveBusy() { return saveBusy; },
    get saveError() { return saveError; },
    get saveMessage() { return saveMessage; },
    // constants/helpers for templates
    sendSelectable,
    feeToDecimal,
    broadcastingText: BROADCASTING_TEXT,
    waitingText: WAITING_TEXT,
    // actions
    setTo(value: string) { updateRecipient(value); recipientError = ''; },
    setPoisonAcknowledged,
    saveRecipientToBook,
    loadAddressBook,
    setAmount(value: string) { amount = value; },
    setFeeLevel(level: FeeLevel) { feeLevel = level; },
    selectAsset,
    selectTokenAsset,
    continueRecipient,
    refreshFeeEstimates,
    setMax,
    buildIntent,
    startSigning,
    syncApproval,
    handleSign,
    handleReject,
    goBack,
    advance,
    backToReview,
    resetFlow,
    applyScannedCode,
    syncFeeEffectKey,
    onMountInit,
    destroy,
  };
}

export type SendFlowController = ReturnType<typeof createSendFlow>;
