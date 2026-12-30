<script lang="ts">
  /**
   * Multisig · Build spend PSBT tab — picks a stored (or just-created)
   * multisig account, recipient, amount + fee in sats and calls
   * `vault.build_multisig_spend`. The built PSBT is handed to the page so
   * Sign PSBT is prefilled.
   */
  import { Button, CopyButton, Field, Select } from '$lib/ui';
  import { buildMultisigSpend, vault } from '$lib/vault.svelte';
  import type { Account } from '$lib/types';
  import {
    describeMultisigError,
    mOfN,
    multisigAccounts,
    multisigNetworkLabel,
    satsToBtc,
    shortenAddress,
    validateSpendForm,
  } from '../multisigModel';

  let {
    selectedKey = $bindable(''),
    createdAccount = null,
    onbuilt,
    oncontinue,
  }: {
    selectedKey?: string;
    createdAccount?: Account | null;
    onbuilt?: (payload: { network: string; psbt_hex: string }) => void;
    oncontinue?: () => void;
  } = $props();

  function accountKey(account: Account): string {
    return `${account.network}:${account.address}`;
  }

  let accounts = $derived.by(() => {
    const stored = multisigAccounts((vault.accounts ?? []) as Account[]);
    if (
      createdAccount &&
      createdAccount.multisig &&
      !stored.some((account) => accountKey(account) === accountKey(createdAccount))
    ) {
      return [createdAccount, ...stored];
    }
    return stored;
  });

  let selectedAccount = $derived(
    accounts.find((account) => accountKey(account) === selectedKey) ?? accounts[0] ?? null,
  );

  $effect(() => {
    if (
      accounts.length > 0 &&
      !accounts.some((account) => accountKey(account) === selectedKey)
    ) {
      selectedKey = accountKey(accounts[0]);
    }
  });

  let accountOptions = $derived(
    accounts.map((account) => ({
      value: accountKey(account),
      label: `${account.label ?? mOfN(account.multisig?.m ?? 0, account.multisig?.n ?? 0)} — ${multisigNetworkLabel(account.network)} — ${shortenAddress(account.address)}`,
    })),
  );

  let spendTo = $state('');
  let spendAmount = $state('');
  let spendFee = $state('');
  let spendBusy = $state(false);
  let spendError = $state('');
  let spendResult = $state<{ psbt_hex: string } | null>(null);

  let btcPreview = $derived(spendAmount.trim() ? satsToBtc(spendAmount) : '0');

  async function submitSpend(): Promise<void> {
    if (spendBusy) return;
    spendError = '';
    spendResult = null;
    const check = validateSpendForm({
      account: selectedAccount,
      to: spendTo,
      amount: spendAmount,
      fee: spendFee,
    });
    if (!check.ok) {
      spendError = check.error;
      return;
    }
    spendBusy = true;
    try {
      const result = await buildMultisigSpend(check.request);
      spendResult = result;
      onbuilt?.({ network: check.request.network, psbt_hex: result.psbt_hex });
    } catch (e) {
      spendError = describeMultisigError(e, 'Could not build spend PSBT.');
    } finally {
      spendBusy = false;
    }
  }
</script>

<div class="ms-tab" data-testid="multisig-spend-form">
  <div class="ms-form">
    {#if accounts.length === 0}
      <p class="ms-empty" data-testid="multisig-spend-empty">
        Create a multisig account before building a spend.
      </p>
    {/if}

    <Select
      id="multisig-spend-account"
      label="Multisig account"
      options={accountOptions}
      bind:value={selectedKey}
      disabled={accounts.length === 0}
    />

    <Field id="multisig-spend-to" label="Recipient address" bind:value={spendTo} />

    <div class="ms-row">
      <div class="ms-field">
        <label for="multisig-spend-amount">Amount (sats)</label>
        <input
          id="multisig-spend-amount"
          data-testid="multisig-spend-amount"
          type="text"
          inputmode="numeric"
          bind:value={spendAmount}
        />
        <p class="ms-helper" data-testid="multisig-spend-btc-preview">≈ {btcPreview} BTC</p>
      </div>
      <div class="ms-field">
        <label for="multisig-spend-fee">Fee (sats)</label>
        <input
          id="multisig-spend-fee"
          data-testid="multisig-spend-fee"
          type="text"
          inputmode="numeric"
          bind:value={spendFee}
        />
      </div>
    </div>

    <div class="ms-actions">
      <Button
        variant="primary"
        label={spendBusy ? 'Building…' : 'Build spend PSBT'}
        busy={spendBusy}
        onclick={() => void submitSpend()}
      />
    </div>
  </div>

  {#if spendError}
    <p class="ms-error" role="alert" data-testid="multisig-spend-error">{spendError}</p>
  {/if}

  {#if spendResult}
    <div class="ms-result" data-testid="multisig-spend-result">
      <div class="ms-result-block">
        <span class="ms-result-label">Unsigned PSBT</span>
        <code class="ms-value ms-mono" data-testid="multisig-spend-psbt">{spendResult.psbt_hex}</code>
      </div>
      <div class="ms-actions">
        <CopyButton value={spendResult.psbt_hex} label="Copy PSBT" />
        {#if oncontinue}
          <Button
            variant="secondary"
            label="Continue to Sign →"
            onclick={oncontinue}
          />
        {/if}
      </div>
    </div>
  {/if}
</div>
