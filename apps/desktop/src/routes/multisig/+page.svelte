<script lang="ts">
  /**
   * Multisig route — /multisig (P2b).
   *
   * First-class BTC P2WSH M-of-N workbench split from the 951-LOC
   * MultisigCard into five tabs with explicit state handoff:
   *
   *   Create → Your multisigs → Build spend PSBT → Sign PSBT → Finalize & broadcast
   *
   * Created spec/account feeds Build, a built PSBT prefills Sign, and a signed
   * PSBT prefills Finalize. Each tab is a small component under lib/multisig/tabs.
   */
  import '$lib/multisig/tabs/multisigTabs.css';
  import { Segmented } from '$lib/ui';
  import type { Account } from '$lib/types';
  import CreateTab from '$lib/multisig/tabs/CreateTab.svelte';
  import AccountsTab from '$lib/multisig/tabs/AccountsTab.svelte';
  import BuildTab from '$lib/multisig/tabs/BuildTab.svelte';
  import SignTab from '$lib/multisig/tabs/SignTab.svelte';
  import FinalizeTab from '$lib/multisig/tabs/FinalizeTab.svelte';
  import { MULTISIG_COSIGNER_NOTE } from '$lib/multisig/multisigModel';

  type TabId = 'create' | 'accounts' | 'build' | 'sign' | 'finalize';

  const TABS = [
    { value: 'create', label: 'Create' },
    { value: 'accounts', label: 'Your multisigs' },
    { value: 'build', label: 'Build spend PSBT' },
    { value: 'sign', label: 'Sign PSBT' },
    { value: 'finalize', label: 'Finalize & broadcast' },
  ];

  let tab = $state<TabId>('create');

  // Handoff state shared across tabs.
  let createdAccount = $state<Account | null>(null);
  let buildSelectedKey = $state('');
  let signPsbt = $state('');
  let signNetwork = $state('bitcoin');
  let finalizePsbt = $state('');
  let finalizeNetwork = $state('bitcoin');

  function handleCreated(info: { spec: { m: number; n: number }; account: Account }): void {
    createdAccount = info.account;
    buildSelectedKey = `${info.account.network}:${info.account.address}`;
    signNetwork = info.account.network;
    finalizeNetwork = info.account.network;
  }

  function handleBuildSelect(accountKey: string): void {
    buildSelectedKey = accountKey;
    tab = 'build';
  }

  function handleBuilt(payload: { network: string; psbt_hex: string }): void {
    signPsbt = payload.psbt_hex;
    signNetwork = payload.network;
    finalizeNetwork = payload.network;
  }

  function handleSigned(payload: { network: string; psbt_hex: string }): void {
    finalizePsbt = payload.psbt_hex;
    finalizeNetwork = payload.network;
  }
</script>

<div class="multisig-page" data-testid="multisig-page">
  <header class="page-header">
    <div>
      <h1>Multisig</h1>
      <p class="lede">
        Build, sign, finalize and broadcast native SegWit (P2WSH) m-of-n Bitcoin transactions.
        Public keys are canonicalized in BIP-67 order by the vault.
      </p>
    </div>
  </header>

  <p class="note" data-testid="multisig-cosigner-note">{MULTISIG_COSIGNER_NOTE}</p>

  <div class="tabs" data-testid="multisig-tabs">
    <Segmented options={TABS} bind:value={tab} ariaLabel="Multisig sections" />
  </div>

  <!-- Segmented is a radiogroup, so the active panel is a labelled region
       rather than a tabpanel (which would need a role="tab" controller). -->
  {#if tab === 'create'}
    <div role="region" aria-label="Create multisig" data-testid="multisig-panel-create">
      <CreateTab oncreated={handleCreated} oncontinue={() => (tab = 'build')} />
    </div>
  {:else if tab === 'accounts'}
    <div role="region" aria-label="Your multisigs" data-testid="multisig-panel-accounts">
      <AccountsTab onbuild={handleBuildSelect} oncreate={() => (tab = 'create')} />
    </div>
  {:else if tab === 'build'}
    <div role="region" aria-label="Build spend PSBT" data-testid="multisig-panel-build">
      <BuildTab
        bind:selectedKey={buildSelectedKey}
        {createdAccount}
        onbuilt={handleBuilt}
        oncontinue={() => (tab = 'sign')}
      />
    </div>
  {:else if tab === 'sign'}
    <div role="region" aria-label="Sign PSBT" data-testid="multisig-panel-sign">
      <SignTab
        bind:psbt={signPsbt}
        bind:network={signNetwork}
        onsigned={handleSigned}
        oncontinue={() => (tab = 'finalize')}
      />
    </div>
  {:else if tab === 'finalize'}
    <div role="region" aria-label="Finalize & broadcast" data-testid="multisig-panel-finalize">
      <FinalizeTab bind:psbt={finalizePsbt} bind:network={finalizeNetwork} />
    </div>
  {/if}
</div>

<style>
  .multisig-page {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .page-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--g-space-12);
  }
  h1 {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-heading-size);
    line-height: var(--g-type-heading-line);
    font-weight: var(--g-weight-semibold);
  }
  .lede {
    margin: var(--g-space-4) 0 0;
    max-inline-size: 720px;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .note {
    margin: 0;
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .tabs {
    display: flex;
    overflow-x: auto;
  }
</style>
