<script lang="ts">
  /**
   * Bitcoin multisig card (capabilities page) — slim entry point.
   *
   * The full m-of-n workbench (Create / Your multisigs / Build spend PSBT /
   * Sign PSBT / Finalize & broadcast) lives on the dedicated /multisig route
   * (P2b); this card keeps the capabilities page honest and links there.
   */
  import { goto } from '$app/navigation';
  import { Button, Card } from '$lib/ui';
  import { vault } from '$lib/vault.svelte';
  import type { Account } from '$lib/types';
  import { MULTISIG_COSIGNER_NOTE, multisigAccounts } from './multisigModel';

  let accounts = $derived(multisigAccounts((vault.accounts ?? []) as Account[]));
</script>

<Card
  title="Bitcoin multisig"
  lede="Create a native SegWit (P2WSH) m-of-n multisig account, build spend PSBTs, collect signatures across cosigners, then finalize and broadcast."
>
  <div class="multisig-card" data-testid="multisig-card">
    <p class="note" data-testid="multisig-cosigner-note">{MULTISIG_COSIGNER_NOTE}</p>
    <p class="count" data-testid="multisig-card-count">
      {accounts.length === 0
        ? 'No multisig accounts yet.'
        : `${accounts.length} multisig account${accounts.length === 1 ? '' : 's'} saved.`}
    </p>
    <div class="actions">
      <Button
        variant="primary"
        label="Open multisig workbench"
        icon="key"
        onclick={() => void goto('/multisig')}
      />
    </div>
  </div>
</Card>

<style>
  .multisig-card {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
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
  .count {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
</style>
