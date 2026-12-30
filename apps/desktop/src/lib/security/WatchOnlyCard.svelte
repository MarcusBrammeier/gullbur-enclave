<script lang="ts">
  /**
   * Watch-only accounts card.
   *
   * Add an address-only account for a supported network; the vault validates
   * the address for that network and persists the account with
   * `watch_only: true`. Watch-only accounts show balances but can never send
   * or sign.
   */
  import { addWatchOnlyAccount, vault } from '$lib/vault.svelte';
  import Field from '$lib/ui/Field.svelte';
  import type { Account } from '$lib/types';
  import { WATCH_ONLY_BADGE, WATCH_ONLY_EMPTY_TEXT } from './securityModel';

  let network = $state('');
  let address = $state('');
  let label = $state('');
  let busy = $state(false);
  let error = $state('');
  let success = $state('');

  let networks = $derived(vault.networks);
  let watchOnlyAccounts = $derived(
    vault.accounts.filter((account: Account) => account.watch_only === true),
  );

  $effect(() => {
    if (!network && networks.length > 0) {
      network = networks[0].id;
    }
  });

  async function submit(): Promise<void> {
    if (busy) return;
    const net = network.trim();
    const addr = address.trim();
    if (!net || !addr) {
      error = 'Choose a network and enter an address.';
      success = '';
      return;
    }
    busy = true;
    error = '';
    success = '';
    try {
      const result = await addWatchOnlyAccount({
        network: net,
        address: addr,
        label: label.trim() || undefined,
      });
      success = `Watch-only account added on ${result.network}.`;
      address = '';
      label = '';
    } catch (e) {
      error = e instanceof Error ? e.message : String(e ?? 'Could not add watch-only account.');
    } finally {
      busy = false;
    }
  }
</script>

<section class="watch-card" data-testid="watch-only-card" aria-label="Watch-only accounts">
  <h2 class="card-title">Watch-only accounts</h2>
  <p class="lede">
    Track an address you don't hold keys for. Watch-only accounts can show balances and history but
    can never send or sign.
  </p>

  <div class="form">
    <div class="field">
      <label for="watch-only-network">Network</label>
      <select id="watch-only-network" bind:value={network}>
        {#each networks as net (net.id)}
          <option value={net.id}>{net.name ?? net.id}</option>
        {/each}
      </select>
    </div>
    <Field id="watch-only-address" label="Address" bind:value={address} />
    <Field id="watch-only-label" label="Label (optional)" bind:value={label} />
    <div class="actions">
      <button
        type="button"
        class="btn primary"
        data-testid="watch-only-add"
        disabled={busy || !network || !address.trim()}
        onclick={() => void submit()}
      >
        {busy ? 'Adding…' : 'Add watch-only account'}
      </button>
    </div>
  </div>

  {#if error}
    <p class="error" role="alert" data-testid="watch-only-error">{error}</p>
  {/if}
  {#if success}
    <p class="success" role="status" data-testid="watch-only-success">{success}</p>
  {/if}

  {#if watchOnlyAccounts.length > 0}
    <ul class="watch-list" data-testid="watch-only-list">
      {#each watchOnlyAccounts as account (account.id)}
        <li class="watch-item" data-testid="watch-only-item">
          <div class="watch-meta">
            <span class="watch-name">{account.label ?? `${account.network} address`}</span>
            <span class="watch-address mono">{account.address}</span>
          </div>
          <span class="badge" data-testid="watch-only-badge">{WATCH_ONLY_BADGE}</span>
        </li>
      {/each}
    </ul>
  {:else}
    <p class="empty" data-testid="watch-only-empty">{WATCH_ONLY_EMPTY_TEXT}</p>
  {/if}
</section>

<style>
  .watch-card {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    margin-block-start: var(--g-space-24);
    padding: var(--g-space-16);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .card-title {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-semibold);
  }
  .lede {
    margin: 0;
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .form {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  label {
    font-size: 13px;
    font-weight: 510;
    color: var(--g-text-secondary);
  }
  select {
    height: 36px;
    padding: 0 var(--g-space-12);
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    font-size: 15px;
  }
  select:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .actions {
    display: flex;
    gap: var(--g-space-8);
  }
  .btn {
    height: 36px;
    padding-inline: var(--g-space-16);
    border-radius: var(--g-radius-input);
    border: none;
    font-size: var(--g-type-small-size);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
  }
  .btn:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }
  .btn.primary {
    background: var(--g-accent);
    color: var(--g-canvas);
    font-weight: var(--g-weight-semibold);
  }
  .error {
    margin: 0;
    color: var(--g-critical);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .success {
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
  .watch-list {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .watch-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--g-space-12);
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .watch-meta {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .watch-name {
    color: var(--g-text-primary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
  }
  .watch-address {
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: var(--g-font-mono, monospace);
  }
  .badge {
    flex: 0 0 auto;
    padding: var(--g-space-4) var(--g-space-8);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-chip);
    color: var(--g-text-secondary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
  }
  .empty {
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  @media (max-width: 599px) {
    .btn {
      height: 44px;
    }
  }
</style>
