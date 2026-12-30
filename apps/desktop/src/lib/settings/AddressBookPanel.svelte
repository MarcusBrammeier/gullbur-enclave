<script lang="ts">
  /**
   * Address book settings panel (`/settings#addressbook`).
   *
   * Lists the encrypted address-book entries (name, network badge, address
   * with Identicon + CopyButton, remove behind a confirmation Dialog) and an
   * add form (network / address / name → vault.address_book_add). Entry reads
   * are Open; mutations are protected, so locked-vault and validation errors
   * are mapped through errors.ts.
   */
  import { onMount } from 'svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import Card from '$lib/ui/Card.svelte';
  import CopyButton from '$lib/ui/CopyButton.svelte';
  import Dialog from '$lib/ui/Dialog.svelte';
  import EmptyState from '$lib/ui/EmptyState.svelte';
  import Field from '$lib/ui/Field.svelte';
  import Identicon from '$lib/ui/Identicon.svelte';
  import Select from '$lib/ui/Select.svelte';
  import Skeleton from '$lib/ui/Skeleton.svelte';
  import { addressBookAdd, addressBookList, addressBookRemove, vault } from '$lib/vault.svelte';
  import { describeIpcError } from '$lib/errors';
  import { truncateAddress } from '$lib/utils';
  import type { AddressBookEntry } from '$lib/types';

  let entries = $state<AddressBookEntry[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let addNetwork = $state('');
  let addAddress = $state('');
  let addName = $state('');
  let addError = $state('');
  let adding = $state(false);
  let removeTarget = $state<AddressBookEntry | null>(null);
  let removeOpen = $state(false);
  let removing = $state(false);
  let removeError = $state('');

  let networks = $derived(vault.networks ?? []);
  let networkOptions = $derived(
    networks.map((network) => ({
      value: network.id,
      label: network.name ? `${network.name} (${network.id})` : network.id,
    })),
  );

  function networkLabel(id: string): string {
    return networks.find((network) => network.id === id)?.name ?? id;
  }

  function isTestnet(id: string): boolean {
    return networks.find((network) => network.id === id)?.is_testnet === true;
  }

  function sortEntries(list: AddressBookEntry[]): AddressBookEntry[] {
    return [...list].sort((a, b) => {
      const an = a.name.toLowerCase();
      const bn = b.name.toLowerCase();
      if (an !== bn) return an < bn ? -1 : 1;
      if (a.name !== b.name) return a.name < b.name ? -1 : 1;
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
  }

  async function load(): Promise<void> {
    loading = true;
    loadError = '';
    try {
      const list = await addressBookList();
      entries = Array.isArray(list) ? sortEntries(list) : [];
    } catch (e) {
      loadError = describeIpcError(e).message;
      entries = [];
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    if (!addNetwork) addNetwork = networks[0]?.id ?? '';
    void load();
  });

  async function addEntry(): Promise<void> {
    if (adding) return;
    addError = '';
    const network = addNetwork.trim();
    const address = addAddress.trim();
    const name = addName.trim();
    if (!network) {
      addError = 'Choose a network.';
      return;
    }
    if (!address) {
      addError = 'Enter a recipient address.';
      return;
    }
    if (!name) {
      addError = 'Enter a name.';
      return;
    }
    adding = true;
    try {
      const entry = await addressBookAdd({ network, address, name });
      entries = sortEntries([...entries.filter((item) => item.id !== entry.id), entry]);
      addAddress = '';
      addName = '';
    } catch (e) {
      addError = describeIpcError(e).message;
    } finally {
      adding = false;
    }
  }

  function askRemove(entry: AddressBookEntry): void {
    removeTarget = entry;
    removeError = '';
    removeOpen = true;
  }

  async function confirmRemove(): Promise<void> {
    const target = removeTarget;
    if (!target || removing) return;
    removing = true;
    removeError = '';
    try {
      await addressBookRemove(target.id);
      entries = entries.filter((entry) => entry.id !== target.id);
      removeOpen = false;
      removeTarget = null;
    } catch (e) {
      removeError = describeIpcError(e).message;
    } finally {
      removing = false;
    }
  }
</script>

<div class="addressbook-panel" data-testid="addressbook-panel">
  <Card
    title="Saved addresses"
    lede="Recipient names and addresses are encrypted in the vault store. Entries are validated for their network."
  >
    {#if loading}
      <div class="rows-loading" data-testid="address-book-loading" aria-busy="true">
        {#each [0, 1] as slot (slot)}
          <div class="row-skeleton">
            <Skeleton width="32px" height="32px" radius="chip" />
            <div class="row-skeleton-text">
              <Skeleton width="160px" height="12px" radius="chip" />
              <Skeleton width="220px" height="10px" radius="chip" />
            </div>
          </div>
        {/each}
      </div>
    {:else if loadError}
      <div data-testid="address-book-load-error">
        <Callout tone="error" title="Couldn't load the address book">{loadError}</Callout>
      </div>
    {:else if entries.length === 0}
      <div data-testid="address-book-empty">
        <EmptyState
          icon="book"
          title="No saved addresses yet"
          description="Add a recipient below to pick them from the Send flow."
        />
      </div>
    {:else}
      <ul class="entry-list" data-testid="address-book-list">
        {#each entries as entry (entry.id)}
          <li class="entry-row" data-testid="address-book-row" data-entry-id={entry.id}>
            <Identicon address={entry.address} size={32} shape="rounded" />
            <div class="entry-main">
              <div class="entry-head">
                <span class="entry-name" data-testid="address-book-entry-name">{entry.name}</span>
                <span data-testid="address-book-network">
                  <Badge tone={isTestnet(entry.network) ? 'warn' : 'neutral'} label={networkLabel(entry.network)} />
                </span>
                {#if isTestnet(entry.network)}
                  <Badge tone="warn" label="Testnet" />
                {/if}
              </div>
              <code class="entry-address" title={entry.address}>{truncateAddress(entry.address)}</code>
            </div>
            <div class="entry-actions">
              <CopyButton value={entry.address} label="Copy" iconOnly ariaLabel={`Copy ${entry.name} address`} />
              <Button
                size="sm"
                variant="ghost"
                icon="trash"
                label="Remove"
                ariaLabel={`Remove ${entry.name}`}
                onclick={() => askRemove(entry)}
              />
            </div>
          </li>
        {/each}
      </ul>
    {/if}
  </Card>

  <Card title="Add address" lede="Names are trimmed and limited to 64 characters.">
    <form
      class="add-form"
      data-testid="address-book-add-form"
      onsubmit={(event) => {
        event.preventDefault();
        void addEntry();
      }}
    >
      <Select
        id="address-book-network"
        label="Network"
        bind:value={addNetwork}
        options={networkOptions}
        placeholder="Choose a network"
        disabled={networkOptions.length === 0 || adding}
      />
      <Field
        id="address-book-address"
        label="Address"
        placeholder="Recipient address"
        autocomplete="off"
        bind:value={addAddress}
      />
      <Field
        id="address-book-name"
        label="Name"
        placeholder="Recipient name"
        autocomplete="off"
        maxlength={64}
        bind:value={addName}
      />
      <div class="add-actions">
        <Button type="submit" variant="primary" label="Add address" busy={adding} disabled={adding} />
      </div>
    </form>
    {#if addError}
      <div data-testid="address-book-add-error">
        <Callout tone="error" title="Couldn't save the address">{addError}</Callout>
      </div>
    {/if}
  </Card>

  <Dialog
    bind:open={removeOpen}
    title="Remove address?"
    description={removeTarget ? `This removes ${removeTarget.name} from the encrypted address book.` : ''}
    size="sm"
  >
    <div class="remove-dialog" data-testid="address-book-remove-dialog">
      {#if removeTarget}
        <p class="remove-line">
          <strong data-testid="address-book-remove-name">{removeTarget.name}</strong>
          <span class="remove-network">{networkLabel(removeTarget.network)}</span>
        </p>
        <code class="remove-address">{removeTarget.address}</code>
      {/if}
      {#if removeError}
        <div data-testid="address-book-remove-error">
          <Callout tone="error" title="Couldn't remove the address">{removeError}</Callout>
        </div>
      {/if}
      <div class="remove-actions">
        <Button variant="secondary" label="Cancel" disabled={removing} onclick={() => (removeOpen = false)} />
        <Button
          variant="secondary"
          label="Remove address"
          busy={removing}
          disabled={removing}
          onclick={() => void confirmRemove()}
        />
      </div>
    </div>
  </Dialog>
</div>

<style>
  .addressbook-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .rows-loading {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .row-skeleton {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
  }
  .row-skeleton-text {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    flex: 1;
  }
  .entry-list {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
  }
  .entry-row {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
    padding-block: var(--g-space-12);
    border-block-end: 1px solid var(--g-hairline);
  }
  .entry-row:last-child {
    border-block-end: none;
  }
  .entry-main {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    flex: 1;
    min-inline-size: 0;
  }
  .entry-head {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .entry-name {
    color: var(--g-text-primary);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-weight: var(--g-weight-medium);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .entry-address {
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-secondary);
    overflow-wrap: anywhere;
  }
  .entry-actions {
    display: flex;
    align-items: center;
    gap: var(--g-space-4);
    flex: none;
  }
  .add-form {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr) minmax(0, 1fr);
    gap: var(--g-space-12);
    align-items: end;
  }
  .add-actions {
    grid-column: 1 / -1;
    display: flex;
    justify-content: flex-end;
  }
  .remove-dialog {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-8);
  }
  .remove-line {
    display: flex;
    align-items: baseline;
    gap: var(--g-space-8);
    margin: 0;
    color: var(--g-text-primary);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  .remove-network {
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .remove-address {
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-secondary);
    overflow-wrap: anywhere;
  }
  .remove-actions {
    display: flex;
    justify-content: flex-end;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    padding-block-start: var(--g-space-8);
    border-block-start: 1px solid var(--g-hairline);
  }
  @media (max-width: 799px) {
    .add-form {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
