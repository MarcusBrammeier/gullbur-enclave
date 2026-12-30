<script lang="ts">
  import Field from '$lib/ui/Field.svelte';
  import Identicon from '$lib/ui/Identicon.svelte';
  import Callout from '$lib/ui/Callout.svelte';
  import Checkbox from '$lib/ui/Checkbox.svelte';
  import Button from '$lib/ui/Button.svelte';
  import QrScannerDialog from '$lib/qr/QrScannerDialog.svelte';
  import { truncateAddress } from '$lib/utils';
  import type { AddressBookEntry } from '$lib/types';
  import {
    ADDRESS_BOOK_PICKER_LABEL,
    ADDRESS_BOOK_SAVE_LABEL,
    POISONING_CONFIRM_LABEL,
    POISONING_TITLE,
    poisoningWarningText,
    type KnownAddress,
  } from '../sendModel';

  let {
    value = '',
    error = '',
    validating = false,
    bookEntries = [],
    similar = null,
    poisonAcknowledged = false,
    canSave = false,
    saveBusy = false,
    saveError = '',
    saveMessage = '',
    onchange,
    onscanned,
    onpick,
    onsave,
    onacknowledge,
    onback,
    oncontinue,
  }: {
    value?: string;
    error?: string;
    validating?: boolean;
    /** Address-book entries already filtered to the selected network. */
    bookEntries?: AddressBookEntry[];
    /** Known address sharing first-4/last-4 with the entered address, if any. */
    similar?: KnownAddress | null;
    poisonAcknowledged?: boolean;
    canSave?: boolean;
    saveBusy?: boolean;
    saveError?: string;
    saveMessage?: string;
    onchange: (value: string) => void;
    onscanned: (payload: string) => void;
    onpick?: (address: string) => void;
    onsave?: (name: string) => void;
    onacknowledge?: (checked: boolean) => void;
    onback: () => void;
    oncontinue: () => void;
  } = $props();

  let scannerOpen = $state(false);
  let pasteError = $state('');
  let saveName = $state('');

  let showIdenticon = $derived(value.trim().length >= 8 && !error);
  let blocked = $derived(validating || (similar !== null && !poisonAcknowledged));

  async function paste(): Promise<void> {
    pasteError = '';
    try {
      if (typeof navigator === 'undefined' || !navigator.clipboard?.readText) {
        throw new Error('Clipboard unavailable');
      }
      const text = (await navigator.clipboard.readText()).trim();
      if (!text) {
        pasteError = 'Clipboard is empty.';
        return;
      }
      onscanned(text);
    } catch {
      pasteError = 'Could not read the clipboard. Paste manually instead.';
    }
  }

  function handleScan(payload: string): void {
    const text = payload.trim();
    if (!text) return;
    scannerOpen = false;
    onscanned(text);
  }

  function pick(entry: AddressBookEntry): void {
    onpick?.(entry.address);
  }

  function save(): void {
    onsave?.(saveName);
  }
</script>

<section class="step-panel" data-testid="step-recipient">
  <h2 class="question">Where are you sending?</h2>

  <Field
    id="send-recipient"
    label="Recipient address"
    value={value}
    error={error || pasteError}
    placeholder="Address or payment URI"
    autocomplete="off"
    oninput={(event) => onchange((event.currentTarget as HTMLInputElement).value)}
  />

  <div class="recipient-tools">
    <button type="button" class="btn secondary" data-testid="paste-recipient" onclick={() => void paste()}>
      Paste
    </button>
    <button type="button" class="btn secondary" data-testid="scan-qr" onclick={() => (scannerOpen = true)}>
      Scan QR
    </button>
    {#if showIdenticon}
      <span class="identicon-preview" data-testid="recipient-identicon">
        <Identicon address={value.trim()} size={20} />
      </span>
    {/if}
  </div>

  {#if bookEntries.length > 0}
    <div class="address-book" data-testid="address-book-picker">
      <p class="section-label">{ADDRESS_BOOK_PICKER_LABEL}</p>
      <ul class="book-list">
        {#each bookEntries as entry (entry.id)}
          <li>
            <button
              type="button"
              class="book-entry"
              data-testid={`address-book-entry-${entry.id}`}
              onclick={() => pick(entry)}
            >
              <Identicon address={entry.address} size={20} />
              <span class="book-text">
                <span class="book-name">{entry.name}</span>
                <span class="book-address">{truncateAddress(entry.address)}</span>
              </span>
            </button>
          </li>
        {/each}
      </ul>
    </div>
  {/if}

  {#if similar}
    <div data-testid="poisoning-warning">
      <Callout tone="warn" title={POISONING_TITLE} role="alert">
        <p class="poison-copy" data-testid="poisoning-message">{poisoningWarningText(similar)}</p>
        <p class="poison-address">
          <span class="poison-label">Similar known address</span>
          <code data-testid="poisoning-similar-address">{similar.address}</code>
        </p>
        <Checkbox
          id="recipient-poison-confirm"
          label={POISONING_CONFIRM_LABEL}
          checked={poisonAcknowledged}
          onchange={(checked) => onacknowledge?.(checked)}
        />
      </Callout>
    </div>
  {/if}

  {#if canSave}
    <div class="save-book" data-testid="save-address-book-form">
      <Field
        id="save-recipient-name"
        label="Name"
        placeholder="Recipient name"
        autocomplete="off"
        maxlength={64}
        bind:value={saveName}
      />
      <Button
        type="button"
        size="sm"
        variant="secondary"
        label={ADDRESS_BOOK_SAVE_LABEL}
        busy={saveBusy}
        disabled={saveBusy || !saveName.trim()}
        onclick={save}
      />
    </div>
    {#if saveError}
      <p class="save-error" role="alert" data-testid="save-address-book-error">{saveError}</p>
    {/if}
    {#if saveMessage}
      <p class="save-status" role="status" data-testid="save-address-book-status">{saveMessage}</p>
    {/if}
  {/if}

  <div class="actions">
    <button type="button" class="btn secondary" data-testid="recipient-back" onclick={onback}>Back</button>
    <button
      type="button"
      class="btn primary"
      data-testid="recipient-continue"
      disabled={blocked}
      onclick={oncontinue}
    >
      {validating ? 'Checking…' : 'Continue'}
    </button>
  </div>

  <QrScannerDialog bind:open={scannerOpen} onscan={handleScan} />
</section>

<style>
  .step-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  .question {
    margin: 0;
    font-size: var(--g-type-title-size);
    line-height: var(--g-type-title-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .recipient-tools {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
  }
  .identicon-preview {
    display: inline-flex;
    margin-inline-start: auto;
  }
  .section-label {
    margin: 0 0 var(--g-space-8);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--g-text-tertiary);
  }
  .book-list {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .book-entry {
    display: flex;
    align-items: center;
    gap: var(--g-space-12);
    inline-size: 100%;
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
    text-align: start;
    cursor: pointer;
    transition: background-color var(--g-dur-fast) var(--g-ease-std);
  }
  .book-entry:hover {
    background: var(--g-surface-hover);
  }
  .book-entry:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .book-text {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    min-inline-size: 0;
  }
  .book-name {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .book-address {
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-secondary);
  }
  .poison-copy {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .poison-address {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    margin: var(--g-space-8) 0;
  }
  .poison-label {
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-tertiary);
  }
  .poison-address code {
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-primary);
    overflow-wrap: anywhere;
  }
  .save-book {
    display: flex;
    align-items: flex-end;
    flex-wrap: wrap;
    gap: var(--g-space-8);
  }
  .save-book :global(.field) {
    flex: 1 1 200px;
  }
  .save-error {
    margin: 0;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-critical);
  }
  .save-status {
    margin: 0;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-secondary);
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--g-space-8);
    margin-block-start: var(--g-space-8);
  }
  .btn {
    block-size: var(--g-control-md);
    padding-inline: var(--g-space-16);
    border-radius: var(--g-radius-button);
    border: 1px solid transparent;
    font-family: var(--g-font-sans);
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
    color: var(--g-accent-text);
    font-weight: var(--g-weight-semibold);
  }
  .btn.secondary {
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border-color: var(--g-hairline);
  }
  @media (max-width: 599px) {
    .actions {
      flex-direction: column;
    }
    .actions .btn {
      inline-size: 100%;
    }
  }
</style>
