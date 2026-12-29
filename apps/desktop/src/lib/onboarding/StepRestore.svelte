<script lang="ts">
  import Button from '$lib/ui/Button.svelte';
  import { validateRestoreWords } from './onboardingModel';

  let {
    value = $bindable(''),
    onback,
    oncontinue,
  }: {
    value?: string;
    onback: () => void;
    oncontinue: () => void;
  } = $props();

  let check = $derived(validateRestoreWords(value));
  let invalidIndices = $derived(new Set(check.invalid.map((item) => item.index)));
  let hasError = $derived(
    check.invalid.length > 0 || (check.words.length > 0 && !check.countOk),
  );
</script>

<div class="step" data-testid="restore-step">
  <h1 id="onboarding-heading" tabindex="-1">Restore from seed</h1>
  <p class="lede">Enter your 12 or 24-word BIP-39 recovery phrase, separated by spaces.</p>

  <div class="field-block">
    <label for="restore-phrase">Recovery phrase</label>
    <textarea
      id="restore-phrase"
      data-testid="restore-phrase"
      rows="4"
      spellcheck="false"
      autocomplete="off"
      autocapitalize="off"
      bind:value
      aria-invalid={check.invalid.length > 0 ? 'true' : undefined}
      aria-describedby={hasError ? 'restore-error' : undefined}
    ></textarea>
  </div>

  {#if check.words.length > 0}
    <p class="word-count" data-testid="restore-word-count">
      {check.words.length} words entered — 12 or 24 required
    </p>
    <ol
      class="phrase-preview"
      data-testid="restore-preview"
      aria-label="Recovery phrase words"
    >
      {#each check.words as word, index (index)}
        <li
          class="phrase-word"
          class:invalid={invalidIndices.has(index)}
          data-testid="restore-word"
          data-invalid={invalidIndices.has(index) ? 'true' : undefined}
        >
          <span class="word-index">{index + 1}</span>
          <span class="word-text">{word}</span>
        </li>
      {/each}
    </ol>
  {/if}

  {#if check.invalid.length > 0}
    <ul class="error-list" id="restore-error" role="alert" data-testid="restore-error">
      {#each check.invalid as item (item.index)}
        <li>Word {item.index + 1}: “{item.word}” — Not in word list</li>
      {/each}
    </ul>
  {:else if check.words.length > 0 && !check.countOk}
    <p class="error" id="restore-error" role="alert" data-testid="restore-count-error">
      Enter 12 or 24 words — you have {check.words.length}.
    </p>
  {/if}

  <div class="actions row">
    <Button variant="secondary" label="Back" onclick={onback} />
    <Button
      variant="primary"
      label="Continue"
      disabled={check.invalid.length > 0 || !check.countOk}
      onclick={oncontinue}
    />
  </div>
</div>

<style>
  .step {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
  h1 {
    margin: 0;
    font-size: var(--g-type-heading-size);
    line-height: var(--g-type-heading-line);
    font-weight: var(--g-weight-semibold);
    color: var(--g-text-primary);
  }
  .lede {
    margin: 0;
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    color: var(--g-text-secondary);
  }
  .field-block {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
  }
  label {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-secondary);
  }
  textarea {
    box-sizing: border-box;
    inline-size: 100%;
    min-block-size: 96px;
    padding: var(--g-space-12);
    background: var(--g-surface-2);
    color: var(--g-text-primary);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    font-family: var(--g-font-mono);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    resize: vertical;
  }
  textarea:focus-visible {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  textarea[aria-invalid='true'] {
    border-color: var(--g-critical);
  }
  .word-count {
    margin: 0;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-tertiary);
    font-variant-numeric: tabular-nums;
  }
  .error {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .error-list {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .actions {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
  }
  .actions.row {
    flex-direction: row;
  }
  .actions :global(.btn) {
    flex: 1 1 auto;
    inline-size: 100%;
  }
  .phrase-preview {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: var(--g-space-8);
  }
  @media (max-width: 599px) {
    .phrase-preview {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
  .phrase-word {
    display: flex;
    align-items: baseline;
    gap: var(--g-space-4);
    padding: var(--g-space-4) var(--g-space-8);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-sm);
    font-family: var(--g-font-mono);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .phrase-word.invalid {
    border-color: var(--g-critical);
  }
  .word-index {
    color: var(--g-text-tertiary);
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-normal);
    font-variant-numeric: tabular-nums;
  }
</style>
