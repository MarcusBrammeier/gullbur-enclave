<script lang="ts">
  import Button from '$lib/ui/Button.svelte';
  import Checkbox from '$lib/ui/Checkbox.svelte';

  let {
    words = [],
    revealed = $bindable(false),
    written = $bindable(false),
    phone = false,
    onback,
    oncontinue,
  }: {
    words?: string[];
    revealed?: boolean;
    written?: boolean;
    phone?: boolean;
    onback: () => void;
    oncontinue: () => void;
  } = $props();

  const SEED_HOLD_MS = 1000;

  // The seed step blocks clipboard events at its container. There is no
  // clipboard write path and no copy affordance anywhere on this step.
  function blockClipboard(event: ClipboardEvent) {
    event.preventDefault();
  }
</script>

<div
  class="step seed-step"
  data-testid="seed-step"
  oncopy={blockClipboard}
  oncut={blockClipboard}
>
  <h1 id="onboarding-heading" tabindex="-1">Your recovery phrase</h1>
  <p class="lede">
    Write these 24 words down in order and keep them offline. Anyone with them controls the wallet.
  </p>

  {#if !revealed}
    <p class="seed-hint" data-testid="seed-hidden-hint">
      The words are hidden until you reveal them. Hold the button for one second to reveal.
    </p>
  {/if}

  <ol
    class="seed-grid"
    class:phone
    data-testid="seed-grid"
    data-revealed={revealed ? 'true' : 'false'}
    aria-label="Recovery phrase words"
  >
    {#each words as word, index (index)}
      <li class="seed-word" data-testid="seed-word" data-index={index}>
        <span class="seed-index">{index + 1}</span>
        <span class="seed-text" data-testid="seed-word-text">
          {revealed ? word : '••••••'}
        </span>
      </li>
    {/each}
  </ol>

  {#if !revealed}
    <div class="reveal-row">
      <Button
        variant="secondary"
        icon="eye"
        hold
        holdms={SEED_HOLD_MS}
        label="Hold to reveal"
        onclick={() => (revealed = true)}
      />
    </div>
  {/if}

  <Checkbox
    id="seed-written"
    label="I have written down all 24 words"
    bind:checked={written}
    disabled={!revealed}
  />

  <div class="actions row">
    <Button variant="secondary" label="Back" onclick={onback} />
    <Button
      variant="primary"
      label="Continue"
      disabled={!revealed || !written}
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
  .seed-hint {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-secondary);
  }
  .seed-grid {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: var(--g-space-8);
  }
  .seed-grid.phone {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  @media (max-width: 599px) {
    .seed-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
  .seed-word {
    display: flex;
    align-items: baseline;
    gap: var(--g-space-8);
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-1);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-card);
  }
  .seed-index {
    min-inline-size: 18px;
    text-align: right;
    color: var(--g-text-tertiary);
    font-family: var(--g-font-mono);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-normal);
    font-variant-numeric: tabular-nums;
  }
  .seed-text {
    color: var(--g-text-primary);
    font-family: var(--g-font-mono);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
    font-weight: var(--g-weight-normal);
  }
  .reveal-row {
    display: flex;
  }
  .actions {
    display: flex;
    gap: var(--g-space-12);
  }
  .actions :global(.btn) {
    flex: 1 1 auto;
    inline-size: 100%;
  }
</style>
