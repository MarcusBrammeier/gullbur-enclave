<script lang="ts">
  import Icon from './Icon.svelte';

  let {
    id,
    label,
    checked = $bindable(false),
    disabled = false,
    description = '',
    onchange,
  }: {
    id: string;
    label: string;
    checked?: boolean;
    disabled?: boolean;
    description?: string;
    onchange?: (checked: boolean) => void;
  } = $props();

  let input: HTMLInputElement | undefined = $state();

  function handleChange() {
    checked = input?.checked ?? false;
    onchange?.(checked);
  }
</script>

<div class="checkbox" class:disabled>
  <input
    {id}
    type="checkbox"
    bind:checked
    {disabled}
    aria-describedby={description ? `${id}-desc` : undefined}
    onchange={handleChange}
    bind:this={input}
  />
  <label class="control" for={id}>
    <span class="box" aria-hidden="true">
      <Icon name="check" size={12} strokeWidth={2} />
    </span>
    <span class="label">{label}</span>
  </label>
  {#if description}<span class="desc" id="{id}-desc">{description}</span>{/if}
</div>

<style>
  .checkbox {
    position: relative;
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-family: var(--g-font-sans);
    color: var(--g-text-primary);
  }
  .checkbox.disabled {
    opacity: 0.5;
  }
  input {
    position: absolute;
    inline-size: 1px;
    block-size: 1px;
    margin: 0;
    opacity: 0;
  }
  .control {
    display: inline-flex;
    align-items: flex-start;
    gap: var(--g-space-8);
    cursor: pointer;
  }
  .disabled .control {
    cursor: not-allowed;
  }
  .box {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex: none;
    inline-size: 16px;
    block-size: 16px;
    margin-block-start: 1px;
    border: 1px solid var(--g-read-only-border);
    border-radius: var(--g-radius-chip);
    background: var(--g-surface-2);
    color: transparent;
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      border-color var(--g-dur-fast) var(--g-ease-std),
      color var(--g-dur-fast) var(--g-ease-std);
  }
  input:checked + .control .box {
    background: var(--g-accent);
    border-color: var(--g-accent);
    color: var(--g-accent-text);
  }
  input:focus-visible + .control .box {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .label {
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-primary);
  }
  .desc {
    margin-inline-start: 24px;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-secondary);
  }
</style>
