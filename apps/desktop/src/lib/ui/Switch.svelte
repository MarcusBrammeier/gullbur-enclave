<script lang="ts">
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

<div class="switch" class:disabled>
  <input
    {id}
    type="checkbox"
    role="switch"
    aria-checked={checked ? 'true' : 'false'}
    bind:checked
    {disabled}
    aria-describedby={description ? `${id}-desc` : undefined}
    onchange={handleChange}
    bind:this={input}
  />
  <label class="control" for={id}>
    <span class="track" aria-hidden="true">
      <span class="thumb"></span>
    </span>
    <span class="label">{label}</span>
  </label>
  {#if description}<span class="desc" id="{id}-desc">{description}</span>{/if}
</div>

<style>
  .switch {
    position: relative;
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-family: var(--g-font-sans);
    color: var(--g-text-primary);
  }
  .switch.disabled {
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
  .track {
    position: relative;
    flex: none;
    inline-size: 32px;
    block-size: 18px;
    margin-block-start: 1px;
    border: 1px solid var(--g-read-only-border);
    border-radius: var(--g-radius-xl);
    background: var(--g-surface-3);
    transition:
      background-color var(--g-dur-fast) var(--g-ease-std),
      border-color var(--g-dur-fast) var(--g-ease-std);
  }
  .thumb {
    position: absolute;
    inset-block-start: 2px;
    inset-inline-start: 2px;
    inline-size: 12px;
    block-size: 12px;
    border-radius: var(--g-radius-xl);
    background: var(--g-text-secondary);
    transition:
      transform var(--g-dur-fast) var(--g-ease-spring),
      background-color var(--g-dur-fast) var(--g-ease-std);
  }
  input:checked + .control .track {
    background: var(--g-accent);
    border-color: var(--g-accent);
  }
  input:checked + .control .thumb {
    transform: translateX(14px);
    background: var(--g-accent-text);
  }
  input:focus-visible + .control .track {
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
    margin-inline-start: 40px;
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    color: var(--g-text-secondary);
  }
</style>
