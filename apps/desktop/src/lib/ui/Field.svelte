<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { FullAutoFill } from 'svelte/elements';

  let {
    id,
    label,
    value = $bindable(''),
    error = '',
    helper = '',
    type = 'text',
    disabled = false,
    required = false,
    placeholder = '',
    inputmode = undefined,
    autocomplete = undefined,
    maxlength = undefined,
    readonly = false,
    name = undefined,
    prefix,
    suffix,
    oninput,
    onchange,
  }: {
    id: string;
    label: string;
    value?: string;
    error?: string;
    helper?: string;
    type?: string;
    disabled?: boolean;
    required?: boolean;
    placeholder?: string;
    inputmode?: 'none' | 'text' | 'decimal' | 'numeric' | 'tel' | 'search' | 'email' | 'url';
    autocomplete?: FullAutoFill;
    maxlength?: number;
    readonly?: boolean;
    name?: string;
    prefix?: Snippet;
    suffix?: Snippet;
    oninput?: (event: Event) => void;
    onchange?: (event: Event) => void;
  } = $props();

  const describedBy = $derived(
    [error ? `${id}-error` : '', helper ? `${id}-helper` : ''].filter(Boolean).join(' ') || undefined,
  );
</script>

<div class="field" class:disabled>
  <label for={id} class:required>
    {label}
  </label>
  <div class="shell" class:has-prefix={!!prefix} class:has-suffix={!!suffix} class:invalid={!!error}>
    {#if prefix}
      <span class="adorn">{@render prefix()}</span>
    {/if}
    <input
      {id}
      {type}
      {name}
      bind:value
      {disabled}
      {required}
      {placeholder}
      {inputmode}
      {autocomplete}
      {maxlength}
      readonly={readonly}
      aria-invalid={error ? 'true' : undefined}
      aria-describedby={describedBy}
      {oninput}
      {onchange}
    />
    {#if suffix}
      <span class="adorn">{@render suffix()}</span>
    {/if}
  </div>
  {#if error}
    <p class="error" id="{id}-error" role="alert">{error}</p>
  {/if}
  {#if helper}
    <p class="helper" id="{id}-helper">{helper}</p>
  {/if}
</div>

<style>
  .field {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    font-family: var(--g-font-sans);
  }
  .field.disabled {
    opacity: 0.55;
  }
  label {
    display: inline-flex;
    align-items: center;
    gap: var(--g-space-4);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    color: var(--g-text-secondary);
  }
  label.required::after {
    content: ' *';
    color: var(--g-critical);
  }
  .shell {
    display: flex;
    align-items: center;
    block-size: var(--g-control-md);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
    transition:
      border-color var(--g-dur-fast) var(--g-ease-std),
      background-color var(--g-dur-fast) var(--g-ease-std);
  }
  .shell:hover {
    background: var(--g-surface-hover);
  }
  .shell:focus-within {
    outline: 2px solid var(--g-focus-ring);
    outline-offset: 2px;
  }
  .shell.invalid {
    border-color: var(--g-critical);
  }
  input {
    flex: 1;
    min-inline-size: 0;
    block-size: 100%;
    padding: 0 var(--g-space-12);
    border: none;
    background: transparent;
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  input::placeholder {
    color: var(--g-text-tertiary);
  }
  input:focus {
    outline: none;
  }
  input:disabled {
    cursor: not-allowed;
  }
  .has-prefix input {
    padding-inline-start: 0;
  }
  .has-suffix input {
    padding-inline-end: 0;
  }
  .adorn {
    display: inline-flex;
    align-items: center;
    flex: none;
    padding-inline: var(--g-space-12);
    color: var(--g-text-tertiary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
  }
  .error {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-critical);
  }
  .helper {
    margin: 0;
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    color: var(--g-text-tertiary);
  }
</style>
