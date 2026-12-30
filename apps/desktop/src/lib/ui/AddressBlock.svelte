<script lang="ts">
  let { address, copyable = false }: { address: string; copyable?: boolean } = $props();

  // Groups of four, never truncated: on a verification screen the whole string is the point.
  const groups = $derived(address.match(/.{1,4}/g) ?? []);
  let copied = $state(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(address);
      copied = true;
      setTimeout(() => (copied = false), 2000);
    } catch {
      copied = false;
    }
  }
</script>

<div class="address"><code aria-label={address}>{#each groups as group, i}<span class="g{i % 2 === 0 ? '' : ' alt'}">{group}</span>{/each}</code>{#if copyable}<button type="button" onclick={copy}>{copied ? 'Copied' : 'Copy'}</button>{/if}</div>

<style>
  .address { display: flex; align-items: center; gap: var(--g-space-8); }
  code { display: flex; gap: var(--g-space-8); font-family: var(--g-font-mono); font-size: var(--g-type-body-size); }
  .alt { color: var(--g-text-secondary); }
  button { background: transparent; border: none; color: var(--g-accent); font-size: var(--g-type-small-size); font-weight: var(--g-weight-medium); cursor: pointer; }
  button:focus-visible { outline: 2px solid var(--g-focus-ring); outline-offset: 2px; }
</style>
