<script lang="ts">
  import { ICON_PATHS, type IconName } from './icons';

  let {
    name,
    size = 16,
    strokeWidth = 1.5,
    label,
    class: className = '',
  }: {
    name: IconName;
    size?: number;
    strokeWidth?: number;
    /** Provide an accessible name to expose the icon as an image; omit to mark decorative. */
    label?: string;
    class?: string;
  } = $props();
</script>

<svg
  class="icon {className}"
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width={strokeWidth}
  stroke-linecap="round"
  stroke-linejoin="round"
  role={label ? 'img' : undefined}
  aria-label={label}
  aria-hidden={label ? undefined : 'true'}
>
  {#each ICON_PATHS[name] as shape}
    <svelte:element this={shape.tag} {...shape.attrs} />
  {/each}
</svg>

<style>
  .icon {
    display: inline-block;
    flex: none;
    vertical-align: middle;
  }
</style>
