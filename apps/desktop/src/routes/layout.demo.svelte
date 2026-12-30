<script lang="ts">
  /**
   * Demo-only layout wrapper. +layout.svelte renders this around the AppShell
   * when DEMO_BUILD is true: a fixed undismissable banner plus room for it
   * above the shell.
   */
  import type { Snippet } from 'svelte';
  import DemoBanner from '$lib/demo/DemoBanner.svelte';

  let { children }: { children?: Snippet } = $props();
</script>

<div class="demo-frame">
  <DemoBanner />
  <div class="demo-shell">
    {@render children?.()}
  </div>
</div>

<style>
  .demo-frame {
    box-sizing: border-box;
    block-size: 100vh;
    padding-block-start: 32px;
    overflow: hidden;
  }
  .demo-shell {
    block-size: 100%;
  }
  .demo-shell :global(.app-shell) {
    block-size: 100%;
    min-block-size: 0;
  }
</style>
