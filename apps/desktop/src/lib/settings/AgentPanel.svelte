<script lang="ts">
  /**
   * Agent access settings panel — reuses the shared `AgentAccess` card (MCP
   * capability grant/revoke via Tauri) in embedded mode so the card's behavior
   * stays identical on every surface.
   */
  import AgentAccess from '$lib/capabilities/AgentAccess.svelte';
</script>

<div class="agent-panel" data-testid="agent-panel">
  <AgentAccess embedded />
</div>

<style>
  .agent-panel {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-16);
  }
</style>
