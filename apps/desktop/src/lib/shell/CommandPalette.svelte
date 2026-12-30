<script lang="ts">
  /**
   * CommandPalette — ⌘K / Ctrl+K fuzzy command launcher (P0c).
   *
   * Built on the shared Dialog primitive (focus trap, inert background, focus
   * restore, Escape handled by the modal tier). Arrow keys move the selection,
   * Enter runs the selected entry, Escape closes the palette. Typing filters
   * routes + actions through the dependency-free scorer in commandPalette.ts.
   */
  import { goto } from '$app/navigation';
  import Dialog from '$lib/ui/Dialog.svelte';
  import Icon from '$lib/ui/Icon.svelte';
  import Kbd from '$lib/ui/Kbd.svelte';
  import { toggleTheme } from '$lib/theme.svelte';
  import { refreshBalances } from '$lib/vault.svelte';
  import { pushError, pushInfo } from '$lib/toasts.svelte';
  import { closePalette, palette } from './palette.svelte';
  import { lockVault } from './session';
  import { filterPaletteItems, type PaletteEntry } from './commandPalette';

  const entries: PaletteEntry[] = [
    {
      id: 'nav-home',
      label: 'Home',
      group: 'Navigate',
      keywords: 'wallet dashboard balances portfolio',
      icon: 'home',
      run: () => goto('/'),
    },
    {
      id: 'nav-activity',
      label: 'Activity',
      group: 'Navigate',
      keywords: 'history transactions pending',
      icon: 'activity',
      run: () => goto('/activity'),
    },
    {
      id: 'nav-send',
      label: 'Send',
      group: 'Navigate',
      keywords: 'transfer pay transaction',
      icon: 'send',
      run: () => goto('/send'),
    },
    {
      id: 'nav-receive',
      label: 'Receive',
      group: 'Navigate',
      keywords: 'address qr deposit',
      icon: 'receive',
      run: () => goto('/receive'),
    },
    {
      id: 'nav-tokens',
      label: 'Tokens',
      group: 'Navigate',
      keywords: 'erc20 erc-20 assets balances',
      icon: 'grid',
      run: () => goto('/tokens'),
    },
    {
      id: 'nav-multisig',
      label: 'Multisig',
      group: 'Navigate',
      keywords: 'psbt cosigners p2wsh',
      icon: 'key',
      run: () => goto('/multisig'),
    },
    {
      id: 'nav-tools',
      label: 'Tools',
      group: 'Navigate',
      keywords: 'contract call rpc x402 speed up',
      icon: 'terminal',
      run: () => goto('/tools'),
    },
    {
      id: 'nav-capabilities',
      label: 'Capabilities',
      group: 'Navigate',
      keywords: 'trust matrix evidence support',
      icon: 'shield',
      run: () => goto('/capabilities'),
    },
    {
      id: 'nav-settings',
      label: 'Settings',
      group: 'Navigate',
      keywords: 'networks appearance security hardware plugins diagnostics',
      icon: 'settings',
      run: () => goto('/settings'),
    },
    {
      id: 'action-lock',
      label: 'Lock vault',
      group: 'Actions',
      keywords: 'lock sign out session security',
      icon: 'lock',
      run: () => lockVault(),
    },
    {
      id: 'action-theme',
      label: 'Toggle theme',
      group: 'Actions',
      keywords: 'dark light appearance color scheme',
      icon: 'sun',
      run: () => {
        const mode = toggleTheme();
        pushInfo(`Theme switched to ${mode}`);
      },
    },
    {
      id: 'action-beta-gate',
      label: 'Open beta gate',
      group: 'Actions',
      keywords: 'mainnet warning acknowledge beta',
      icon: 'alertTriangle',
      run: () => goto('/beta-gate'),
    },
    {
      id: 'action-refresh',
      label: 'Refresh balances',
      group: 'Actions',
      keywords: 'reload sync update balances',
      icon: 'refresh',
      run: async () => {
        await refreshBalances();
        pushInfo('Balances refreshed');
      },
    },
  ];

  let query = $state('');
  let selected = $state(0);

  const filtered = $derived(filterPaletteItems(entries, query));
  const activeDescendant = $derived(
    filtered[selected] ? `palette-option-${filtered[selected].id}` : undefined,
  );

  // Reset the search + selection each time the palette opens.
  $effect(() => {
    if (palette.open) {
      query = '';
      selected = 0;
    }
  });

  // Keep the selection inside the filtered list while typing.
  $effect(() => {
    const length = filtered.length;
    if (length === 0) {
      if (selected !== 0) selected = 0;
      return;
    }
    if (selected > length - 1) selected = length - 1;
  });

  async function runEntry(entry: PaletteEntry | undefined): Promise<void> {
    if (!entry) return;
    closePalette();
    try {
      await entry.run();
    } catch (e) {
      pushError(e instanceof Error ? e.message : String(e));
    }
  }

  function onInputKeydown(event: KeyboardEvent): void {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (filtered.length > 0) selected = (selected + 1) % filtered.length;
      return;
    }
    if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (filtered.length > 0) selected = (selected - 1 + filtered.length) % filtered.length;
      return;
    }
    if (event.key === 'Home') {
      event.preventDefault();
      selected = 0;
      return;
    }
    if (event.key === 'End') {
      event.preventDefault();
      selected = Math.max(0, filtered.length - 1);
      return;
    }
    if (event.key === 'Enter') {
      event.preventDefault();
      void runEntry(filtered[selected]);
    }
  }
</script>

<Dialog
  bind:open={palette.open}
  title="Command palette"
  description="Jump to a screen or run an action"
  size="md"
>
  <div class="palette" data-testid="command-palette">
    <div class="search-row">
      <span class="search-icon" aria-hidden="true">
        <Icon name="search" size={16} />
      </span>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        class="search"
        data-testid="palette-input"
        type="text"
        placeholder="Search routes and actions…"
        aria-label="Search commands"
        role="combobox"
        aria-expanded="true"
        aria-controls="palette-listbox"
        aria-activedescendant={activeDescendant}
        aria-autocomplete="list"
        autocomplete="off"
        spellcheck="false"
        autofocus
        bind:value={query}
        onkeydown={onInputKeydown}
      />
      <Kbd keys="Esc" label="Close command palette" />
    </div>

    {#if filtered.length === 0}
      <p class="empty" data-testid="palette-empty">No matching commands.</p>
    {:else}
      <ul id="palette-listbox" class="list" role="listbox" aria-label="Commands">
        {#each filtered as entry, index (entry.id)}
          <li
            id={`palette-option-${entry.id}`}
            class="option"
            class:selected={index === selected}
            role="option"
            aria-selected={index === selected}
            data-testid="palette-option"
            data-option-id={entry.id}
            onmousedown={(event) => event.preventDefault()}
            onclick={() => void runEntry(entry)}
            onkeydown={(event) => {
              if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                void runEntry(entry);
              }
            }}
            onmousemove={() => {
              if (selected !== index) selected = index;
            }}
          >
            <span class="option-icon" aria-hidden="true">
              <Icon name={entry.icon ?? 'chevronRight'} size={14} />
            </span>
            <span class="option-label">{entry.label}</span>
            <span class="option-group">{entry.group}</span>
          </li>
        {/each}
      </ul>
    {/if}

    <p class="hint">
      <Kbd keys="↑" label="Previous" />
      <Kbd keys="↓" label="Next" />
      <Kbd keys="↵" label="Run" />
      <span>Navigate with arrows, run with Enter, close with Escape.</span>
    </p>
  </div>
</Dialog>

<style>
  .palette {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-12);
    min-inline-size: 0;
  }
  .search-row {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    padding: var(--g-space-8) var(--g-space-12);
    background: var(--g-surface-2);
    border: 1px solid var(--g-hairline);
    border-radius: var(--g-radius-input);
  }
  .search-row:focus-within {
    border-color: var(--g-accent);
  }
  .search-icon {
    display: inline-flex;
    color: var(--g-text-tertiary);
  }
  .search {
    flex: 1 1 auto;
    min-inline-size: 0;
    block-size: var(--g-control-sm);
    padding: 0;
    border: 0;
    background: transparent;
    color: var(--g-text-primary);
    font-family: var(--g-font-sans);
    font-size: var(--g-type-body-size);
    line-height: var(--g-type-body-line);
  }
  .search::placeholder {
    color: var(--g-text-tertiary);
  }
  .search:focus {
    outline: none;
  }
  .list {
    display: flex;
    flex-direction: column;
    gap: var(--g-space-4);
    margin: 0;
    padding: 0;
    list-style: none;
    max-block-size: 320px;
    overflow-y: auto;
  }
  .option {
    display: flex;
    align-items: center;
    gap: var(--g-space-8);
    min-block-size: var(--g-control-md);
    padding: var(--g-space-8) var(--g-space-12);
    border: 1px solid transparent;
    border-radius: var(--g-radius-input);
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    font-weight: var(--g-weight-medium);
    cursor: pointer;
  }
  .option.selected {
    background: var(--g-accent-subtle);
    border-color: var(--g-accent);
    color: var(--g-text-primary);
  }
  .option-icon {
    display: inline-flex;
    color: var(--g-text-tertiary);
  }
  .option.selected .option-icon {
    color: var(--g-accent);
  }
  .option-label {
    flex: 1 1 auto;
    min-inline-size: 0;
  }
  .option-group {
    flex: none;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
    font-weight: var(--g-weight-normal);
  }
  .empty {
    margin: 0;
    padding: var(--g-space-16);
    color: var(--g-text-secondary);
    font-size: var(--g-type-small-size);
    line-height: var(--g-type-small-line);
    text-align: center;
  }
  .hint {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--g-space-8);
    margin: 0;
    color: var(--g-text-tertiary);
    font-size: var(--g-type-caption-size);
    line-height: var(--g-type-caption-line);
  }
</style>
