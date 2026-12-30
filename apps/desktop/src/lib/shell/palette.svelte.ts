/**
 * Command palette open state, shared between the shell trigger (⌘K button),
 * the global shortcut handler and the palette dialog itself.
 */
export const palette = $state({ open: false });

export function openPalette(): void {
  palette.open = true;
}

export function closePalette(): void {
  palette.open = false;
}

export function togglePalette(): void {
  palette.open = !palette.open;
}

/** Test helper: force the palette closed. */
export function resetPalette(): void {
  palette.open = false;
}
