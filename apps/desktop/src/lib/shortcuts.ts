/**
 * Gullbúr Enclave — single keyboard shortcut registry + Escape priority stack (P0c).
 *
 * Two tiers of Escape handling exist, in this order:
 *
 *   1. Modal tier — `lib/ui/Dialog.svelte` owns `lib/ui/dialogStack.ts`. A Dialog
 *      (including the Dialog-based CommandPalette and any dialog opened on top of
 *      it) handles Escape itself; the app-level stack below never sees Escape while
 *      a modal Dialog is open (`dialogStackDepth() > 0`).
 *   2. App tier — this module's stack. Layers register a handler with a priority;
 *      only the highest-priority layer (ties: most recently registered) consumes
 *      Escape. Intended order: Approval dialog (100) → Inspector drawer (40) →
 *      future multi-step wizards (20). Command Palette is a Dialog and therefore
 *      sits in tier 1, above every app-tier layer.
 *
 * Global shortcuts installed by `installGlobalShortcuts()`:
 *
 *   ⌘K / Ctrl+K          open/toggle the command palette
 *   ⌘⇧L / Ctrl+Shift+L   lock the vault immediately
 *   g then h / s / r / a / t / m / c / ,   go to Home / Send / Receive / Activity /
 *                                          Tokens / Multisig / Capabilities / Settings
 *
 * Every global shortcut is ignored while focus is in an input, textarea, select or
 * contenteditable element (the user is typing, so single-key shortcuts must never
 * steal keystrokes). Escape layers are unaffected by that rule; they are registered
 * by the surface that owns the current modal state.
 */
import { dialogStackDepth } from './ui/dialogStack';

/** Priority constants for app-tier Escape layers (higher = handled first). */
export const ESCAPE_PRIORITY = {
  approval: 100,
  palette: 60,
  inspector: 40,
  step: 20,
} as const;

export type EscapeHandler = () => boolean | void;

export interface EscapeLayer {
  id: symbol;
  priority: number;
  handler: EscapeHandler;
}

const escapeLayers: EscapeLayer[] = [];
let escapeListenerInstalled = false;

function onEscapeKeydown(event: KeyboardEvent): void {
  if (event.defaultPrevented || event.key !== 'Escape') return;
  if (dispatchEscape()) event.preventDefault();
}

function ensureEscapeListener(): void {
  if (escapeListenerInstalled || typeof window === 'undefined') return;
  window.addEventListener('keydown', onEscapeKeydown);
  escapeListenerInstalled = true;
}

/**
 * Register an app-tier Escape handler. Returns an unregister function. Layers are
 * ordered by priority (ascending array, top = last); equal priorities keep LIFO
 * registration order so nested surfaces close innermost-first.
 */
export function registerEscape(handler: EscapeHandler, priority: number = 0): () => void {
  const layer: EscapeLayer = { id: Symbol('escape-layer'), priority, handler };
  escapeLayers.push(layer);
  escapeLayers.sort((a, b) => a.priority - b.priority);
  ensureEscapeListener();
  return () => {
    const index = escapeLayers.indexOf(layer);
    if (index >= 0) escapeLayers.splice(index, 1);
  };
}

/** Number of registered app-tier Escape layers. */
export function escapeStackDepth(): number {
  return escapeLayers.length;
}

/**
 * Deliver Escape to the top app-tier layer. Returns false when a modal Dialog owns
 * Escape (it has its own listener) or when no layer consumed the key.
 */
export function dispatchEscape(): boolean {
  if (dialogStackDepth() > 0) return false;
  const top = escapeLayers[escapeLayers.length - 1];
  if (!top) return false;
  return top.handler() !== false;
}

/** Test helper: drop every registered app-tier Escape layer. */
export function resetEscapeStack(): void {
  escapeLayers.length = 0;
}

// ── Typing guard ────────────────────────────────────────────────────────────

/**
 * True when keystrokes belong to a text-entry control and must not trigger
 * global shortcuts. Any focused `<input>`/`<textarea>`/`<select>` (and
 * contenteditable) counts; Escape layers handle their own keys.
 */
export function isTypingTarget(target: EventTarget | null): boolean {
  if (!target || typeof target !== 'object') return false;
  const el = target as HTMLElement;
  const tag = (el.tagName ?? '').toUpperCase();
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (el.isContentEditable === true) return true;
  const editable = el.getAttribute?.('contenteditable');
  return editable !== null && editable !== undefined && editable.toLowerCase() !== 'false';
}

// ── Global shortcut catalog ────────────────────────────────────────────────

export const NAV_SEQUENCE: Record<string, string> = {
  h: '/',
  s: '/send',
  r: '/receive',
  a: '/activity',
  t: '/tokens',
  m: '/multisig',
  c: '/capabilities',
  ',': '/settings',
};

export const NAV_SEQUENCE_LABELS: Record<string, string> = {
  h: 'Home',
  s: 'Send',
  r: 'Receive',
  a: 'Activity',
  t: 'Tokens',
  m: 'Multisig',
  c: 'Capabilities',
  ',': 'Settings',
};

export const G_SEQUENCE_TIMEOUT_MS = 1200;

/** Human-readable catalog of the global shortcuts (documentation / tests). */
export const GLOBAL_SHORTCUTS = [
  { id: 'palette', keys: 'Cmd/Ctrl+K', label: 'Open command palette' },
  { id: 'lock', keys: 'Cmd/Ctrl+Shift+L', label: 'Lock vault' },
  {
    id: 'go',
    keys: 'g then h/s/r/a/t/m/c/,',
    label: 'Go to Home/Send/Receive/Activity/Tokens/Multisig/Capabilities/Settings',
  },
] as const;

export interface GlobalShortcutHandlers {
  onTogglePalette: () => void;
  onLock: () => void | Promise<void>;
  onNavigate: (path: string) => void | Promise<void>;
}

/**
 * Install the window-level keydown handler for global shortcuts. Returns a
 * cleanup function. Only one instance should be active at a time (the root
 * layout installs it while the shell is visible).
 */
export function installGlobalShortcuts(handlers: GlobalShortcutHandlers): () => void {
  if (typeof window === 'undefined') return () => {};

  let gPending = false;
  let gTimer: ReturnType<typeof setTimeout> | null = null;

  function clearGPending(): void {
    gPending = false;
    if (gTimer !== null) {
      clearTimeout(gTimer);
      gTimer = null;
    }
  }

  function onKeydown(event: KeyboardEvent): void {
    if (event.defaultPrevented || event.isComposing) return;
    if (isTypingTarget(event.target)) return;

    const lower = event.key.toLowerCase();
    const mod = event.metaKey || event.ctrlKey;

    if (mod && event.shiftKey && !event.altKey && lower === 'l') {
      event.preventDefault();
      void handlers.onLock();
      return;
    }
    if (mod && !event.shiftKey && !event.altKey && lower === 'k') {
      event.preventDefault();
      handlers.onTogglePalette();
      return;
    }
    if (mod || event.altKey) {
      clearGPending();
      return;
    }

    if (gPending) {
      clearGPending();
      const destination = NAV_SEQUENCE[lower];
      if (destination) {
        event.preventDefault();
        void handlers.onNavigate(destination);
      }
      return;
    }

    if (event.repeat) return;
    if (lower === 'g') {
      gPending = true;
      gTimer = setTimeout(() => {
        gPending = false;
        gTimer = null;
      }, G_SEQUENCE_TIMEOUT_MS);
    }
  }

  window.addEventListener('keydown', onKeydown);
  return () => {
    clearGPending();
    window.removeEventListener('keydown', onKeydown);
  };
}
