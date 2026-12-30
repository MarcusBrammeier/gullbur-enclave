import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  ESCAPE_PRIORITY,
  G_SEQUENCE_TIMEOUT_MS,
  GLOBAL_SHORTCUTS,
  NAV_SEQUENCE,
  dispatchEscape,
  escapeStackDepth,
  installGlobalShortcuts,
  isTypingTarget,
  registerEscape,
  resetEscapeStack,
} from './shortcuts';
import { dialogStackDepth, pushDialog, removeDialog } from './ui/dialogStack';

function keydown(init: KeyboardEventInit, target: EventTarget = window): KeyboardEvent {
  const event = new KeyboardEvent('keydown', { bubbles: true, cancelable: true, ...init });
  target.dispatchEvent(event);
  return event;
}

beforeEach(() => {
  resetEscapeStack();
});

afterEach(() => {
  resetEscapeStack();
  vi.useRealTimers();
});

describe('isTypingTarget', () => {
  it('returns true for input, textarea, select and contenteditable elements', () => {
    const input = document.createElement('input');
    const textarea = document.createElement('textarea');
    const select = document.createElement('select');
    const editable = document.createElement('div');
    editable.setAttribute('contenteditable', 'true');
    const editablePlain = document.createElement('div');
    editablePlain.setAttribute('contenteditable', '');

    expect(isTypingTarget(input)).toBe(true);
    expect(isTypingTarget(textarea)).toBe(true);
    expect(isTypingTarget(select)).toBe(true);
    expect(isTypingTarget(editable)).toBe(true);
    expect(isTypingTarget(editablePlain)).toBe(true);
  });

  it('returns false for buttons, plain divs, null and non-editable contenteditable', () => {
    const button = document.createElement('button');
    const div = document.createElement('div');
    const notEditable = document.createElement('div');
    notEditable.setAttribute('contenteditable', 'false');

    expect(isTypingTarget(button)).toBe(false);
    expect(isTypingTarget(div)).toBe(false);
    expect(isTypingTarget(notEditable)).toBe(false);
    expect(isTypingTarget(null)).toBe(false);
  });
});

describe('Escape priority stack', () => {
  it('delivers Escape only to the highest-priority registered layer', () => {
    const calls: string[] = [];
    const offInspector = registerEscape(() => {
      calls.push('inspector');
    }, ESCAPE_PRIORITY.inspector);
    const offApproval = registerEscape(() => {
      calls.push('approval');
    }, ESCAPE_PRIORITY.approval);

    expect(escapeStackDepth()).toBe(2);
    expect(dispatchEscape()).toBe(true);
    expect(calls).toEqual(['approval']);

    offApproval();
    expect(dispatchEscape()).toBe(true);
    expect(calls).toEqual(['approval', 'inspector']);

    offInspector();
    expect(dispatchEscape()).toBe(false);
    expect(escapeStackDepth()).toBe(0);
  });

  it('uses LIFO order for layers with the same priority', () => {
    const calls: string[] = [];
    registerEscape(() => {
      calls.push('first');
    }, ESCAPE_PRIORITY.step);
    registerEscape(() => {
      calls.push('second');
    }, ESCAPE_PRIORITY.step);

    expect(dispatchEscape()).toBe(true);
    expect(calls).toEqual(['second']);
  });

  it('lets a handler return false to decline the key without trying lower layers', () => {
    const lower = vi.fn();
    registerEscape(lower, ESCAPE_PRIORITY.step);
    registerEscape(() => false, ESCAPE_PRIORITY.inspector);

    expect(dispatchEscape()).toBe(false);
    expect(lower).not.toHaveBeenCalled();
  });

  it('yields to an open modal Dialog (dialogStack tier) so Dialog owns Escape', () => {
    const handler = vi.fn();
    registerEscape(handler, ESCAPE_PRIORITY.approval);
    const dialogId = Symbol('dialog');
    pushDialog(dialogId);
    expect(dialogStackDepth()).toBe(1);

    expect(dispatchEscape()).toBe(false);
    expect(handler).not.toHaveBeenCalled();

    removeDialog(dialogId);
    expect(dispatchEscape()).toBe(true);
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it('dispatches on a real window Escape keydown event', () => {
    const handler = vi.fn();
    registerEscape(handler, ESCAPE_PRIORITY.inspector);
    const event = keydown({ key: 'Escape' });
    expect(handler).toHaveBeenCalledTimes(1);
    expect(event.defaultPrevented).toBe(true);
  });

  it('catalogues the global shortcuts and the g-sequence destinations', () => {
    expect(GLOBAL_SHORTCUTS.map((shortcut) => shortcut.id)).toEqual(['palette', 'lock', 'go']);
    expect(NAV_SEQUENCE).toMatchObject({
      h: '/',
      s: '/send',
      r: '/receive',
      a: '/activity',
      t: '/tokens',
      m: '/multisig',
      c: '/capabilities',
      ',': '/settings',
    });
  });
});

describe('installGlobalShortcuts', () => {
  function setup() {
    const handlers = {
      onTogglePalette: vi.fn(),
      onLock: vi.fn(),
      onNavigate: vi.fn(),
    };
    const dispose = installGlobalShortcuts(handlers);
    return { handlers, dispose };
  }

  it('toggles the palette on Ctrl+K and Meta+K', () => {
    const { handlers, dispose } = setup();
    const ctrl = keydown({ key: 'k', ctrlKey: true });
    expect(ctrl.defaultPrevented).toBe(true);
    keydown({ key: 'K', metaKey: true });
    expect(handlers.onTogglePalette).toHaveBeenCalledTimes(2);
    dispose();
  });

  it('locks the vault on Ctrl+Shift+L / Meta+Shift+L', () => {
    const { handlers, dispose } = setup();
    keydown({ key: 'L', ctrlKey: true, shiftKey: true });
    keydown({ key: 'l', metaKey: true, shiftKey: true });
    expect(handlers.onLock).toHaveBeenCalledTimes(2);
    dispose();
  });

  it('navigates on g then h/s/r/a/t/m/c/comma', () => {
    const { handlers, dispose } = setup();
    for (const [key, expected] of [
      ['h', '/'],
      ['s', '/send'],
      ['r', '/receive'],
      ['a', '/activity'],
      ['t', '/tokens'],
      ['m', '/multisig'],
      ['c', '/capabilities'],
      [',', '/settings'],
    ] as const) {
      keydown({ key: 'g' });
      keydown({ key });
      expect(handlers.onNavigate).toHaveBeenLastCalledWith(expected);
    }
    expect(handlers.onNavigate).toHaveBeenCalledTimes(8);
    dispose();
  });

  it('ignores an unknown second key after g', () => {
    const { handlers, dispose } = setup();
    keydown({ key: 'g' });
    keydown({ key: 'x' });
    expect(handlers.onNavigate).not.toHaveBeenCalled();
    dispose();
  });

  it('expires a pending g prefix after the sequence timeout', () => {
    vi.useFakeTimers();
    const { handlers, dispose } = setup();
    keydown({ key: 'g' });
    vi.advanceTimersByTime(G_SEQUENCE_TIMEOUT_MS + 1);
    keydown({ key: 's' });
    expect(handlers.onNavigate).not.toHaveBeenCalled();
    dispose();
  });

  it('ignores every shortcut while focus is inside a text field', () => {
    const { handlers, dispose } = setup();
    const input = document.createElement('input');
    document.body.appendChild(input);

    keydown({ key: 'k', ctrlKey: true }, input);
    keydown({ key: 'L', ctrlKey: true, shiftKey: true }, input);
    keydown({ key: 'g' }, input);
    keydown({ key: 's' }, input);

    expect(handlers.onTogglePalette).not.toHaveBeenCalled();
    expect(handlers.onLock).not.toHaveBeenCalled();
    expect(handlers.onNavigate).not.toHaveBeenCalled();
    input.remove();
    dispose();
  });

  it('stops listening after dispose', () => {
    const { handlers, dispose } = setup();
    dispose();
    keydown({ key: 'k', ctrlKey: true });
    keydown({ key: 'g' });
    keydown({ key: 's' });
    expect(handlers.onTogglePalette).not.toHaveBeenCalled();
    expect(handlers.onNavigate).not.toHaveBeenCalled();
  });
});
