import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick, createRawSnippet } from 'svelte';

// jsdom keeps every render mounted unless we clean up between tests; without this, role queries match
// elements from earlier tests and the failures look like component bugs.
afterEach(cleanup);
import Button from './Button.svelte';
import Field from './Field.svelte';
import AmountText from './AmountText.svelte';
import AddressBlock from './AddressBlock.svelte';
import Toast from './Toast.svelte';
import Sheet from './Sheet.svelte';
import OfflineBanner from './OfflineBanner.svelte';
import amountSource from './AmountText.svelte?raw';
import buttonSource from './Button.svelte?raw';
import skeletonSource from './Skeleton.svelte?raw';
import spinnerSource from './Spinner.svelte?raw';
import Card from './Card.svelte';
import Dialog from './Dialog.svelte';
import Select from './Select.svelte';
import Switch from './Switch.svelte';
import Checkbox from './Checkbox.svelte';
import Segmented from './Segmented.svelte';
import Badge from './Badge.svelte';
import Callout from './Callout.svelte';
import EmptyState from './EmptyState.svelte';
import Skeleton from './Skeleton.svelte';
import Spinner from './Spinner.svelte';
import CopyButton from './CopyButton.svelte';
import Identicon from './Identicon.svelte';
import Kbd from './Kbd.svelte';
import Icon from './Icon.svelte';
import ToastHost from './ToastHost.svelte';
import { hashAddress, identiconCells } from './identicon';
import { clearToasts, currentToast, pushToast } from '$lib/toasts.svelte';

const raw = (markup: string) => createRawSnippet(() => ({ render: () => markup }));

async function flushUi() {
  await tick();
  await Promise.resolve();
  await tick();
}

beforeEach(() => {
  clearToasts();
});

afterEach(() => {
  clearToasts();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('Button', () => {
  it('refuses to construct a critical button without hold', () => {
    // Irreversible actions are held, not clicked. This is a construction error, not a style rule.
    expect(() => render(Button, { props: { label: 'Send', variant: 'critical' } })).toThrow(
      /requires hold/,
    );
  });

  it('calls onclick for a plain primary button', async () => {
    const onclick = vi.fn();
    const { getByRole } = render(Button, { props: { label: 'Send', onclick } });
    await fireEvent.click(getByRole('button'));
    expect(onclick).toHaveBeenCalledTimes(1);
  });

  it('exposes hold progress through a progressbar, not the button role', () => {
    const { getByRole } = render(Button, { props: { label: 'Hold to send', variant: 'critical', hold: true } });
    const bar = getByRole('progressbar');
    expect(bar.getAttribute('aria-valuemin')).toBe('0');
    expect(bar.getAttribute('aria-valuemax')).toBe('100');
    expect(bar.getAttribute('aria-valuenow')).toBe('0');
  });

  it('renders no progressbar for a button that is not held', () => {
    const { queryByRole } = render(Button, { props: { label: 'Send' } });
    expect(queryByRole('progressbar')).toBeNull();
  });

  it('defaults type to button so it never submits a surrounding form', () => {
    const { getByRole } = render(Button, { props: { label: 'Send' } });
    expect(getByRole('button').getAttribute('type')).toBe('button');
  });

  it('supports sm/md/lg sizes and full-width layout', () => {
    const sm = render(Button, { props: { label: 'Small', size: 'sm' } });
    expect(sm.getByRole('button').className).toContain('sm');
    cleanup();
    const lg = render(Button, { props: { label: 'Large', size: 'lg', fullWidth: true } });
    expect(lg.getByRole('button').className).toContain('lg');
    expect(lg.getByRole('button').className).toContain('full-width');
  });

  it('marks busy buttons aria-busy, disables activation and shows a spinner', async () => {
    const onclick = vi.fn();
    const { getByRole } = render(Button, { props: { label: 'Saving', busy: true, onclick } });
    const button = getByRole('button');
    expect(button.getAttribute('aria-busy')).toBe('true');
    expect(button).toBeDisabled();
    await fireEvent.click(button);
    expect(onclick).not.toHaveBeenCalled();
    expect(button.querySelector('.spinner')).toBeTruthy();
  });

  it('renders an optional leading icon as a decorative svg', () => {
    const { getByRole } = render(Button, { props: { label: 'Copy', icon: 'copy' } });
    const svg = getByRole('button').querySelector('svg');
    expect(svg?.getAttribute('aria-hidden')).toBe('true');
  });

  it('declares hover, press and motion-token transitions in source', () => {
    expect(buttonSource).toContain(':hover');
    expect(buttonSource).toContain(':active');
    expect(buttonSource).toContain('translateY(1px)');
    expect(buttonSource).toContain('var(--g-dur-fast)');
    expect(buttonSource).toContain('requestAnimationFrame');
  });

  it('advances hold progress through requestAnimationFrame and fires at completion', async () => {
    const frames: FrameRequestCallback[] = [];
    vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => {
      frames.push(cb);
      return frames.length;
    });
    vi.stubGlobal('cancelAnimationFrame', vi.fn());
    let clock = 0;
    vi.spyOn(performance, 'now').mockImplementation(() => clock);

    const onclick = vi.fn();
    const { getByRole } = render(Button, {
      props: { label: 'Hold to sign', variant: 'critical', hold: true, holdms: 1000, onclick },
    });
    const button = getByRole('button');
    await fireEvent.pointerDown(button);
    expect(frames.length).toBe(1);

    clock = 500;
    frames.shift()!(clock);
    await tick();
    expect(getByRole('progressbar').getAttribute('aria-valuenow')).toBe('50');
    expect(onclick).not.toHaveBeenCalled();

    clock = 1000;
    frames.shift()!(clock);
    await tick();
    expect(getByRole('progressbar').getAttribute('aria-valuenow')).toBe('100');
    expect(onclick).toHaveBeenCalledTimes(1);
  });

  it('resets hold progress when released early and never fires', async () => {
    const frames: FrameRequestCallback[] = [];
    vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => {
      frames.push(cb);
      return frames.length;
    });
    vi.stubGlobal('cancelAnimationFrame', vi.fn());
    let clock = 0;
    vi.spyOn(performance, 'now').mockImplementation(() => clock);

    const onclick = vi.fn();
    const { getByRole } = render(Button, {
      props: { label: 'Hold to reveal', variant: 'critical', hold: true, holdms: 1000, onclick },
    });
    const button = getByRole('button');
    await fireEvent.pointerDown(button);
    clock = 400;
    frames.shift()!(clock);
    await tick();
    expect(getByRole('progressbar').getAttribute('aria-valuenow')).toBe('40');
    await fireEvent.pointerUp(button);
    await tick();
    expect(getByRole('progressbar').getAttribute('aria-valuenow')).toBe('0');
    expect(onclick).not.toHaveBeenCalled();
  });

  it('ignores clicks while disabled', async () => {
    const onclick = vi.fn();
    const { getByRole } = render(Button, { props: { label: 'Send', disabled: true, onclick } });
    await fireEvent.click(getByRole('button'));
    expect(onclick).not.toHaveBeenCalled();
    expect(getByRole('button')).toBeDisabled();
  });

  it('cancels an active hold when the button is disabled mid-hold', async () => {
    vi.useFakeTimers();
    try {
      const onclick = vi.fn();
      const { getByRole, rerender } = render(Button, {
        props: { label: 'Hold to sign', variant: 'critical', hold: true, holdms: 1000, onclick },
      });
      const button = getByRole('button');
      await fireEvent.pointerDown(button);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(400);
      });
      await rerender({
        label: 'Hold to sign',
        variant: 'critical',
        hold: true,
        holdms: 1000,
        onclick,
        busy: true,
      });
      await tick();
      expect(getByRole('progressbar').getAttribute('aria-valuenow')).toBe('0');
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1200);
        await tick();
      });
      expect(onclick).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it('cancels hold-to-sign on right-click/contextmenu', async () => {
    vi.useFakeTimers();
    try {
      const onclick = vi.fn();
      const { getByRole } = render(Button, {
        props: { label: 'Hold to sign', variant: 'critical', hold: true, holdms: 1000, onclick },
      });
      const button = getByRole('button');

      // Secondary button pointerdown never starts a hold.
      await fireEvent.pointerDown(button, { button: 2, pointerType: 'mouse' });
      await fireEvent.contextMenu(button);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1200);
        await tick();
      });
      expect(onclick).not.toHaveBeenCalled();

      // A real hold interrupted by the context menu cancels.
      await fireEvent.pointerDown(button, { button: 0, pointerType: 'mouse' });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(400);
      });
      await fireEvent.contextMenu(button);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1200);
        await tick();
      });
      expect(onclick).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it('cancels hold-to-sign on window blur and hidden visibilitychange', async () => {
    vi.useFakeTimers();
    const originalVisibility = Object.getOwnPropertyDescriptor(document, 'visibilityState');
    try {
      const onclick = vi.fn();
      const { getByRole } = render(Button, {
        props: { label: 'Hold to sign', variant: 'critical', hold: true, holdms: 1000, onclick },
      });
      const button = getByRole('button');

      await fireEvent.pointerDown(button, { button: 0, pointerType: 'mouse' });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(400);
      });
      await fireEvent.blur(window);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1200);
      });
      expect(onclick).not.toHaveBeenCalled();

      await fireEvent.pointerDown(button, { button: 0, pointerType: 'mouse' });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(400);
      });
      Object.defineProperty(document, 'visibilityState', {
        value: 'hidden',
        configurable: true,
      });
      await fireEvent(document, new Event('visibilitychange'));
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1200);
      });
      expect(onclick).not.toHaveBeenCalled();
    } finally {
      if (originalVisibility) {
        Object.defineProperty(document, 'visibilityState', originalVisibility);
      } else {
        Reflect.deleteProperty(document, 'visibilityState');
      }
      vi.useRealTimers();
    }
  });

  it('requires a real keyboard hold and cancels when the key is released away from the button', async () => {
    vi.useFakeTimers();
    try {
      const onclick = vi.fn();
      const { getByRole } = render(Button, {
        props: { label: 'Hold to sign', variant: 'critical', hold: true, holdms: 1000, onclick },
      });
      const button = getByRole('button');

      // Enter keydown then Tab/blur (keyup never reaches the button) must not confirm.
      await fireEvent.keyDown(button, { key: 'Enter', code: 'Enter' });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(400);
      });
      await fireEvent.blur(window);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1200);
      });
      expect(onclick).not.toHaveBeenCalled();

      // A window-level keyup (focus moved) cancels too.
      await fireEvent.keyDown(button, { key: ' ', code: 'Space' });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(400);
      });
      await fireEvent.keyUp(window, { key: ' ', code: 'Space' });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1200);
      });
      expect(onclick).not.toHaveBeenCalled();

      // Holding the key for the full duration is a real hold and confirms.
      await fireEvent.keyDown(button, { key: 'Enter', code: 'Enter' });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1000);
        await tick();
      });
      expect(onclick).toHaveBeenCalledTimes(1);
      await fireEvent.keyUp(button, { key: 'Enter', code: 'Enter' });
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('Field', () => {
  it('wires an error to aria-describedby and marks the input invalid', () => {
    const { getByLabelText, getByText } = render(Field, {
      props: { id: 'addr', label: 'Recipient', error: 'Not a valid address' },
    });
    const input = getByLabelText('Recipient');
    expect(input.getAttribute('aria-describedby')).toContain('addr-error');
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(getByText('Not a valid address')).toBeTruthy();
  });

  it('omits aria-describedby when there is nothing to describe', () => {
    const { getByLabelText } = render(Field, { props: { id: 'amt', label: 'Amount' } });
    expect(getByLabelText('Amount').getAttribute('aria-describedby')).toBeNull();
  });

  it('renders errors with role="alert"', () => {
    const { getByRole } = render(Field, {
      props: { id: 'addr', label: 'Recipient', error: 'Not a valid address' },
    });
    expect(getByRole('alert').textContent).toBe('Not a valid address');
  });

  it('forwards disabled, required, placeholder, inputmode, autocomplete, maxlength and readonly', () => {
    const { getByLabelText } = render(Field, {
      props: {
        id: 'amt',
        label: 'Amount',
        disabled: true,
        required: true,
        placeholder: '0.00',
        inputmode: 'decimal',
        autocomplete: 'off',
        maxlength: 32,
        readonly: true,
      },
    });
    const input = getByLabelText('Amount') as HTMLInputElement;
    expect(input).toBeDisabled();
    expect(input.required).toBe(true);
    expect(input.getAttribute('placeholder')).toBe('0.00');
    expect(input.getAttribute('inputmode')).toBe('decimal');
    expect(input.getAttribute('autocomplete')).toBe('off');
    expect(input.getAttribute('maxlength')).toBe('32');
    expect(input.readOnly).toBe(true);
  });

  it('forwards the input type and binds the initial value', () => {
    const { getByLabelText } = render(Field, {
      props: { id: 'pw', label: 'Passphrase', type: 'password', value: 'secret' },
    });
    const input = getByLabelText('Passphrase') as HTMLInputElement;
    expect(input.type).toBe('password');
    expect(input.value).toBe('secret');
  });

  it('renders prefix and suffix snippets around the input', () => {
    const { getByText, getByLabelText } = render(Field, {
      props: {
        id: 'amt',
        label: 'Amount',
        prefix: raw('<span class="pre">◎</span>'),
        suffix: raw('<span class="suf">BTC</span>'),
      },
    });
    expect(getByText('◎')).toBeTruthy();
    expect(getByText('BTC')).toBeTruthy();
    expect(getByLabelText('Amount')).toBeTruthy();
  });
});

describe('AmountText', () => {
  it('renders value and suffix separately so the unit is never part of the number', () => {
    const { container } = render(AmountText, { props: { value: '1.23456789', suffix: 'BTC' } });
    expect(container.textContent).toContain('1.23456789');
    expect(container.querySelector('.suffix')?.textContent).toBe('BTC');
  });

  it('declares tabular numerals for the amount', () => {
    // jsdom does not apply Svelte's scoped styles, so getComputedStyle cannot see this. Asserting the
    // declaration in the component source is the honest version of the check: it fails if the rule is
    // removed, which is the regression that matters (proportional digits break column alignment).
    const { container } = render(AmountText, { props: { value: '1' } });
    expect(container.querySelector('.amount')).toBeTruthy();
    expect(amountSource).toContain('font-variant-numeric: tabular-nums');
  });
});

describe('AddressBlock', () => {
  it('splits a 42-character address into 11 groups of four and never truncates', () => {
    const address = '0x1234567890abcdef1234567890abcdef12345678';
    const { container } = render(AddressBlock, { props: { address } });
    const groups = container.querySelectorAll('code span');
    expect(groups).toHaveLength(11);
    expect(Array.from(groups).map((g) => g.textContent).join('')).toBe(address);
    expect(container.textContent).not.toContain('…');
  });

  it('offers a copy control only when asked', () => {
    const address = '0x1234567890abcdef1234567890abcdef12345678';
    expect(render(AddressBlock, { props: { address } }).queryByRole('button')).toBeNull();
    expect(render(AddressBlock, { props: { address, copyable: true } }).getByRole('button').textContent).toContain('Copy');
  });
});

describe('Toast', () => {
  it('uses status for information and alert for failures', () => {
    expect(render(Toast, { props: { message: 'Copied' } }).getByRole('status')).toBeTruthy();
    expect(render(Toast, { props: { message: 'Failed', tone: 'alert' } }).getByRole('alert')).toBeTruthy();
  });
});

describe('Sheet', () => {
  it('renders as a modal dialog only when open', () => {
    expect(render(Sheet, { props: { open: false, title: 'Evidence' } }).queryByRole('dialog')).toBeNull();
    const { getByRole } = render(Sheet, { props: { open: true, title: 'Evidence' } });
    expect(getByRole('dialog').getAttribute('aria-modal')).toBe('true');
  });

  it('closes on Escape', async () => {
    const { getByRole, queryByRole } = render(Sheet, { props: { open: true, title: 'Evidence' } });
    await fireEvent.keyDown(getByRole('dialog'), { key: 'Escape' });
    expect(queryByRole('dialog')).toBeNull();
  });
});

describe('OfflineBanner', () => {
  it('states staleness and the last update time', () => {
    const { getByRole } = render(OfflineBanner, { props: { lastUpdated: '14:02' } });
    const text = getByRole('status').textContent ?? '';
    expect(text).toContain('Offline');
    expect(text).toContain('14:02');
  });
});

describe('Card', () => {
  it('renders a heading, lede and body content', () => {
    const { getByRole, getByText } = render(Card, {
      props: { title: 'Portfolio', lede: 'All chains', children: raw('<p>Body copy</p>') },
    });
    expect(getByRole('heading', { name: 'Portfolio' })).toBeTruthy();
    expect(getByText('All chains')).toBeTruthy();
    expect(getByText('Body copy')).toBeTruthy();
  });

  it('renders actions and footer snippets', () => {
    const { getByText } = render(Card, {
      props: {
        title: 'Send',
        actions: raw('<button type="button">Refresh</button>'),
        footer: raw('<span>Footer note</span>'),
      },
    });
    expect(getByText('Refresh')).toBeTruthy();
    expect(getByText('Footer note')).toBeTruthy();
  });

  it('applies the requested padding class and omits header when empty', () => {
    const { container } = render(Card, { props: { padding: 'none', children: raw('<p>x</p>') } });
    expect(container.querySelector('.card')?.className).toContain('pad-none');
    expect(container.querySelector('.head')).toBeNull();
  });

  it('labels the section with its heading id', () => {
    const { container, getByRole } = render(Card, { props: { title: 'Tokens' } });
    const section = container.querySelector('section');
    const heading = getByRole('heading', { name: 'Tokens' });
    expect(section?.getAttribute('aria-labelledby')).toBe(heading.id);
  });
});

describe('Dialog', () => {
  it('renders nothing while closed and a labelled modal while open', () => {
    expect(render(Dialog, { props: { open: false, title: 'Confirm' } }).queryByRole('dialog')).toBeNull();
    const { getByRole } = render(Dialog, { props: { open: true, title: 'Confirm', description: 'Review it' } });
    const dialog = getByRole('dialog');
    expect(dialog.getAttribute('aria-modal')).toBe('true');
    const labelledBy = dialog.getAttribute('aria-labelledby');
    expect(labelledBy).toBeTruthy();
    expect(document.getElementById(labelledBy!)?.textContent).toBe('Confirm');
    expect(dialog.getAttribute('aria-describedby')).toBeTruthy();
  });

  it('moves focus into the dialog on open (first focusable by default)', async () => {
    const { getByRole } = render(Dialog, {
      props: { open: true, title: 'Confirm', children: raw('<button type="button">Action</button>') },
    });
    await flushUi();
    const close = getByRole('button', { name: 'Close dialog' });
    expect(document.activeElement).toBe(close);
  });

  it('prefers an autofocus element when present', async () => {
    const { getByRole } = render(Dialog, {
      props: {
        open: true,
        title: 'Reject',
        children: raw('<button type="button" autofocus>Reject</button>'),
      },
    });
    await flushUi();
    expect(document.activeElement).toBe(getByRole('button', { name: 'Reject' }));
  });

  it('closes on Escape and reports onclose', async () => {
    const onclose = vi.fn();
    const { getByRole, queryByRole } = render(Dialog, { props: { open: true, title: 'Confirm', onclose } });
    await flushUi();
    await fireEvent.keyDown(getByRole('dialog'), { key: 'Escape' });
    expect(onclose).toHaveBeenCalledTimes(1);
    expect(queryByRole('dialog')).toBeNull();
  });

  it('does not close on Escape when dismissible is false', async () => {
    const onclose = vi.fn();
    const { getByRole, queryByRole } = render(Dialog, {
      props: { open: true, title: 'Approval', dismissible: false, onclose },
    });
    await flushUi();
    await fireEvent.keyDown(getByRole('dialog'), { key: 'Escape' });
    expect(onclose).not.toHaveBeenCalled();
    expect(queryByRole('dialog')).toBeTruthy();
  });

  it('traps Tab and Shift+Tab inside the dialog', async () => {
    const { getByRole } = render(Dialog, {
      props: {
        open: true,
        title: 'Trap',
        children: raw(
          '<div><button type="button">First</button><button type="button">Second</button></div>',
        ),
      },
    });
    await flushUi();
    const close = getByRole('button', { name: 'Close dialog' });
    const second = getByRole('button', { name: 'Second' });

    second.focus();
    await fireEvent.keyDown(second, { key: 'Tab' });
    expect(document.activeElement).toBe(close);

    close.focus();
    await fireEvent.keyDown(close, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(second);
  });

  it('marks background siblings inert and restores them on close', async () => {
    const background = document.createElement('div');
    background.id = 'app-shell';
    background.textContent = 'background';
    document.body.appendChild(background);
    const { getByRole, queryByRole } = render(Dialog, { props: { open: true, title: 'Inert' } });
    await flushUi();
    expect(background.hasAttribute('inert')).toBe(true);
    await fireEvent.keyDown(getByRole('dialog'), { key: 'Escape' });
    await flushUi();
    expect(queryByRole('dialog')).toBeNull();
    expect(background.hasAttribute('inert')).toBe(false);
    background.remove();
  });

  it('restores focus to the opener when closed', async () => {
    const opener = document.createElement('button');
    opener.textContent = 'Open';
    document.body.appendChild(opener);
    opener.focus();
    expect(document.activeElement).toBe(opener);

    const { getByRole } = render(Dialog, { props: { open: true, title: 'Restore' } });
    await flushUi();
    expect(document.activeElement).not.toBe(opener);

    await fireEvent.keyDown(getByRole('dialog'), { key: 'Escape' });
    await flushUi();
    expect(document.activeElement).toBe(opener);
    opener.remove();
  });

  it('only lets the topmost dialog consume Escape', async () => {
    const oncloseA = vi.fn();
    const oncloseB = vi.fn();
    const a = render(Dialog, { props: { open: true, title: 'A', onclose: oncloseA } });
    const b = render(Dialog, { props: { open: true, title: 'B', onclose: oncloseB } });
    await flushUi();

    const dialogsB = b.container.querySelector('[role="dialog"]') as HTMLElement;
    await fireEvent.keyDown(dialogsB, { key: 'Escape' });
    await flushUi();
    expect(oncloseB).toHaveBeenCalledTimes(1);
    expect(oncloseA).not.toHaveBeenCalled();

    const dialogsA = a.container.querySelector('[role="dialog"]') as HTMLElement;
    await fireEvent.keyDown(dialogsA, { key: 'Escape' });
    await flushUi();
    expect(oncloseA).toHaveBeenCalledTimes(1);
  });

  it('closes when the scrim is clicked but not when dismissible is false', async () => {
    const onclose = vi.fn();
    const first = render(Dialog, { props: { open: true, title: 'Scrim', onclose } });
    await flushUi();
    await fireEvent.click(first.container.querySelector('.scrim')!);
    expect(onclose).toHaveBeenCalledTimes(1);

    cleanup();
    const secondOnclose = vi.fn();
    const blocked = render(Dialog, {
      props: { open: true, title: 'Locked', dismissible: false, onclose: secondOnclose },
    });
    await flushUi();
    await fireEvent.click(blocked.container.querySelector('.scrim')!);
    expect(secondOnclose).not.toHaveBeenCalled();
  });
});

describe('Select', () => {
  const options = [
    { value: 'dark', label: 'Dark' },
    { value: 'light', label: 'Light' },
  ];

  it('renders a labelled select with options and the current value', () => {
    const { getByLabelText } = render(Select, {
      props: { id: 'theme', label: 'Theme', value: 'light', options },
    });
    const select = getByLabelText('Theme') as HTMLSelectElement;
    expect(select.value).toBe('light');
    expect(select.querySelectorAll('option')).toHaveLength(2);
  });

  it('updates the bound value and reports onchange', async () => {
    const onchange = vi.fn();
    const { getByLabelText } = render(Select, {
      props: { id: 'theme', label: 'Theme', value: 'dark', options, onchange },
    });
    const select = getByLabelText('Theme') as HTMLSelectElement;
    await fireEvent.change(select, { target: { value: 'light' } });
    expect(select.value).toBe('light');
    expect(onchange).toHaveBeenCalledWith('light');
  });

  it('exposes error copy as role=alert and links it via aria-describedby', () => {
    const { getByLabelText, getByRole } = render(Select, {
      props: { id: 'net', label: 'Network', options, error: 'Pick a network' },
    });
    const select = getByLabelText('Network');
    expect(select.getAttribute('aria-invalid')).toBe('true');
    expect(select.getAttribute('aria-describedby')).toContain('net-error');
    expect(getByRole('alert').textContent).toBe('Pick a network');
  });

  it('forwards disabled and renders a placeholder option', () => {
    const { getByLabelText } = render(Select, {
      props: { id: 'net', label: 'Network', options, placeholder: 'Choose…', disabled: true },
    });
    const select = getByLabelText('Network') as HTMLSelectElement;
    expect(select).toBeDisabled();
    expect(select.querySelector('option')?.textContent).toBe('Choose…');
  });

  it('links helper text through aria-describedby', () => {
    const { getByLabelText } = render(Select, {
      props: { id: 'net', label: 'Network', options, helper: 'Testnets are always available' },
    });
    expect(getByLabelText('Network').getAttribute('aria-describedby')).toContain('net-helper');
  });
});

describe('Switch', () => {
  it('exposes role=switch and toggles with aria-checked', async () => {
    const onchange = vi.fn();
    const { getByRole } = render(Switch, {
      props: { id: 'tor', label: 'Route over Tor', onchange },
    });
    const sw = getByRole('switch') as HTMLInputElement;
    expect(sw.getAttribute('aria-checked')).toBe('false');
    await fireEvent.click(sw);
    await tick();
    expect(sw.checked).toBe(true);
    expect(sw.getAttribute('aria-checked')).toBe('true');
    expect(onchange).toHaveBeenCalledWith(true);
  });

  it('starts checked when asked and can toggle back off', async () => {
    const { getByRole } = render(Switch, {
      props: { id: 'tor', label: 'Tor', checked: true },
    });
    const sw = getByRole('switch') as HTMLInputElement;
    expect(sw.checked).toBe(true);
    expect(sw.getAttribute('aria-checked')).toBe('true');
    await fireEvent.click(sw);
    await tick();
    expect(sw.checked).toBe(false);
  });

  it('links description via aria-describedby and respects disabled', () => {
    const { getByRole } = render(Switch, {
      props: { id: 'tor', label: 'Tor', description: 'Applies next restart', disabled: true },
    });
    const sw = getByRole('switch');
    expect(sw.getAttribute('aria-describedby')).toBe('tor-desc');
    expect(sw).toBeDisabled();
  });
});

describe('Checkbox', () => {
  it('toggles checked state and notifies onchange', async () => {
    const onchange = vi.fn();
    const { getByRole } = render(Checkbox, {
      props: { id: 'ack', label: 'I wrote down all 24 words', onchange },
    });
    const cb = getByRole('checkbox') as HTMLInputElement;
    expect(cb.checked).toBe(false);
    await fireEvent.click(cb);
    await tick();
    expect(cb.checked).toBe(true);
    expect(onchange).toHaveBeenCalledWith(true);
  });

  it('renders its label and optional description', () => {
    const { getByLabelText, getByText } = render(Checkbox, {
      props: { id: 'ack', label: 'Confirm', description: 'This cannot be undone' },
    });
    expect(getByLabelText('Confirm')).toBeTruthy();
    expect(getByText('This cannot be undone')).toBeTruthy();
  });

  it('respects the disabled state', () => {
    const { getByRole } = render(Checkbox, {
      props: { id: 'ack', label: 'Confirm', disabled: true },
    });
    expect(getByRole('checkbox')).toBeDisabled();
  });
});

describe('Segmented', () => {
  const options = [
    { value: 'slow', label: 'Slow' },
    { value: 'normal', label: 'Normal' },
    { value: 'fast', label: 'Fast' },
  ];

  it('renders a radiogroup with one checked radio and roving tabindex', () => {
    const { getByRole, getAllByRole } = render(Segmented, {
      props: { options, value: 'normal', ariaLabel: 'Fee tier' },
    });
    expect(getByRole('radiogroup').getAttribute('aria-label')).toBe('Fee tier');
    const radios = getAllByRole('radio');
    expect(radios).toHaveLength(3);
    expect(radios[1].getAttribute('aria-checked')).toBe('true');
    expect(radios[1].getAttribute('tabindex')).toBe('0');
    expect(radios[0].getAttribute('tabindex')).toBe('-1');
    expect(radios[2].getAttribute('tabindex')).toBe('-1');
  });

  it('selects a segment on click', async () => {
    const { getAllByRole } = render(Segmented, { props: { options, value: 'slow' } });
    const radios = getAllByRole('radio');
    await fireEvent.click(radios[2]);
    await tick();
    expect(radios[2].getAttribute('aria-checked')).toBe('true');
    expect(radios[0].getAttribute('aria-checked')).toBe('false');
  });

  it('moves selection and focus with ArrowRight/ArrowLeft', async () => {
    const { getAllByRole } = render(Segmented, { props: { options, value: 'slow' } });
    const radios = getAllByRole('radio');
    radios[0].focus();
    await fireEvent.keyDown(radios[0], { key: 'ArrowRight' });
    await tick();
    expect(radios[1].getAttribute('aria-checked')).toBe('true');
    expect(document.activeElement).toBe(radios[1]);

    await fireEvent.keyDown(radios[1], { key: 'ArrowLeft' });
    await tick();
    expect(radios[0].getAttribute('aria-checked')).toBe('true');
  });

  it('wraps on arrows and honours Home/End', async () => {
    const { getAllByRole } = render(Segmented, { props: { options, value: 'slow' } });
    const radios = getAllByRole('radio');
    radios[0].focus();
    await fireEvent.keyDown(radios[0], { key: 'ArrowLeft' });
    await tick();
    expect(radios[2].getAttribute('aria-checked')).toBe('true');

    await fireEvent.keyDown(radios[2], { key: 'Home' });
    await tick();
    expect(radios[0].getAttribute('aria-checked')).toBe('true');

    await fireEvent.keyDown(radios[0], { key: 'End' });
    await tick();
    expect(radios[2].getAttribute('aria-checked')).toBe('true');
  });

  it('disables every segment when disabled', () => {
    const { getAllByRole } = render(Segmented, {
      props: { options, value: 'slow', disabled: true },
    });
    for (const radio of getAllByRole('radio')) expect(radio).toBeDisabled();
  });
});

describe('Badge', () => {
  it('renders the label and tone class', () => {
    const { container } = render(Badge, { props: { tone: 'verified', label: 'Verified' } });
    const badge = container.querySelector('.badge');
    expect(badge?.textContent).toBe('Verified');
    expect(badge?.className).toContain('verified');
  });

  it('renders children content', () => {
    const { getByText } = render(Badge, { props: { tone: 'warn', children: raw('Testnet') } });
    expect(getByText('Testnet')).toBeTruthy();
  });
});

describe('Callout', () => {
  it('renders an error callout as role=alert with its title and body', () => {
    const { getByRole, getByText } = render(Callout, {
      props: { tone: 'error', title: 'Send failed', children: raw('<p>Nothing was signed.</p>') },
    });
    const callout = getByRole('alert');
    expect(callout.className).toContain('error');
    expect(getByText('Send failed')).toBeTruthy();
    expect(getByText('Nothing was signed.')).toBeTruthy();
    expect(callout.querySelector('svg')).toBeTruthy();
  });

  it('renders non-error tones as status', () => {
    const { getByRole } = render(Callout, { props: { tone: 'warn', children: raw('Careful') } });
    expect(getByRole('status').className).toContain('warn');
  });

  it('allows role override', () => {
    const { container } = render(Callout, {
      props: { tone: 'info', role: 'note', children: raw('Info') },
    });
    expect(container.querySelector('[role="note"]')).toBeTruthy();
  });
});

describe('EmptyState', () => {
  it('renders icon, title and description', () => {
    const { getByText, container } = render(EmptyState, {
      props: { icon: 'wallet', title: 'No accounts yet', description: 'Add or restore an account' },
    });
    expect(getByText('No accounts yet')).toBeTruthy();
    expect(getByText('Add or restore an account')).toBeTruthy();
    expect(container.querySelector('svg')).toBeTruthy();
  });

  it('renders an action snippet', () => {
    const { getByRole } = render(EmptyState, {
      props: { title: 'Nothing here', children: raw('<button type="button">Receive</button>') },
    });
    expect(getByRole('button', { name: 'Receive' })).toBeTruthy();
  });
});

describe('Skeleton', () => {
  it('renders a decorative bar with the requested dimensions', () => {
    const { container } = render(Skeleton, { props: { width: '120px', height: '12px' } });
    const bar = container.querySelector('.skeleton') as HTMLElement;
    expect(bar.getAttribute('aria-hidden')).toBe('true');
    expect(bar.getAttribute('style')).toContain('120px');
    expect(bar.getAttribute('style')).toContain('12px');
  });

  it('renders a stack of lines when count > 1', () => {
    const { container } = render(Skeleton, { props: { count: 3 } });
    expect(container.querySelectorAll('.skeleton.line')).toHaveLength(3);
  });

  it('gates the pulse animation behind reduced-motion media and data-motion', () => {
    expect(skeletonSource).toContain('prefers-reduced-motion');
    expect(skeletonSource).toContain('animation: none');
    expect(skeletonSource).toContain("data-motion='reduced'");
    expect(skeletonSource).toContain('var(--g-dur-pulse)');
  });
});

describe('Spinner', () => {
  it('is decorative by default and exposes status when labelled', () => {
    const decorative = render(Spinner);
    expect(decorative.container.querySelector('.spinner')?.getAttribute('aria-hidden')).toBe('true');
    expect(decorative.queryByRole('status')).toBeNull();

    const labelled = render(Spinner, { props: { label: 'Loading balances' } });
    expect(labelled.getByRole('status').getAttribute('aria-label')).toBe('Loading balances');
  });

  it('has a static reduced-motion fallback', () => {
    expect(spinnerSource).toContain('prefers-reduced-motion');
    expect(spinnerSource).toContain('animation: none');
    expect(spinnerSource).toContain("data-motion='reduced'");
  });
});

describe('CopyButton', () => {
  function mockClipboard(writeText: ReturnType<typeof vi.fn>) {
    const original = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    return () => {
      if (original) Object.defineProperty(navigator, 'clipboard', original);
      else delete (navigator as unknown as { clipboard?: unknown }).clipboard;
    };
  }

  it('writes to the clipboard and announces via aria-live', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    const restore = mockClipboard(writeText);
    try {
      const { getByRole, container } = render(CopyButton, { props: { value: '0xabc' } });
      const live = container.querySelector('[aria-live="polite"]');
      expect(live?.textContent).toBe('');
      await fireEvent.click(getByRole('button'));
      await Promise.resolve();
      await tick();
      expect(writeText).toHaveBeenCalledWith('0xabc');
      expect(live?.textContent).toContain('Copied to clipboard');
      expect(getByRole('button').textContent).toContain('Copied');
    } finally {
      restore();
    }
  });

  it('supports icon-only mode with an accessible name', () => {
    const { getByRole } = render(CopyButton, {
      props: { value: '0xabc', iconOnly: true, ariaLabel: 'Copy address' },
    });
    const button = getByRole('button', { name: 'Copy address' });
    expect(button.textContent?.trim()).toBe('');
  });

  it('uses custom labels', () => {
    const { getByRole } = render(CopyButton, {
      props: { value: 'seed', label: 'Copy phrase', copiedLabel: 'Phrase copied' },
    });
    expect(getByRole('button').textContent).toContain('Copy phrase');
  });

  it('pushes an error toast when the clipboard rejects and announces nothing', async () => {
    const writeText = vi.fn().mockRejectedValue(new Error('denied'));
    const restore = mockClipboard(writeText);
    try {
      const { getByRole, container } = render(CopyButton, { props: { value: '0xabc' } });
      await fireEvent.click(getByRole('button'));
      await Promise.resolve();
      await tick();
      expect(currentToast()?.level).toBe('error');
      expect(currentToast()?.message).toContain('Could not copy');
      expect(container.querySelector('[aria-live="polite"]')?.textContent).toBe('');
    } finally {
      restore();
    }
  });
});

describe('Identicon', () => {
  it('is deterministic for the same address and differs for another', () => {
    const a = '0x71C7656EC7ab88b098defB751B7401B5f6d8976F';
    const b = '0x9aF1A2b3C4d5E6f708192A3b4C5d6E7f809A1b2C';
    const first = render(Identicon, { props: { address: a } });
    const second = render(Identicon, { props: { address: a } });
    const third = render(Identicon, { props: { address: b } });
    expect(first.container.innerHTML).toBe(second.container.innerHTML);
    expect(first.container.querySelector('svg')?.getAttribute('data-hash')).toBe(
      second.container.querySelector('svg')?.getAttribute('data-hash'),
    );
    expect(hashAddress(a)).not.toBe(hashAddress(b));
    expect(third.container.innerHTML).not.toBe(second.container.innerHTML);
  });

  it('produces a 25-cell horizontally mirrored grid with at least one lit cell', () => {
    const cells = identiconCells('0x1234567890abcdef1234567890abcdef12345678');
    expect(cells).toHaveLength(25);
    for (let row = 0; row < 5; row += 1) {
      for (let col = 0; col < 5; col += 1) {
        expect(cells[row * 5 + col]).toBe(cells[row * 5 + (4 - col)]);
      }
    }
    expect(cells.some(Boolean)).toBe(true);
  });

  it('normalises address case when hashing', () => {
    expect(hashAddress('0xAbCd')).toBe(hashAddress(' 0xabcd '));
  });

  it('renders at the requested size and is decorative by default', () => {
    const { container } = render(Identicon, { props: { address: 'tb1qexample', size: 28, shape: 'circle' } });
    const svg = container.querySelector('svg');
    expect(svg?.getAttribute('width')).toBe('28');
    expect(svg?.getAttribute('aria-hidden')).toBe('true');
    expect(svg?.getAttribute('class')).toContain('circle');
  });

  it('exposes an image role when labelled', () => {
    const { getByRole } = render(Identicon, {
      props: { address: 'tb1qexample', label: 'Identicon for tb1qexample' },
    });
    expect(getByRole('img').getAttribute('aria-label')).toContain('Identicon');
  });
});

describe('Kbd', () => {
  it('renders a kbd element with its key label', () => {
    const { container, getByText } = render(Kbd, { props: { keys: '⌘K', label: 'Command palette' } });
    const kbd = container.querySelector('kbd');
    expect(kbd?.textContent).toBe('⌘K');
    expect(kbd?.getAttribute('aria-label')).toBe('Command palette');
    expect(getByText('⌘K')).toBeTruthy();
  });

  it('renders children when provided', () => {
    const { container } = render(Kbd, { props: { children: raw('<span>Esc</span>') } });
    expect(container.querySelector('kbd')?.textContent).toBe('Esc');
  });
});

describe('Icon', () => {
  it('renders real svg elements, decorative by default', () => {
    const { container } = render(Icon, { props: { name: 'check' } });
    const svg = container.querySelector('svg');
    expect(svg?.getAttribute('aria-hidden')).toBe('true');
    expect(svg?.getAttribute('width')).toBe('16');
    expect(svg?.querySelector('polyline')).toBeTruthy();
  });

  it('honours size and stroke width', () => {
    const { container } = render(Icon, { props: { name: 'wallet', size: 20, strokeWidth: 1.8 } });
    const svg = container.querySelector('svg');
    expect(svg?.getAttribute('width')).toBe('20');
    expect(svg?.getAttribute('stroke-width')).toBe('1.8');
  });

  it('exposes role=img with a label when one is provided', () => {
    const { getByRole } = render(Icon, { props: { name: 'lock', label: 'Locked' } });
    expect(getByRole('img').getAttribute('aria-label')).toBe('Locked');
  });

  it('renders newly added icons such as chevronDown', () => {
    const { container } = render(Icon, { props: { name: 'chevronDown' } });
    expect(container.querySelector('polyline')).toBeTruthy();
  });
});

describe('ToastHost', () => {
  it('renders the current error toast as an alert and dismisses it', async () => {
    pushToast('error', 'Balance fetch failed');
    const { getByRole, queryByRole } = render(ToastHost);
    const alert = getByRole('alert');
    expect(alert.textContent).toContain('Balance fetch failed');
    await fireEvent.click(getByRole('button', { name: 'Dismiss notification' }));
    await tick();
    expect(queryByRole('alert')).toBeNull();
  });

  it('renders info toasts as a polite status', () => {
    pushToast('info', 'Copied to clipboard');
    const { getByRole } = render(ToastHost);
    expect(getByRole('status').textContent).toContain('Copied to clipboard');
  });

  it('renders nothing when the queue is empty', () => {
    const { container } = render(ToastHost);
    expect(container.querySelector('.toast')).toBeNull();
  });
});
