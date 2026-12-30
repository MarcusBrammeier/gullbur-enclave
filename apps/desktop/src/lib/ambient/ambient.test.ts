import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

import Field from './Field.svelte';
import fieldSource from './Field.svelte?raw';
import { fieldShouldRun, isLowBattery, type FieldConditions } from './field';

const CLEAR: FieldConditions = {
  active: true,
  reducedMotion: false,
  hidden: false,
  blurred: false,
  obstructed: false,
  lowBattery: false,
};

const OFF_CASES: Array<[keyof FieldConditions, boolean]> = [
  ['active', false],
  ['reducedMotion', true],
  ['hidden', true],
  ['blurred', true],
  ['obstructed', true],
  ['lowBattery', true],
];

const originalMatchMedia = Object.getOwnPropertyDescriptor(window, 'matchMedia');
const originalHidden = Object.getOwnPropertyDescriptor(document, 'hidden');
const originalGetBattery = Object.getOwnPropertyDescriptor(navigator, 'getBattery');

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  if (originalMatchMedia) Object.defineProperty(window, 'matchMedia', originalMatchMedia);
  else Reflect.deleteProperty(window, 'matchMedia');
  if (originalHidden) Object.defineProperty(document, 'hidden', originalHidden);
  else Reflect.deleteProperty(document, 'hidden');
  if (originalGetBattery) Object.defineProperty(navigator, 'getBattery', originalGetBattery);
  else Reflect.deleteProperty(navigator, 'getBattery');
});

interface MediaStub {
  setMatches(next: boolean): void;
  listenerCount(): number;
}

function stubMatchMedia(matches: boolean): MediaStub {
  const listeners = new Set<(event: { matches: boolean }) => void>();
  const query = {
    matches,
    media: '(prefers-reduced-motion: reduce)',
    addEventListener: (_type: string, listener: (event: { matches: boolean }) => void) => {
      listeners.add(listener);
    },
    removeEventListener: (_type: string, listener: (event: { matches: boolean }) => void) => {
      listeners.delete(listener);
    },
    addListener: (listener: (event: { matches: boolean }) => void) => {
      listeners.add(listener);
    },
    removeListener: (listener: (event: { matches: boolean }) => void) => {
      listeners.delete(listener);
    },
  };
  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    writable: true,
    value: vi.fn(() => query),
  });
  return {
    setMatches(next) {
      query.matches = next;
      for (const listener of listeners) listener({ matches: next });
    },
    listenerCount: () => listeners.size,
  };
}

function setDocumentHidden(value: boolean): void {
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => value });
  document.dispatchEvent(new Event('visibilitychange'));
}

interface BatteryStub {
  signal: { charging: boolean; level: number };
  emit(type: string): void;
  listenerCount(type: string): number;
}

function stubBattery(initial: { charging: boolean; level: number }): BatteryStub {
  const listeners = new Map<string, Set<() => void>>();
  const signal = {
    charging: initial.charging,
    level: initial.level,
    addEventListener(type: string, listener: () => void) {
      const set = listeners.get(type) ?? new Set<() => void>();
      set.add(listener);
      listeners.set(type, set);
    },
    removeEventListener(type: string, listener: () => void) {
      listeners.get(type)?.delete(listener);
    },
  };
  Object.defineProperty(navigator, 'getBattery', {
    configurable: true,
    writable: true,
    value: async () => signal,
  });
  return {
    signal,
    emit(type) {
      for (const listener of listeners.get(type) ?? []) listener();
    },
    listenerCount: (type) => listeners.get(type)?.size ?? 0,
  };
}

function fieldEl(container: HTMLElement): HTMLElement {
  const el = container.querySelector<HTMLElement>('.field');
  expect(el).not.toBeNull();
  return el as HTMLElement;
}

async function settle(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await tick();
    await Promise.resolve();
    await tick();
  });
}

describe('fieldShouldRun truth table', () => {
  it('runs when every condition is clear', () => {
    expect(fieldShouldRun(CLEAR)).toBe(true);
  });

  it.each(OFF_CASES)('is off when %s is %s', (key, value) => {
    expect(fieldShouldRun({ ...CLEAR, [key]: value })).toBe(false);
  });

  it('is off when several conditions trip at once', () => {
    expect(
      fieldShouldRun({
        active: false,
        reducedMotion: true,
        hidden: true,
        blurred: true,
        obstructed: true,
        lowBattery: true,
      }),
    ).toBe(false);
  });
});

describe('isLowBattery', () => {
  it('is true only when discharging below 30%', () => {
    expect(isLowBattery({ charging: false, level: 0.2 })).toBe(true);
    expect(isLowBattery({ charging: false, level: 0.29 })).toBe(true);
    expect(isLowBattery({ charging: false, level: 0.3 })).toBe(false);
    expect(isLowBattery({ charging: true, level: 0.2 })).toBe(false);
    expect(isLowBattery({ charging: true, level: 1 })).toBe(false);
  });
});

describe('Field component', () => {
  it('renders one running element by default', async () => {
    stubMatchMedia(false);
    const { container } = render(Field);
    await tick();

    const el = fieldEl(container);
    expect(container.querySelectorAll('.field')).toHaveLength(1);
    expect(el.getAttribute('aria-hidden')).toBe('true');
    expect(el.getAttribute('data-field-state')).toBe('running');
    expect(el.classList.contains('field-running')).toBe(true);
    expect(el.style.opacity).toBe('1');
    expect(el.style.animation).toContain('field-drift');
    expect(el.style.animation).toContain('32s');
    expect(el.style.willChange).toContain('transform');
    expect(el.style.willChange).toContain('opacity');
  });

  it('computes to opacity 0 with no running animation under prefers-reduced-motion', async () => {
    stubMatchMedia(true);
    const { container } = render(Field);
    await tick();

    const el = fieldEl(container);
    expect(el.getAttribute('data-field-state')).toBe('off');
    expect(el.classList.contains('field-running')).toBe(false);
    expect(el.style.opacity).toBe('0');
    expect(getComputedStyle(el).opacity).toBe('0');
    expect(el.style.animation).toBe('none');
    expect(el.style.willChange).toBe('auto');
  });

  it('follows prefers-reduced-motion change events in both directions', async () => {
    const media = stubMatchMedia(false);
    const { container } = render(Field);
    await tick();
    const el = fieldEl(container);
    expect(el.getAttribute('data-field-state')).toBe('running');

    media.setMatches(true);
    await tick();
    expect(el.getAttribute('data-field-state')).toBe('off');
    expect(el.style.opacity).toBe('0');
    expect(el.style.animation).toBe('none');

    media.setMatches(false);
    await tick();
    expect(el.getAttribute('data-field-state')).toBe('running');
    expect(el.style.opacity).toBe('1');
    expect(el.style.animation).toContain('field-drift');
  });

  it('turns off while document.hidden and back on when visible', async () => {
    stubMatchMedia(false);
    const { container } = render(Field);
    await tick();
    const el = fieldEl(container);
    expect(el.getAttribute('data-field-state')).toBe('running');

    setDocumentHidden(true);
    await tick();
    expect(el.getAttribute('data-field-state')).toBe('off');
    expect(el.style.opacity).toBe('0');
    expect(el.style.animation).toBe('none');

    setDocumentHidden(false);
    await tick();
    expect(el.getAttribute('data-field-state')).toBe('running');
    expect(el.style.opacity).toBe('1');
  });

  it('turns off on window blur and resumes on focus', async () => {
    stubMatchMedia(false);
    const { container } = render(Field);
    await tick();
    const el = fieldEl(container);
    expect(el.getAttribute('data-field-state')).toBe('running');

    window.dispatchEvent(new Event('blur'));
    await tick();
    expect(el.getAttribute('data-field-state')).toBe('off');
    expect(el.style.opacity).toBe('0');
    expect(el.style.animation).toBe('none');

    window.dispatchEvent(new Event('focus'));
    await tick();
    expect(el.getAttribute('data-field-state')).toBe('running');
    expect(el.style.opacity).toBe('1');
  });

  it('turns off while obstructed (sheet / drawer / dialog open) and back when closed', async () => {
    stubMatchMedia(false);
    const { container, rerender } = render(Field, { props: { obstructed: false } });
    await tick();
    const el = fieldEl(container);
    expect(el.getAttribute('data-field-state')).toBe('running');

    await rerender({ obstructed: true });
    await tick();
    expect(el.getAttribute('data-field-state')).toBe('off');
    expect(el.style.opacity).toBe('0');
    expect(el.style.animation).toBe('none');

    await rerender({ obstructed: false });
    await tick();
    expect(el.getAttribute('data-field-state')).toBe('running');
    expect(el.style.opacity).toBe('1');
  });

  it('is off when active=false and comes back when re-activated', async () => {
    stubMatchMedia(false);
    const { container, rerender } = render(Field, { props: { active: false } });
    await tick();
    const el = fieldEl(container);
    expect(el.getAttribute('data-field-state')).toBe('off');
    expect(el.style.opacity).toBe('0');
    expect(el.style.animation).toBe('none');

    await rerender({ active: true });
    await tick();
    expect(el.getAttribute('data-field-state')).toBe('running');
  });

  it('stops when unmounted (navigating away) and removes every listener', async () => {
    const media = stubMatchMedia(false);
    const removeDoc = vi.spyOn(document, 'removeEventListener');
    const removeWin = vi.spyOn(window, 'removeEventListener');
    const { container, unmount } = render(Field);
    await tick();
    expect(fieldEl(container).getAttribute('data-field-state')).toBe('running');
    expect(media.listenerCount()).toBe(1);

    unmount();

    expect(container.querySelector('.field')).toBeNull();
    expect(media.listenerCount()).toBe(0);
    expect(removeDoc).toHaveBeenCalledWith('visibilitychange', expect.any(Function));
    expect(removeWin).toHaveBeenCalledWith('blur', expect.any(Function));
    expect(removeWin).toHaveBeenCalledWith('focus', expect.any(Function));
    expect(() => {
      document.dispatchEvent(new Event('visibilitychange'));
      window.dispatchEvent(new Event('blur'));
      window.dispatchEvent(new Event('focus'));
    }).not.toThrow();
  });

  it('turns off when the host battery signal reports discharging below 30%', async () => {
    stubMatchMedia(false);
    const battery = stubBattery({ charging: false, level: 0.2 });
    const { container } = render(Field);
    await tick();
    await settle();

    const el = fieldEl(container);
    expect(el.getAttribute('data-field-state')).toBe('off');
    expect(el.style.opacity).toBe('0');
    expect(el.style.animation).toBe('none');

    battery.signal.charging = true;
    battery.emit('chargingchange');
    await tick();
    expect(el.getAttribute('data-field-state')).toBe('running');
    expect(el.style.opacity).toBe('1');

    battery.signal.charging = false;
    battery.signal.level = 0.1;
    battery.emit('levelchange');
    await tick();
    expect(el.getAttribute('data-field-state')).toBe('off');
  });

  it('records the battery input as omitted and stays running without getBattery', async () => {
    stubMatchMedia(false);
    expect('getBattery' in navigator).toBe(false);
    const { container } = render(Field);
    await tick();
    await settle();
    expect(fieldEl(container).getAttribute('data-field-state')).toBe('running');
  });

  it('removes battery listeners on unmount (navigating away)', async () => {
    stubMatchMedia(false);
    const battery = stubBattery({ charging: false, level: 0.2 });
    const { container, unmount } = render(Field);
    await tick();
    await settle();
    expect(fieldEl(container).getAttribute('data-field-state')).toBe('off');
    expect(battery.listenerCount('chargingchange')).toBe(1);
    expect(battery.listenerCount('levelchange')).toBe(1);

    unmount();
    expect(battery.listenerCount('chargingchange')).toBe(0);
    expect(battery.listenerCount('levelchange')).toBe(0);
  });
});

describe('Field motion contract (source)', () => {
  it('is one static 1200px radial gradient at 5% accent, behind content', () => {
    expect(fieldSource).toContain('radial-gradient');
    expect(fieldSource).toContain('color-mix(in srgb, var(--g-accent) 5%, transparent)');
    expect(fieldSource).toContain('inline-size: 1200px');
    expect(fieldSource).toContain('block-size: 1200px');
    expect(fieldSource).toContain('pointer-events: none');
    expect(fieldSource).toContain('z-index: -1');
    // will-change is applied reactively only while the drift loop runs.
    expect(fieldSource).toContain("style:will-change={running ? 'transform, opacity' : 'auto'}");
    expect(fieldSource).not.toContain('will-change: transform, opacity;');
  });

  it('drifts on a 40x24px ellipse over 32s, linear, looping, transform only', () => {
    expect(fieldSource).toContain('@keyframes field-drift');
    expect(fieldSource).toContain('32s linear infinite');
    expect(fieldSource).toContain('translate3d(-40px, 0, 0)');
    expect(fieldSource).toContain('translate3d(0, -24px, 0)');
    expect(fieldSource).toContain('translate3d(40px, 0, 0)');
    expect(fieldSource).toContain('translate3d(0, 24px, 0)');

    const keyframes = fieldSource.slice(fieldSource.indexOf('@keyframes field-drift'));
    const body = keyframes.slice(keyframes.indexOf('{') + 1);
    const props = [...body.matchAll(/([a-z-]+)\s*:/g)].map((match) => match[1]);
    expect(props.length).toBeGreaterThan(0);
    expect(new Set(props)).toEqual(new Set(['transform']));
    expect(body.match(/translate3d\(/g)).toHaveLength(5);
    expect(keyframes).not.toMatch(/blur\(|filter|background/);
  });
});
