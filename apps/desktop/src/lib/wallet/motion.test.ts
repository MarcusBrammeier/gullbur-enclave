import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import { prefersReducedMotion, staggerDelayMs } from './motion';
import NumberTween from './NumberTween.svelte';

const originalMatchMedia = Object.getOwnPropertyDescriptor(window, 'matchMedia');

function stubMatchMedia(matches: boolean): void {
  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    writable: true,
    value: vi.fn(() => ({
      matches,
      media: '(prefers-reduced-motion: reduce)',
      addEventListener: () => {},
      removeEventListener: () => {},
    })),
  });
}

afterEach(() => {
  cleanup();
  document.documentElement.removeAttribute('data-motion');
  if (originalMatchMedia) Object.defineProperty(window, 'matchMedia', originalMatchMedia);
  else Reflect.deleteProperty(window, 'matchMedia');
});

describe('wallet motion helpers', () => {
  it('honours the OS reduced-motion preference', () => {
    stubMatchMedia(true);
    expect(prefersReducedMotion()).toBe(true);
    stubMatchMedia(false);
    expect(prefersReducedMotion()).toBe(false);
  });

  it('honours the explicit data-motion="reduced" preference', () => {
    stubMatchMedia(false);
    document.documentElement.setAttribute('data-motion', 'reduced');
    expect(prefersReducedMotion()).toBe(true);
  });

  it('caps list-stagger delays at eight items', () => {
    expect(staggerDelayMs(0)).toBe(0);
    expect(staggerDelayMs(1)).toBe(24);
    expect(staggerDelayMs(8)).toBe(192);
    expect(staggerDelayMs(20)).toBe(192);
    expect(staggerDelayMs(-3)).toBe(0);
  });
});

describe('NumberTween', () => {
  it('renders the initial value immediately without animating', () => {
    stubMatchMedia(false);
    const { container } = render(NumberTween, { props: { value: '12.452', suffix: 'ETH' } });
    expect(container.textContent).toContain('12.452');
    expect(container.textContent).toContain('ETH');
  });

  it('jumps straight to the new value when reduced motion is requested', async () => {
    stubMatchMedia(true);
    const { container, rerender } = render(NumberTween, { props: { value: '1.00' } });
    await rerender({ value: '2.50' });
    await act(async () => {
      await tick();
    });
    expect(container.textContent?.trim()).toBe('2.50');
  });

  it('tweens to the final value when motion is allowed', async () => {
    stubMatchMedia(false);
    const { container, rerender } = render(NumberTween, { props: { value: '1.00' } });
    await rerender({ value: '9.00' });
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 320));
      await tick();
    });
    expect(container.textContent?.trim()).toBe('9.00');
  });
});
