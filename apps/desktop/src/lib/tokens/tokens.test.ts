import { describe, it, expect } from 'vitest';
import { space, duration, easing, weight, type, radius, token } from './index';

describe('tokens', () => {
  it('builds var() references', () => {
    expect(token('accent')).toBe('var(--g-accent)');
    expect(token('dur-fast')).toBe('var(--g-dur-fast)');
  });

  it('spacing scale is exactly the ratified set', () => {
    expect([...space]).toEqual([4, 8, 12, 16, 24, 32, 48]);
  });

  it('durations are 100 / 160 / 280', () => {
    expect(duration.fast).toBe(100);
    expect(duration.base).toBe(160);
    expect(duration.slow).toBe(280);
  });

  it('easings are the ratified curves (enter/exit aliases plus motion set)', () => {
    expect(easing.enter).toBe('cubic-bezier(0.2, 0, 0, 1)');
    expect(easing.exit).toBe('cubic-bezier(0.4, 0, 1, 1)');
    expect(easing.out).toBe('cubic-bezier(0.16, 1, 0.3, 1)');
    expect(easing.in).toBe('cubic-bezier(0.4, 0, 1, 1)');
    expect(easing.std).toBe('cubic-bezier(0.2, 0, 0, 1)');
    expect(easing.spring).toBe('cubic-bezier(0.34, 1.4, 0.64, 1)');
    expect(Object.keys(easing)).toHaveLength(6);
  });

  it('motion durations include instant, celebrate and pulse', () => {
    expect(duration.instant).toBe(60);
    expect(duration.celebrate).toBe(420);
    expect(duration.pulse).toBe(1200);
  });

  it('only 400 / 510 / 590 weights exist', () => {
    expect(Object.values(weight).sort()).toEqual([400, 510, 590]);
  });

  it('type scale is the ratified ladder', () => {
    expect(Object.values(type).map((t) => t.size)).toEqual([12, 13, 15, 20, 28, 40]);
  });

  it('radii are 4 / 6 / 8 / 12', () => {
    expect([...new Set(Object.values(radius))].sort((a, b) => a - b)).toEqual([4, 6, 8, 12]);
  });


});
