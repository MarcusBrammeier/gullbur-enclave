import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';
import { goto } from '$app/navigation';
import { __resetPageState, __setPageState } from '$app/state';

import ErrorPage from './+error.svelte';
import { clearToasts, currentToast } from '$lib/toasts.svelte';

const gotoMock = vi.mocked(goto);

let writeText: ReturnType<typeof vi.fn>;
let originalClipboard: PropertyDescriptor | undefined;

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 8; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  __resetPageState();
  clearToasts();
  gotoMock.mockClear();
  writeText = vi.fn().mockResolvedValue(undefined);
  originalClipboard = Object.getOwnPropertyDescriptor(window.navigator, 'clipboard');
  Object.defineProperty(window.navigator, 'clipboard', {
    value: { writeText },
    configurable: true,
  });
});

afterEach(() => {
  cleanup();
  __resetPageState();
  clearToasts();
  if (originalClipboard) {
    Object.defineProperty(window.navigator, 'clipboard', originalClipboard);
  } else {
    Reflect.deleteProperty(window.navigator, 'clipboard');
  }
});

describe('+error.svelte', () => {
  it('renders a friendly 404 with recovery CTA', async () => {
    __setPageState({ status: 404, error: null, url: '/missing' });
    const { getByTestId, getByRole } = render(ErrorPage);

    expect(getByTestId('error-status').textContent).toBe('404');
    expect(getByTestId('error-title').textContent).toBe('Page not found');
    expect(getByTestId('error-message').textContent).toContain('does not exist');

    await fireEvent.click(getByRole('button', { name: 'Back to Home' }));
    await flush();
    expect(gotoMock).toHaveBeenCalledWith('/');
  });

  it('renders the runtime error message for a 500 and copies diagnostics', async () => {
    __setPageState({
      status: 500,
      error: { message: 'Route module exploded' },
      url: '/send',
    });
    const { getByTestId, getByRole } = render(ErrorPage);

    expect(getByTestId('error-status').textContent).toBe('500');
    expect(getByTestId('error-title').textContent).toBe('Something went wrong');
    expect(getByTestId('error-message').textContent).toBe('Route module exploded');

    await fireEvent.click(getByRole('button', { name: 'Copy diagnostics' }));
    await flush();

    expect(writeText).toHaveBeenCalledTimes(1);
    const report = JSON.parse(writeText.mock.calls[0][0] as string) as {
      status: number;
      message: string;
      path: string;
    };
    expect(report.status).toBe(500);
    expect(report.message).toBe('Route module exploded');
    expect(report.path).toBe('/send');
    expect(currentToast()?.message).toBe('Diagnostics copied to clipboard');
  });

  it('shows an error toast when copying diagnostics fails', async () => {
    __setPageState({ status: 500, error: { message: 'boom' }, url: '/' });
    writeText.mockRejectedValueOnce(new Error('denied'));
    const { getByRole } = render(ErrorPage);

    await fireEvent.click(getByRole('button', { name: 'Copy diagnostics' }));
    await flush();

    expect(currentToast()?.level).toBe('error');
    expect(currentToast()?.message).toContain('Could not copy diagnostics');
  });
});
