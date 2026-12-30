import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, cleanup, act } from '@testing-library/svelte';
import { tick } from 'svelte';

const { invokeMock, failureFlag } = vi.hoisted(() => ({
  invokeMock: vi.fn(),
  failureFlag: { failImport: false },
}));

vi.mock('@tauri-apps/api/core', () => ({
  get invoke() {
    if (failureFlag.failImport) {
      throw new Error('tauri runtime is not available');
    }
    return invokeMock;
  },
}));

import AgentAccess from './AgentAccess.svelte';

const DEMO_NOTE = 'Not available in this demo build.';
const HINT = 'Run gullbur-mcp with GULLBUR_AGENT_MCP=1 --capability-file <path>.';
const PATH = '/run/user/1000/agent-capability.token';

type TauriWindow = { __TAURI_INTERNALS__?: unknown; __TAURI__?: unknown };

async function flush(): Promise<void> {
  await act(async () => {
    for (let i = 0; i < 12; i += 1) {
      await Promise.resolve();
      await tick();
    }
  });
}

beforeEach(() => {
  invokeMock.mockReset();
  failureFlag.failImport = false;
  (window as TauriWindow).__TAURI_INTERNALS__ = {};
});

afterEach(() => {
  cleanup();
  failureFlag.failImport = false;
  delete (window as TauriWindow).__TAURI_INTERNALS__;
  delete (window as TauriWindow).__TAURI__;
});

describe('AgentAccess card — grant and revoke', () => {
  it('grants on click: invokes grant_agent_capability and renders the returned path', async () => {
    invokeMock.mockResolvedValue({ path: PATH });
    const { getByRole, getByTestId, queryByTestId } = render(AgentAccess);
    await flush();

    const grant = getByRole('button', { name: 'Grant agent access' });
    expect(grant).not.toBeDisabled();
    await fireEvent.click(grant);
    await flush();

    expect(invokeMock).toHaveBeenCalledWith('grant_agent_capability');
    expect(getByTestId('agent-capability-path').textContent).toBe(PATH);
    expect(getByTestId('agent-hint').textContent).toBe(HINT);
    expect(queryByTestId('agent-error')).toBeNull();
  });

  it('revokes on click: invokes revoke_agent_capability and returns to idle', async () => {
    invokeMock.mockImplementation(async (command: string) => {
      if (command === 'grant_agent_capability') return { path: PATH };
      if (command === 'revoke_agent_capability') return null;
      return null;
    });
    const { getByRole, getByTestId, queryByTestId } = render(AgentAccess);
    await flush();

    await fireEvent.click(getByRole('button', { name: 'Grant agent access' }));
    await flush();
    expect(getByTestId('agent-capability-path').textContent).toBe(PATH);

    await fireEvent.click(getByRole('button', { name: 'Revoke' }));
    await flush();

    expect(invokeMock).toHaveBeenCalledWith('revoke_agent_capability');
    expect(queryByTestId('agent-capability-path')).toBeNull();
    expect(queryByTestId('agent-granted')).toBeNull();
    expect(getByRole('button', { name: 'Grant agent access' })).toBeInTheDocument();
  });

  it('shows invoke failures inline in an alert and stays idle', async () => {
    invokeMock.mockRejectedValue(new Error('Unlock the wallet first'));
    const { getByRole, getByTestId, queryByTestId } = render(AgentAccess);
    await flush();

    await fireEvent.click(getByRole('button', { name: 'Grant agent access' }));
    await flush();

    const alert = getByTestId('agent-error');
    expect(alert.getAttribute('role')).toBe('alert');
    expect(alert.textContent).toContain('Unlock the wallet first');
    expect(queryByTestId('agent-capability-path')).toBeNull();
    expect(getByRole('button', { name: 'Grant agent access' })).not.toBeDisabled();
  });

  it('disables the buttons while a call is in flight', async () => {
    let resolveGrant: (value: unknown) => void = () => {};
    invokeMock.mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveGrant = resolve;
        }),
    );
    const { getByRole, getByTestId } = render(AgentAccess);
    await flush();

    const grant = getByRole('button', { name: 'Grant agent access' });
    await fireEvent.click(grant);
    await flush();
    expect(grant).toBeDisabled();

    resolveGrant({ path: PATH });
    await flush();
    expect(getByTestId('agent-capability-path').textContent).toBe(PATH);
  });
});

describe('AgentAccess card — unavailable runtime', () => {
  it('shows the demo note and disables actions when no Tauri runtime exists', async () => {
    delete (window as TauriWindow).__TAURI_INTERNALS__;
    const { getByRole, getByTestId } = render(AgentAccess);
    await flush();

    expect(getByTestId('agent-unavailable').textContent).toBe(DEMO_NOTE);
    expect(getByRole('button', { name: 'Grant agent access' })).toBeDisabled();
  });

  it('falls back to the demo note without throwing when the Tauri module cannot be loaded', async () => {
    failureFlag.failImport = true;
    const { getByRole, getByTestId } = render(AgentAccess);
    await flush();

    expect(getByTestId('agent-unavailable').textContent).toBe(DEMO_NOTE);
    expect(getByRole('button', { name: 'Grant agent access' })).toBeDisabled();
    expect(invokeMock).not.toHaveBeenCalled();
  });
});
