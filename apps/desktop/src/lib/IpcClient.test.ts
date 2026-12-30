import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  IpcClient,
  IpcError,
  redactLogPayload,
  redactLogText,
  redactSecrets,
} from './IpcClient';

class FakeWorker {
  static instances: FakeWorker[] = [];
  onmessage: ((event: MessageEvent) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  posted: unknown[] = [];
  terminated = false;

  constructor() {
    FakeWorker.instances.push(this);
  }

  postMessage(message: unknown): void {
    this.posted.push(message);
  }

  terminate(): void {
    this.terminated = true;
  }

  emit(message: unknown): void {
    this.onmessage?.({ data: message } as MessageEvent);
  }
}

function lastWorker(): FakeWorker {
  const worker = FakeWorker.instances[FakeWorker.instances.length - 1];
  if (!worker) throw new Error('no worker spawned');
  return worker;
}

let consoleLog: ReturnType<typeof vi.fn>;

beforeEach(() => {
  FakeWorker.instances = [];
  consoleLog = vi.fn();
  (window as unknown as { __consoleLog?: unknown }).__consoleLog = consoleLog;
  vi.stubGlobal('Worker', FakeWorker as unknown as typeof Worker);
});

afterEach(() => {
  delete (window as unknown as { __consoleLog?: unknown }).__consoleLog;
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

async function connectedClient(
  options: { callTimeoutMs?: number } = {},
): Promise<{ client: IpcClient; worker: FakeWorker }> {
  const client = new IpcClient(options);
  const connecting = client.connect(19876, 'auth-token');
  const worker = lastWorker();
  expect(worker.posted[0]).toMatchObject({ type: 'connect', port: 19876, token: 'auth-token' });
  worker.emit({ type: 'key_ready' });
  await connecting;
  return { client, worker };
}

describe('IpcClient secret redaction', () => {
  it('redacts secret keys recursively from log payloads', () => {
    const redacted = redactSecrets({
      passphrase: 'hunter2',
      mnemonic: 'abandon abandon about',
      seed_hex: 'deadbeef',
      __capability: 'cap-123',
      capability: 'cap-456',
      private_key: 'priv',
      secret: 'shh',
      nested: { seed_phrase: 'words here', ok: 'visible' },
      list: [{ password: 'pw' }],
    }) as Record<string, unknown>;
    expect(redacted.passphrase).toBe('[REDACTED]');
    expect(redacted.mnemonic).toBe('[REDACTED]');
    expect(redacted.seed_hex).toBe('[REDACTED]');
    expect(redacted.__capability).toBe('[REDACTED]');
    expect(redacted.capability).toBe('[REDACTED]');
    expect(redacted.private_key).toBe('[REDACTED]');
    expect(redacted.secret).toBe('[REDACTED]');
    expect((redacted.nested as Record<string, unknown>).seed_phrase).toBe('[REDACTED]');
    expect((redacted.nested as Record<string, unknown>).ok).toBe('visible');
    expect((redacted.list as Record<string, unknown>[])[0].password).toBe('[REDACTED]');
  });

  it('redacts inline assignments in free-form text', () => {
    expect(redactLogText('passphrase: hunter2 capability=cap-123')).not.toContain('hunter2');
    expect(redactLogText('passphrase: hunter2 capability=cap-123')).not.toContain('cap-123');
    expect(redactLogPayload({ passphrase: 'hunter2' })).toBe('{"passphrase":"[REDACTED]"}');
  });

  it('never writes raw passphrases, mnemonics, seed_hex or capability tokens to __consoleLog', async () => {
    const { client, worker } = await connectedClient();

    const pending = client.call('vault.unlock', {
      passphrase: 'hunter2-passphrase',
      seed_phrase: 'abandon abandon abandon about',
      __capability: 'capability-secret-1',
    });
    expect(worker.posted.at(-1)).toMatchObject({ type: 'call', method: 'vault.unlock' });
    const id = (worker.posted.at(-1) as { id: number }).id;
    expect(client).toBeDefined();
    expect(JSON.stringify(consoleLog.mock.calls)).not.toContain('hunter2-passphrase');
    expect(JSON.stringify(consoleLog.mock.calls)).not.toContain('capability-secret-1');
    expect(JSON.stringify(consoleLog.mock.calls)).not.toContain('abandon abandon');

    worker.emit({
      type: 'response',
      id,
      result: {
        mnemonic: 'secret mnemonic words',
        seed_hex: 'deadbeefdeadbeef',
        capability: 'capability-secret-2',
      },
    });
    await pending;

    const logged = JSON.stringify(consoleLog.mock.calls);
    expect(logged).not.toContain('secret mnemonic words');
    expect(logged).not.toContain('deadbeefdeadbeef');
    expect(logged).not.toContain('capability-secret-2');
    expect(logged).toContain('[REDACTED]');
  });
});

describe('IpcClient pending calls on disconnect/reconnect', () => {
  it('rejects every pending call when the worker reports the socket closed', async () => {
    const { client, worker } = await connectedClient();
    const first = client.call('vault.status', {});
    const second = client.call('vault.get_balance', { address: '0x1' });
    expect(worker.posted.filter((m) => (m as { type: string }).type === 'call')).toHaveLength(2);

    worker.emit({ type: 'status', state: 'closed' });

    await expect(first).rejects.toThrow('Connection closed');
    await expect(second).rejects.toThrow('Connection closed');
    await expect(client.call('vault.status', {})).rejects.toThrow('Not connected to vault');
  });

  it('rejects pending calls on error status and reconnect', async () => {
    const { client, worker } = await connectedClient();
    const pending = client.call('vault.status', {});
    worker.emit({ type: 'status', state: 'error', error: 'socket failed' });
    await expect(pending).rejects.toThrow('socket failed');

    const connecting = client.connect(19876, 'auth-token');
    const nextWorker = lastWorker();
    expect(nextWorker).not.toBe(worker);
    expect(worker.terminated, 'reconnect must terminate the previous worker').toBe(true);
    nextWorker.emit({ type: 'key_ready' });
    await connecting;
    const after = client.call('vault.status', {});
    const callId = (nextWorker.posted.at(-1) as { id: number }).id;
    nextWorker.emit({ type: 'response', id: callId, result: { ok: true } });
    await expect(after).resolves.toEqual({ ok: true });
  });
});

describe('IpcClient response errors and call timeouts', () => {
  it('preserves JSON-RPC error code and data on the thrown error', async () => {
    const { client, worker } = await connectedClient();
    const pending = client.call('vault.something', {});
    const callId = (worker.posted.at(-1) as { id: number }).id;
    worker.emit({
      type: 'response',
      id: callId,
      error: {
        code: -32001,
        message: 'Mainnet is locked in beta',
        data: { beta_gate: 'mainnet_locked' },
      },
    });

    const err = await pending.then(
      () => {
        throw new Error('expected rejection');
      },
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(IpcError);
    expect((err as IpcError).message).toBe('Mainnet is locked in beta');
    expect((err as IpcError).code).toBe(-32001);
    expect((err as IpcError).data).toEqual({ beta_gate: 'mainnet_locked' });
  });

  it('rejects a call that never receives a response with a clear timeout', async () => {
    vi.useFakeTimers();
    try {
      const client = new IpcClient({ callTimeoutMs: 25 });
      const connecting = client.connect(19876, 'auth-token');
      const worker = lastWorker();
      worker.emit({ type: 'key_ready' });
      await connecting;

      const pending = client.call('vault.status', {});
      const assertion = expect(pending).rejects.toThrow(
        "IPC call 'vault.status' timed out after 25ms",
      );
      await vi.advanceTimersByTimeAsync(25);
      await assertion;
    } finally {
      vi.useRealTimers();
    }
  });
});
