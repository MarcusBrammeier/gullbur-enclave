/**
 * IPC Client — connects to the vault-core WebSocket server.
 *
 * SECURITY (C3-A, zero-trust key isolation): all cryptography — the per-session
 * AES-256-GCM key and the WASM encrypt/decrypt — lives inside an isolated
 * sandboxed Web Worker (`ipcWorker.ts`). The worker opens and owns the
 * WebSocket, receives the session key directly from the server, and encrypts/
 * decrypts every frame. This class NEVER holds the session key and never runs
 * encrypt/decrypt in main-window JS; it only relays serialized JSON-RPC
 * requests to the worker and surfaces the worker's decrypted responses.
 *
 * Public API (connect / call / disconnect / onAuthRequired) is unchanged so
 * callers (vault.svelte.ts, MockIpcClient) are unaffected.
 */

import type {
  WorkerInboundMessage,
  WorkerOutboundMessage,
} from './ipcWorker';

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  method: string;
  params: unknown;
  id: number;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
  id: number;
}

export interface WorkerResponseMsg {
  type: 'response';
  id: number;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

type Pending = {
  resolve: (v: unknown) => void;
  reject: (e: Error) => void;
  timer: ReturnType<typeof setTimeout> | null;
};

/** Error carrying the JSON-RPC `code` and `data` from the worker response. */
export class IpcError extends Error {
  code?: number;
  data?: unknown;

  constructor(message: string, code?: number, data?: unknown) {
    super(message);
    this.name = 'IpcError';
    if (code !== undefined) this.code = code;
    if (data !== undefined) this.data = data;
  }
}

/** Keys whose values must never reach the debug console. */
const SECRET_KEY_PATTERN =
  /(passphrase|passcode|password|mnemonic|seed|seed_hex|__capability|capability|private|secret)/i;

const SECRET_ASSIGNMENT_PATTERN =
  /("?(?:passphrase|passcode|password|mnemonic|seed_hex|seed_phrase|seed|__capability|capability|private|secret)"?\s*[:=]\s*)("(?:[^"\\]|\\.)*"|[^\s,&}\]]+)/gi;

/** Methods whose responses are secret-bearing even if the shape changes. */
const SECRET_RESPONSE_METHOD_PATTERN =
  /(export_seed|unlock|stage_mnemonic|generate_mnemonic|initialize|biometric|confirm_hardware)/i;

/** Mask secret values embedded in free-form text (error messages, snippets). */
export function redactLogText(text: string): string {
  if (!text) return text;
  return text.replace(SECRET_ASSIGNMENT_PATTERN, (_match, prefix: string) => `${prefix}"[REDACTED]"`);
}

/** Deep-redact secret keys from a payload before it is serialized for logs. */
export function redactSecrets(value: unknown, depth = 0): unknown {
  if (depth > 12) return '[TRUNCATED]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactLogText(value);
  if (typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => redactSecrets(item, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    out[key] = SECRET_KEY_PATTERN.test(key) ? '[REDACTED]' : redactSecrets(entry, depth + 1);
  }
  return out;
}

/** Serialize a payload for logging with secret keys redacted first. */
export function redactLogPayload(value: unknown): string {
  try {
    const redacted = redactSecrets(value);
    const text = JSON.stringify(redacted);
    return text === undefined ? 'undefined' : redactLogText(text);
  } catch {
    return '[unserializable]';
  }
}

export class IpcClient {
  private worker: Worker | null = null;
  private nextId = 1;
  private pending = new Map<number, Pending>();
  /** Callback for auth errors — called when -32002 is received */
  onAuthRequired?: () => void;
  private connectResolve: ((value: void) => void) | null = null;
  private connectReject: ((reason: Error) => void) | null = null;
  private connected = false;
  private connectTimer: ReturnType<typeof setTimeout> | null = null;
  /** Timeout (ms) for the WebSocket connection attempt */
  private static readonly CONNECT_TIMEOUT_MS = 5_000;
  /** Default per-call timeout (ms). Exceeds the 120 s approval window. */
  private static readonly DEFAULT_CALL_TIMEOUT_MS = 150_000;
  private readonly callTimeoutMs: number;

  constructor(options: { callTimeoutMs?: number } = {}) {
    const requested = options.callTimeoutMs;
    this.callTimeoutMs =
      typeof requested === 'number' && Number.isFinite(requested) && requested > 0
        ? requested
        : IpcClient.DEFAULT_CALL_TIMEOUT_MS;
  }

  /** Log an IPC event to the debug console, if available */
  private log(direction: 'send' | 'receive', method: string | undefined, payload: string, isError: boolean) {
    try {
      (window as any).__consoleLog?.({
        direction,
        method,
        payload: redactLogText(payload),
        isError,
      });
    } catch { /* console logging is best-effort */ }
  }

  /** Reject every in-flight call (socket closed, worker crashed, reconnect). */
  private rejectAllPending(message: string): void {
    const entries = [...this.pending.values()];
    this.pending.clear();
    for (const pending of entries) {
      if (pending.timer) clearTimeout(pending.timer);
      try {
        pending.reject(new Error(message));
      } catch { /* rejection handler is best-effort */ }
    }
  }

  /** Log a debug message with timestamp to both console and a debug entry */
  private dbg(msg: string) {
    const ts = new Date().toISOString().slice(11, 23);
    const line = `[${ts}] [IpcClient] ${msg}`;
    console.log(line);
    try {
      (window as any).__consoleLog?.({ direction: 'receive', method: `__debug__`, payload: msg, isError: false });
    } catch {}
  }

  private clearConnectTimer(): void {
    if (this.connectTimer) { clearTimeout(this.connectTimer); this.connectTimer = null; }
  }

  /** Reject the in-flight connect (worker boot failure, timeout, crash). */
  private failConnect(e: Error): void {
    this.clearConnectTimer();
    const rejectFn = this.connectReject;
    this.connectResolve = null;
    this.connectReject = null;
    this.worker?.terminate();
    this.worker = null;
    this.connected = false;
    this.rejectAllPending(e.message || 'Connection closed');
    rejectFn?.(e);
  }

  async connect(port?: number, authToken?: string): Promise<void> {
    if (typeof Worker === 'undefined') {
      // Fail closed: no Worker support means no isolated crypto.
      this.dbg('Worker is unavailable in this runtime — refusing to connect');
      throw new Error(
        'Encrypted IPC unavailable: worker isolation is not supported in this runtime. ' +
        'Refusing to connect over plaintext.'
      );
    }

    this.dbg(`connect() called, port=${port}`);
    // A reconnect replaces the previous session; terminate the old worker and
    // never leave old promises dangling.
    this.clearConnectTimer();
    const previousReject = this.connectReject;
    this.connectResolve = null;
    this.connectReject = null;
    if (previousReject) previousReject(new Error('Connection replaced by a new connect'));
    if (this.worker) {
      const previousWorker = this.worker;
      this.worker = null;
      previousWorker.terminate();
    }
    if (this.pending.size > 0) this.rejectAllPending('Connection closed');
    this.connected = false;

    // 1. Spawn the isolated worker and wire its message bus.
    //    The worker initializes WASM and opens the WebSocket.
    let worker: Worker;
    try {
      worker = new Worker(new URL('./ipcWorker.ts', import.meta.url), { type: 'module' });
    } catch (e) {
      this.dbg(`Worker spawn failed: ${e instanceof Error ? e.message : String(e)}`);
      throw new Error(
        'Encrypted IPC unavailable: failed to start isolated crypto worker. ' +
        'Refusing to connect over plaintext.'
      );
    }
    this.worker = worker;

    return new Promise((resolve, reject) => {
      this.connectResolve = resolve;
      this.connectReject = reject;

      const wsPort = port ?? 19876;

      // Force-reject if the worker doesn't report key exchange in time.
      this.connectTimer = setTimeout(() => {
        this.dbg('CONNECT TIMEOUT — no session_key received');
        this.failConnect(
          new Error(`WebSocket connect timed out after ${IpcClient.CONNECT_TIMEOUT_MS}ms`)
        );
      }, IpcClient.CONNECT_TIMEOUT_MS);

      worker.onmessage = (event: MessageEvent) => {
        const msg = event.data as WorkerOutboundMessage;
        switch (msg.type) {
          case 'key_ready':
            this.clearConnectTimer();
            const resolveFn = this.connectResolve;
            this.connectResolve = null;
            this.connectReject = null;
            this.connected = true;
            this.dbg('Worker received session key — connection established');
            resolveFn?.();
            break;
          case 'connect_failed':
            this.failConnect(new Error(msg.message));
            break;
          case 'status':
            if (msg.state === 'closed') {
              this.connected = false;
              this.rejectAllPending('Connection closed');
            } else if (msg.state === 'error') {
              this.connected = false;
              this.rejectAllPending(msg.error || 'Connection error');
            }
            break;
          case 'auth_required':
            try { this.onAuthRequired?.(); } catch { /* callback is best-effort */ }
            break;
          case 'response':
            this.handleResponse(msg);
            break;
        }
      };
      worker.onerror = (e) => {
        this.dbg(`Worker onerror: ${e.message}`);
        this.failConnect(new Error(`IPC crypto worker crashed: ${e.message}`));
      };

      const connectMsg: WorkerInboundMessage = { type: 'connect', port: wsPort, token: authToken ?? '' };
      this.sendToWorker(connectMsg);
      this.dbg(`Sent connect to worker for ws://127.0.0.1:${wsPort}`);
    });
  }

  private handleResponse(msg: WorkerResponseMsg): void {
    const pending = this.pending.get(msg.id);
    if (!pending) return;
    this.pending.delete(msg.id);
    if (pending.timer) {
      clearTimeout(pending.timer);
      pending.timer = null;
    }
    if (msg.error) {
      pending.reject(new IpcError(msg.error.message, msg.error.code, msg.error.data));
      return;
    }
    pending.resolve(msg.result);
  }

  async call(method: string, params: unknown = {}): Promise<unknown> {
    if (!this.connected || !this.worker) {
      this.log('receive', method, 'Not connected to vault', true);
      throw new Error("Not connected to vault");
    }

    const id = this.nextId++;

    return new Promise((resolve, reject) => {
      const origResolve = resolve;
      const origReject = reject;
      const timer = setTimeout(() => {
        const pending = this.pending.get(id);
        if (!pending) return;
        this.pending.delete(id);
        const timeoutError = new Error(
          `IPC call '${method}' timed out after ${this.callTimeoutMs}ms`,
        );
        pending.reject(timeoutError);
      }, this.callTimeoutMs);
      this.pending.set(id, {
        timer,
        resolve: (v: unknown) => {
          const payload = SECRET_RESPONSE_METHOD_PATTERN.test(method)
            ? '[REDACTED]'
            : redactLogPayload(v);
          this.log('receive', method, payload.slice(0, 120), false);
          origResolve(v);
        },
        reject: (e: Error) => {
          this.log('receive', method, redactLogText(e.message).slice(0, 120), true);
          origReject(e);
        },
      });

      // The worker owns encryption + the socket; we only relay the plaintext
      // JSON-RPC request. sessionKey never exists on this thread.
      const sendMsg: WorkerInboundMessage = { type: 'call', id, method, params };
      try {
        this.sendToWorker(sendMsg);
      } catch (e) {
        this.pending.delete(id);
        clearTimeout(timer);
        origReject(e instanceof Error ? e : new Error(String(e)));
        return;
      }
      this.log('send', method, redactLogPayload(params).slice(0, 120), false);
    });
  }

  disconnect(): void {
    this.sendToWorker({ type: 'disconnect' });
    this.worker?.terminate();
    this.worker = null;
    this.connected = false;
    this.clearConnectTimer();
    this.connectResolve = null;
    this.connectReject = null;
    this.rejectAllPending('Connection closed');
  }

  private sendToWorker(msg: WorkerInboundMessage): void {
    if (!this.worker) throw new Error("Not connected to vault");
    this.worker.postMessage(msg);
  }
}