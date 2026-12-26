import { PassThrough, type Readable, type Writable } from 'node:stream';
import {
  isJSONRPCErrorResponse,
  isJSONRPCNotification,
  isJSONRPCRequest,
  isJSONRPCResultResponse,
  type JSONRPCMessage,
  type RequestId,
} from '@modelcontextprotocol/server';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';

/**
 * The stdio transport, with stdin EOF taken away from the SDK and given to us.
 *
 * The v2 `StdioServerTransport` closes itself when stdin ends, and its own doc comment
 * says what that costs: requests still in flight are aborted and never answered. A client
 * that pipes its requests in and closes the pipe (`printf … | ssh-mcp`, and the CI image
 * smoke test) therefore loses the reply to anything that was still running. The v1
 * transport never watched stdin for EOF; the process noticed it instead (`src/index.ts`)
 * and ran its cleanup, which is what answered those requests.
 *
 * So the transport reads from a stream that never ends: stdin is piped into it with
 * `end: false`, and EOF stays with `process.stdin`, where the entry point handles it by
 * calling {@link drain} and then its cleanup. `drain` is what makes the order
 * deterministic rather than a race between the last reply and `process.exit`.
 *
 * Pending is counted at the transport boundary, from the wire: an inbound request adds
 * its id, the response written for it removes it, and so does a client's
 * `notifications/cancelled` for it, since a cancelled request is not answered.
 */
export class DrainingStdioTransport extends StdioServerTransport {
  private readonly pending = new Set<RequestId>();
  private idleWaiters: Array<() => void> = [];

  constructor(stdin: Readable = process.stdin, stdout: Writable = process.stdout) {
    super(withoutEof(stdin), stdout);
  }

  /** Requests read from the wire that have not been answered or cancelled yet. */
  get pendingCount(): number {
    return this.pending.size;
  }

  override async start(): Promise<void> {
    // Protocol.connect() has set onmessage by now and calls start() right after,
    // so this wraps the handler it installed rather than racing it.
    const deliver = this.onmessage;
    this.onmessage = (message: JSONRPCMessage) => {
      if (isJSONRPCRequest(message)) {
        this.pending.add(message.id);
      } else if (isJSONRPCNotification(message) && message.method === 'notifications/cancelled') {
        const id = (message.params as { requestId?: RequestId } | undefined)?.requestId;
        if (id !== undefined) this.settle(id);
      }
      deliver?.(message);
    };
    return super.start();
  }

  override async send(message: JSONRPCMessage, ...rest: unknown[]): Promise<void> {
    try {
      // `rest` is the transport-send options Protocol passes; forwarded untouched.
      return await (super.send as (m: JSONRPCMessage, ...r: unknown[]) => Promise<void>)(message, ...rest);
    } finally {
      // After the write, so a drain that resolves on this has the reply on stdout.
      if (isJSONRPCResultResponse(message) || isJSONRPCErrorResponse(message)) {
        if (message.id !== undefined) this.settle(message.id);
      }
    }
  }

  /**
   * Resolves once every request read so far has been answered or cancelled, or after
   * `timeoutMs`, whichever is first. Never rejects: it is the step before cleanup, and
   * cleanup must run either way.
   */
  drain(timeoutMs: number): Promise<void> {
    if (this.pending.size === 0) return Promise.resolve();
    return new Promise((resolve) => {
      const timer = setTimeout(done, timeoutMs);
      timer.unref();
      function done() {
        clearTimeout(timer);
        resolve();
      }
      this.idleWaiters.push(done);
    });
  }

  private settle(id: RequestId): void {
    if (!this.pending.delete(id) || this.pending.size > 0) return;
    const waiters = this.idleWaiters;
    this.idleWaiters = [];
    for (const wake of waiters) wake();
  }
}

/** `stdin`'s data and errors, without its end: see {@link DrainingStdioTransport}. */
function withoutEof(stdin: Readable): Readable {
  const input = new PassThrough();
  stdin.pipe(input, { end: false });
  // Only while someone listens: an 'error' emitted with no listener throws, and the
  // transport removes its listener when it closes.
  stdin.on('error', (err) => { if (input.listenerCount('error') > 0) input.emit('error', err); });
  return input;
}
