import { describe, it, expect, vi } from 'vitest';
import { PassThrough, Writable } from 'node:stream';
import type { JSONRPCMessage } from '@modelcontextprotocol/server';
import { DrainingStdioTransport } from '../../../src/transport/stdio.js';

/**
 * The transport the stdio entry point uses. The e2e test in
 * test/e2e/introspection.e2e.test.ts drives the real binary through a closed pipe; these
 * pin the two halves that make that work, each on its own: the SDK transport no longer
 * sees stdin's EOF, and `drain` waits for exactly the requests read and not yet settled.
 */

async function started() {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const transport = new DrainingStdioTransport(stdin, stdout);
  const received: JSONRPCMessage[] = [];
  transport.onmessage = (m) => { received.push(m); };
  const onclose = vi.fn();
  transport.onclose = onclose;
  await transport.start();
  const write = async (m: object) => {
    stdin.write(`${JSON.stringify(m)}\n`);
    await new Promise((r) => setImmediate(r));
  };
  return { stdin, stdout, transport, received, onclose, write };
}

const request = (id: number) => ({ jsonrpc: '2.0', id, method: 'tools/list', params: {} });
const result = (id: number) => ({ jsonrpc: '2.0', id, result: {} }) as JSONRPCMessage;

/** Whether `p` has settled after the pending microtasks and one macrotask turn. */
async function settled(p: Promise<unknown>): Promise<boolean> {
  let done = false;
  void p.then(() => { done = true; });
  await new Promise((r) => setImmediate(r));
  return done;
}

describe('DrainingStdioTransport', () => {
  it('stays open when stdin ends', async () => {
    const { stdin, onclose } = await started();
    stdin.end();
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));
    // The SDK transport would have closed here and dropped any request in flight.
    expect(onclose).not.toHaveBeenCalled();
  });

  it('still delivers what it reads, the requests counted as pending', async () => {
    const { transport, received, write } = await started();
    await write(request(1));
    await write({ jsonrpc: '2.0', method: 'notifications/initialized' });
    expect(received).toHaveLength(2);
    expect(transport.pendingCount).toBe(1);
  });

  it('drains at once with nothing pending', async () => {
    const { transport } = await started();
    expect(await settled(transport.drain(60_000))).toBe(true);
  });

  it('drains once every request read has been answered, and not before', async () => {
    const { transport, write } = await started();
    await write(request(1));
    await write(request(2));
    const drained = transport.drain(60_000);

    await transport.send(result(1));
    expect(await settled(drained)).toBe(false);

    await transport.send({ jsonrpc: '2.0', id: 2, error: { code: -32603, message: 'x' } } as JSONRPCMessage);
    expect(await settled(drained)).toBe(true);
    expect(transport.pendingCount).toBe(0);
  });

  it('does not count its own notifications or requests as answers', async () => {
    const { transport, write } = await started();
    await write(request(1));
    const drained = transport.drain(60_000);
    await transport.send({ jsonrpc: '2.0', method: 'notifications/progress', params: { progressToken: 1, progress: 1 } } as JSONRPCMessage);
    // A server-to-client request that happens to reuse the id is not a response to it.
    await transport.send({ jsonrpc: '2.0', id: 1, method: 'elicitation/create', params: {} } as JSONRPCMessage);
    expect(await settled(drained)).toBe(false);
    expect(transport.pendingCount).toBe(1);
  });

  it('counts a cancelled request as settled, since it is not answered', async () => {
    const { transport, write } = await started();
    await write(request(7));
    const drained = transport.drain(60_000);
    await write({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 7 } });
    expect(await settled(drained)).toBe(true);
  });

  it('gives up after the timeout when a request is never answered', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const { transport, write } = await started();
      await write(request(1));
      const drained = transport.drain(5000);
      await vi.advanceTimersByTimeAsync(4999);
      expect(await settled(drained)).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      expect(await settled(drained)).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it('resolves drain only once the reply has left, even under backpressure', async () => {
    // Drain is the last step before process.exit, so resolving it while the reply still
    // sits in the stdout buffer would lose that reply. A slow stdout makes write() return
    // false and the send wait for 'drain'; only then may the request count as answered.
    const stdin = new PassThrough();
    const flushed: string[] = [];
    const stdout = new Writable({
      highWaterMark: 1,
      write(chunk, _enc, cb) { setTimeout(() => { flushed.push(chunk.toString()); cb(); }, 20); },
    });
    const transport = new DrainingStdioTransport(stdin, stdout);
    transport.onmessage = () => {};
    await transport.start();
    stdin.write(`${JSON.stringify(request(3))}\n`);
    await new Promise((r) => setImmediate(r));

    const drained = transport.drain(60_000).then(() => flushed.join(''));
    void transport.send(result(3));
    expect(JSON.parse((await drained).trim()).id).toBe(3);
  });
});
