import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { ClientChannel } from 'ssh2';
import { EventEmitter } from 'events';
import { signalChannel, terminateChannel, waitForChannelClose } from '../../../src/ssh/channel-signal.js';
import { fakeSsh2Channel } from '../../helpers/fake-channel.js';
import { createRequire } from 'module';

/**
 * A real ssh2 exec channel, closed the way ssh2 closes every channel when the connection
 * dies under it: `_chanMgr.cleanup` calls `onCHANNEL_CLOSE` with `dead` set. `client` is
 * the `_client` the channel holds, beyond the `_chanMgr` that close needs.
 */
function channelClosedByDeadConnection(client: Record<string, unknown> = {}) {
  const require = createRequire(import.meta.url);
  const { Channel } = require('ssh2/lib/Channel.js');
  const { onCHANNEL_CLOSE } = require('ssh2/lib/utils.js');
  const owner = { _chanMgr: { remove: () => {} }, ...client };
  const channel = new Channel(owner, {
    type: 'session',
    incoming: { id: 3, window: 0, packetSize: 0, state: 'open' },
    outgoing: { id: 7, window: 0, packetSize: 0, state: 'open' },
  });
  channel.on('error', () => {});
  onCHANNEL_CLOSE(owner, 3, channel, undefined, true);
  return channel;
}

/**
 * #146: every signal ssh-mcp sent to stop a timed-out command was a silent no-op,
 * so the command ran to completion on the host while the caller was told it had
 * timed out.
 *
 * The fake channel (test/helpers/fake-channel.ts) mirrors ssh2 1.17's
 * `Channel.signal()` *including its silence*, so there is one observation point here,
 * `wire`, and it means "this actually left the client".
 */

describe('signalChannel', () => {
  it('uses ssh2\'s own method while it will still send', () => {
    const { channel, wire } = fakeSsh2Channel();
    const spy = vi.spyOn(channel, 'signal');
    expect(signalChannel(channel, 'INT')).toBe(true);
    expect(spy).toHaveBeenCalledWith('INT');
    expect(wire).toEqual([{ id: 7, name: 'INT' }]);
  });

  // The defect itself. This is the state exec() puts every channel into, one line
  // after dispatching the command.
  it('still reaches the wire after stdin has been closed', () => {
    const { channel, wire } = fakeSsh2Channel({}, { stdinClosed: true });
    expect(signalChannel(channel, 'TERM')).toBe(true);
    expect(wire).toEqual([{ id: 7, name: 'TERM' }]);
  });

  it('does not call ssh2\'s method when calling it would send nothing', () => {
    // Not cosmetic: a call that silently does nothing, reported as success, is the
    // bug. If the public method is unusable we must know it and route around it.
    const { channel } = fakeSsh2Channel({}, { stdinClosed: true });
    const spy = vi.spyOn(channel, 'signal');
    signalChannel(channel, 'TERM');
    expect(spy).not.toHaveBeenCalled();
  });

  it.each(['closing', 'closed'])('sends nothing on a %s channel', (state) => {
    const { channel, wire } = fakeSsh2Channel({ writable: false, outgoing: { id: 7, state } });
    expect(signalChannel(channel, 'KILL')).toBe(false);
    expect(wire).toEqual([]);
  });

  // ssh2 sets `incoming.state = 'closed'` on every close, but leaves `outgoing.state`
  // where it was when the connection dies under the channel (`_chanMgr.cleanup`). Both
  // states are read, so a stale `'open'` cannot pass for a live channel.
  it('sends nothing on a channel ssh2 has closed on its side', () => {
    const { channel, wire } = fakeSsh2Channel({ incoming: { state: 'closed' } });
    expect(signalChannel(channel, 'KILL')).toBe(false);
    expect(wire).toEqual([]);
  });

  it('sends nothing on a real ssh2 channel closed by a dead connection', () => {
    const wire: string[] = [];
    // A transport that would still take a packet, so only the channel's own state can refuse.
    const channel = channelClosedByDeadConnection({
      _protocol: { signal: (_id: number, name: string) => { wire.push(name); } },
      _sock: { writable: true, _readableState: { ended: false } },
    });
    expect(signalChannel(channel as ClientChannel, 'KILL')).toBe(false);
    expect(wire).toEqual([]);
  });

  it('sends nothing on a channel with no type', () => {
    // Fails closed. Every channel ssh2 builds has a type, so one without is a shape this
    // module does not know; after EOF the old `type !== undefined` allowance let it reach
    // the protocol fallback and report delivery.
    const { channel, wire } = fakeSsh2Channel({ type: undefined }, { stdinClosed: true });
    expect(signalChannel(channel, 'INT')).toBe(false);
    expect(wire).toEqual([]);
  });

  it('sends nothing on a channel that is not a session', () => {
    // ssh2 gates on this too: a forwarded-tcpip channel has no process to signal.
    const { channel, wire } = fakeSsh2Channel({ type: 'direct-tcpip' });
    expect(signalChannel(channel, 'INT')).toBe(false);
    expect(wire).toEqual([]);
  });

  it('still asks ssh2 on a shape it does not recognise, and reports failure anyway', () => {
    // The last rung: ssh2 will not send through its public gate and there is no protocol
    // object to route around it with. Asking costs nothing and is insurance against a
    // future ssh2 whose gate is wider than our copy — so this fake's `signal` sends
    // after EOF, as that version would — but nothing here can confirm the request left,
    // so the answer is still "could not signal".
    const asked: string[] = [];
    const { channel } = fakeSsh2Channel(
      { signal: (name: string) => { asked.push(name); } },
      { stdinClosed: true, protocol: 'absent' },
    );
    expect(signalChannel(channel, 'TERM')).toBe(false);
    expect(asked).toEqual(['TERM']);
  });

  it('reports failure rather than throwing when the internals are not there', () => {
    // The cost of routing around ssh2's public API: a future version may not
    // expose this shape. Then the answer has to be "could not signal", not a crash
    // and not a false success.
    const { channel } = fakeSsh2Channel({}, { stdinClosed: true, client: false });
    expect(signalChannel(channel, 'INT')).toBe(false);
  });

  it('reports failure when the protocol call throws', () => {
    // After EOF, so the fallback runs. A version of this test that left the channel
    // writable-and-open ran the *public* path instead, and the fallback's catch — the only
    // line in this module that depends on ssh2 internals — had no coverage while a test
    // claimed otherwise. The spy below is what keeps that from happening again.
    const { channel, wire } = fakeSsh2Channel({}, { stdinClosed: true, protocol: 'throws' });
    const spy = vi.spyOn(channel, 'signal');
    expect(signalChannel(channel, 'INT')).toBe(false);
    expect(spy, 'the fallback branch must be the one under test here').not.toHaveBeenCalled();
    expect(wire).toEqual([]);
  });

  it('reports failure when the socket will no longer carry a packet', () => {
    // ssh2 hands packets to `onWrite`, which is `if (isWritable(sock)) sock.write(data)`
    // (lib/client.js:303) — an unwritable socket drops the packet with no error and no
    // return value. Measured against 1.17.0: immediately after `client.end()`,
    // `sock.writable` is false while `outgoing.state` is still `'eof'`, so every guard
    // below passed and `signalChannel` reported delivery of a packet ssh2 threw away.
    // Reachable via `SSHConnection.close()` or the idle reaper closing a connection
    // under a running command.
    const { channel, wire } = fakeSsh2Channel({}, { stdinClosed: true, sock: { writable: false, ended: true } });
    expect(signalChannel(channel, 'TERM')).toBe(false);
    expect(wire, 'nothing may be claimed as sent through a dead socket').toEqual([]);
  });

  it('refuses a half-open socket ssh2 would not write to', () => {
    // The ProxyJump shape, and the case the first version of this guard missed: the peer
    // closed its side, so `writable` is still true while ssh2's `isWritable` — which also
    // requires `_readableState.ended === false` — is false. Measured: a socket with
    // allowHalfOpen sits in that state indefinitely, and ssh2's transport for a `via`
    // profile is a forwarded channel, which defaults to allowHalfOpen.
    const { channel, wire } = fakeSsh2Channel({}, { stdinClosed: true, sock: { writable: true, ended: true } });
    expect(signalChannel(channel, 'TERM')).toBe(false);
    expect(wire).toEqual([]);
  });

  it('refuses when the transport cannot be read at all', () => {
    // Fail closed, matching every other unknown-shape branch in the module.
    const { channel, wire } = fakeSsh2Channel({}, { stdinClosed: true, sock: null });
    expect(signalChannel(channel, 'TERM')).toBe(false);
    expect(wire).toEqual([]);
  });

  it('sends through a socket that is still writable', () => {
    // The other half, so the guard cannot be satisfied by refusing everything.
    const { channel, wire } = fakeSsh2Channel({}, { stdinClosed: true, sock: { writable: true, ended: false } });
    expect(signalChannel(channel, 'TERM')).toBe(true);
    expect(wire).toEqual([{ id: 7, name: 'TERM' }]);
  });

  it('reports failure when ssh2\'s own method throws', () => {
    const { channel } = fakeSsh2Channel({ signal: () => { throw new Error('server mode'); } });
    expect(signalChannel(channel, 'INT')).toBe(false);
  });
});

describe('terminateChannel', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('escalates INT, TERM, KILL and then drops the channel', () => {
    const { channel, wire } = fakeSsh2Channel({}, { stdinClosed: true });
    terminateChannel(channel);
    expect(wire.map((w) => w.name)).toEqual(['INT']);
    vi.advanceTimersByTime(1000);
    expect(wire.map((w) => w.name)).toEqual(['INT', 'TERM']);
    vi.advanceTimersByTime(1000);
    expect(wire.map((w) => w.name)).toEqual(['INT', 'TERM', 'KILL']);
    expect(channel.close).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1000);
    expect(channel.close).toHaveBeenCalledTimes(1);
  });

  it('reports whether the first signal left the client', () => {
    expect(terminateChannel(fakeSsh2Channel({}, { stdinClosed: true }).channel)).toBe(true);
    expect(terminateChannel(fakeSsh2Channel({}, { stdinClosed: true, client: false }).channel)).toBe(false);
  });

  it('stops escalating once the channel closes', () => {
    // KILL costs the command its chance to clean up, so it is only for a process
    // that ignored the gentler two. Sending it after the process is already gone
    // also races a channel id that ssh2 may have reused.
    const { channel, wire } = fakeSsh2Channel({}, { stdinClosed: true });
    terminateChannel(channel);
    channel.emit('close');
    vi.advanceTimersByTime(5000);
    expect(wire.map((w) => w.name)).toEqual(['INT']);
    expect(channel.close).not.toHaveBeenCalled();
  });

  it('does not hold the process open while it waits', () => {
    // The ladder outlives the promise it settled by up to three seconds. Left
    // referenced, that is three seconds added to every `--version`-style exit and
    // to every vitest file that timed a command out.
    vi.useRealTimers();
    const handles: Array<{ hasRef?: () => boolean }> = [];
    const real = globalThis.setTimeout;
    const spy = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: never, ms: never) => {
      const h = real(fn, ms);
      handles.push(h as unknown as { hasRef?: () => boolean });
      return h;
    }) as never);
    try {
      terminateChannel(fakeSsh2Channel({}, { stdinClosed: true }).channel);
    } finally {
      spy.mockRestore();
    }
    expect(handles.length).toBeGreaterThan(0);
    expect(handles.every((h) => h.hasRef?.() === false)).toBe(true);
    handles.forEach((h) => clearTimeout(h as never));
  });
});

describe('waitForChannelClose', () => {
  /** A channel that only ever does what the test makes it do. */
  function bare() {
    const ch = new EventEmitter() as unknown as ClientChannel & { incoming: { state: string } };
    (ch as unknown as { incoming: { state: string } }).incoming = { state: 'open' };
    return ch;
  }

  it('resolves false when the budget expires with the channel still open', async () => {
    // The bounded half of the bound. Every other call in the suite resolves through the
    // `'close'` event, so this arm — the only producer of `false`, and the evidence that a
    // command survived INT, TERM *and* KILL — had no test at all.
    expect(await waitForChannelClose(bare(), 20)).toBe(false);
  });

  it('resolves true when the channel closes inside the budget', async () => {
    const ch = bare();
    setTimeout(() => ch.emit('close'), 5);
    expect(await waitForChannelClose(ch, 500)).toBe(true);
  });

  it('settles once when the channel closes after the budget', async () => {
    // A late `'close'` must not settle a promise the timeout already settled, and must not
    // leave the listener attached to a channel that outlives the wait.
    const ch = bare();
    expect(await waitForChannelClose(ch, 20)).toBe(false);
    expect(ch.listenerCount('close'), 'the timed-out wait left its listener attached').toBe(0);
    ch.emit('close');
  });

  it('does not wait for a channel that has already closed', async () => {
    // ssh2 emits `'close'` exactly once and skips it for an already-closed channel, so a
    // listener attached afterwards never fires and the caller would burn the full budget.
    const ch = bare();
    (ch as unknown as { incoming: { state: string } }).incoming.state = 'closed';
    const started = Date.now();
    expect(await waitForChannelClose(ch, 5000)).toBe(true);
    expect(Date.now() - started, 'waited on a channel that was already gone').toBeLessThan(200);
  });
});

describe('the ssh2 internals this depends on', () => {
  /**
   * A tripwire, not a test of our code. `signalChannel` falls back to
   * `channel._client._protocol.signal(id, name)` because ssh2's public method
   * refuses to send after EOF (mscdex/ssh2#1510). If a future ssh2 renames or
   * removes that path, the failure should say so here rather than surface as a
   * mysterious integration test about a `sleep` that would not die.
   */
  it('still exposes Protocol.prototype.signal', async () => {
    // Loaded through createRequire: this is a deep path into ssh2 that its typings
    // do not describe, which is itself part of what makes the fallback a liability
    // worth a tripwire.
    const { createRequire } = await import('module');
    const Protocol = createRequire(import.meta.url)('ssh2/lib/protocol/Protocol.js');
    expect(typeof Protocol.prototype.signal).toBe('function');
  });

  it('still exposes the socket onTheWire reads', async () => {
    // `_sock` is as undocumented as `_protocol`, and if ssh2 renames it `onTheWire` would
    // fail closed on every signal — every stop would start warning instead of working.
    const { createRequire } = await import('module');
    const { Client } = createRequire(import.meta.url)('ssh2');
    expect(
      '_sock' in new Client(),
      'ssh2 renamed _sock: onTheWire in channel-signal.ts now refuses every signal',
    ).toBe(true);
  });

  it('still leaves a channel\'s outgoing state open when the connection dies under it', () => {
    // Why `signalChannel` reads `incoming.state` as well. If ssh2 starts closing the
    // outgoing side on this path too, the test above stops exercising the incoming check.
    const channel = channelClosedByDeadConnection();
    expect(channel.incoming.state).toBe('closed');
    expect(channel.outgoing.state, 'ssh2 now closes the outgoing side on a dead connection').toBe('open');
  });

  it('still refuses to signal a channel whose stdin is closed', async () => {
    // Behavioural, not textual. The previous version grepped Channel.js for
    // `this.writable` and `outgoing.state === 'open'` — and mscdex/ssh2#1510, the very
    // upgrade this tripwire exists to announce, relaxes the gate to
    // `(state === 'open' || state === 'eof')` while dropping the `writable` check. The
    // first substring disappears, the second survives, and a text probe could pass
    // straight through the change. Calling the real method cannot.
    const { createRequire } = await import('module');
    const { Channel } = createRequire(import.meta.url)('ssh2/lib/Channel.js');
    expect(
      typeof Channel.prototype.signal,
      'ssh2 moved Channel.prototype.signal: re-derive ssh2WillSend in channel-signal.ts',
    ).toBe('function');

    let sent = 0;
    const afterEnd = {
      server: false,
      type: 'session',
      writable: false,
      outgoing: { id: 7, state: 'eof' },
      _client: { _protocol: { signal: () => { sent++; } } },
    };
    Channel.prototype.signal.call(afterEnd, 'TERM');
    expect(
      sent,
      'ssh2 now signals after EOF: widen ssh2WillSend in channel-signal.ts and delete the _protocol fallback',
    ).toBe(0);

    // And the state the public path is still good for, so the tripwire cannot pass by
    // ssh2 having stopped signalling altogether.
    let sentWhileOpen = 0;
    Channel.prototype.signal.call(
      { ...afterEnd, writable: true, outgoing: { id: 7, state: 'open' },
        _client: { _protocol: { signal: () => { sentWhileOpen++; } } } },
      'TERM',
    );
    expect(sentWhileOpen, 'ssh2 stopped signalling even on an open channel').toBe(1);
  });
});
