import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { createServer, type Server, type Socket } from 'node:net';
import { Duplex } from 'node:stream';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import ssh2 from 'ssh2';
import { SignOnlyAgent } from '../../../src/ssh/sign-only-agent.js';
import { AGENT, agentMessage, fakeAgent, type FakeAgent } from '../../helpers/fake-agent.js';

let local: FakeAgent;
let agent: SignOnlyAgent;
const opened: Duplex[] = [];

/** As it is while a command runs. */
const serving = (path: string) => {
  const made = new SignOnlyAgent(path);
  made.serve();
  return made;
};

beforeEach(async () => {
  local = await fakeAgent();
  agent = serving(local.socketPath);
});
afterEach(async () => {
  for (const s of opened.splice(0)) s.destroy();
  await local.close();
});

/** The stream ssh2 pipes to the host's end of one agent conversation. */
const open = (from: SignOnlyAgent = agent) => new Promise<Duplex>((resolve, reject) => {
  from.agent.getStream!((err, stream) => {
    if (err || !stream) return reject(err ?? new Error('no stream'));
    opened.push(stream);
    resolve(stream);
  });
});

/** Everything the host reads, and the types of the whole messages in it. */
function reading(stream: Duplex) {
  let bytes = Buffer.alloc(0);
  let ended = false;
  stream.on('data', (c: Buffer) => { bytes = Buffer.concat([bytes, c]); });
  stream.on('end', () => { ended = true; });
  const types = () => {
    const out: number[] = [];
    for (let at = 0; at + 4 < bytes.length; at += 4 + bytes.readUInt32BE(at)) out.push(bytes[at + 4]!);
    return out;
  };
  return { types, ended: () => ended };
}

const str = (b: Buffer) => { const n = Buffer.alloc(4); n.writeUInt32BE(b.length); return Buffer.concat([n, b]); };
const signRequest = () => agentMessage(AGENT.SIGN,
  Buffer.concat([str(local.key.getPublicSSH()), str(Buffer.from('to sign')), Buffer.alloc(4)]));

describe('SignOnlyAgent', () => {
  it('lets the host list keys and ask for a signature', async () => {
    const stream = await open();
    const host = reading(stream);
    stream.write(agentMessage(AGENT.IDENTITIES));
    stream.write(signRequest());
    await vi.waitFor(() => expect(host.types()).toEqual([AGENT.IDENTITIES_ANSWER, AGENT.SIGN_RESPONSE]));
  });

  it.each([
    ['remove all keys', AGENT.REMOVE_ALL], ['add a key', AGENT.ADD], ['lock', AGENT.LOCK], ['an extension', AGENT.EXTENSION],
  ])('answers "%s" with a failure and never passes it on', async (_what, type) => {
    const stream = await open();
    const host = reading(stream);
    stream.write(agentMessage(type, Buffer.from('body')));
    stream.write(agentMessage(AGENT.IDENTITIES));
    await vi.waitFor(() => expect(host.types()).toEqual([AGENT.FAILURE, AGENT.IDENTITIES_ANSWER]));
    expect(local.requests).toEqual([AGENT.IDENTITIES]);
  });

  it('reads a message that arrives one byte at a time, and several that arrive at once', async () => {
    const stream = await open();
    const host = reading(stream);
    for (const byte of agentMessage(AGENT.REMOVE_ALL)) stream.write(Buffer.from([byte]));
    stream.write(Buffer.concat([agentMessage(AGENT.IDENTITIES), agentMessage(AGENT.REMOVE_ALL), agentMessage(AGENT.IDENTITIES)]));
    await vi.waitFor(() => expect(host.types()).toEqual([
      AGENT.FAILURE, AGENT.IDENTITIES_ANSWER, AGENT.FAILURE, AGENT.IDENTITIES_ANSWER,
    ]));
    expect(local.requests).toEqual([AGENT.IDENTITIES, AGENT.IDENTITIES]);
  });

  it('does not let a refusal overtake the signature asked for before it', async () => {
    const release = local.holdSignatures();
    const stream = await open();
    const host = reading(stream);
    stream.write(Buffer.concat([signRequest(), agentMessage(AGENT.REMOVE_ALL)]));
    await vi.waitFor(() => expect(local.requests).toEqual([AGENT.SIGN]));
    await new Promise((r) => setTimeout(r, 30));
    expect(host.types()).toEqual([]);
    release();
    await vi.waitFor(() => expect(host.types()).toEqual([AGENT.SIGN_RESPONSE, AGENT.FAILURE]));
  });

  it.each([['zero', 0], ['over the ceiling', 256 * 1024 + 1]])('ends the conversation on a length of %s', async (_n, length) => {
    const stream = await open();
    const host = reading(stream);
    const header = Buffer.alloc(5);
    header.writeUInt32BE(length);
    stream.write(header);
    await vi.waitFor(() => expect(host.ended()).toBe(true));
    await vi.waitFor(() => expect(local.openSockets()).toBe(0));
    expect(local.requests).toEqual([]);
    // What the host still sends is dropped, and is not an error either.
    stream.write(agentMessage(AGENT.IDENTITIES));
    await new Promise((r) => setTimeout(r, 20));
    expect(local.requests).toEqual([]);
  });

  it('stops at once when revoked, also for a signature that is still waiting', async () => {
    const release = local.holdSignatures();
    const stream = await open();
    const host = reading(stream);
    stream.write(signRequest());
    await vi.waitFor(() => expect(local.requests).toEqual([AGENT.SIGN]));
    agent.revoke();
    await vi.waitFor(() => expect(host.ended()).toBe(true));
    await vi.waitFor(() => expect(local.openSockets()).toBe(0));
    // A host that keeps writing is not left holding a write that never completes.
    await new Promise<void>((r) => stream.write(agentMessage(AGENT.IDENTITIES), () => r()));
    release();
    await expect(open()).rejects.toThrow('The agent is not forwarded now');
    expect(host.types()).toEqual([]);
  });

  it('refuses a conversation revoked while the local agent was being reached', async () => {
    const pending = open();
    agent.revoke();
    await expect(pending).rejects.toThrow('The agent is not forwarded now');
    await vi.waitFor(() => expect(local.openSockets()).toBe(0));
  });

  it('answers nobody before a command, and nobody after it', async () => {
    const idle = new SignOnlyAgent(local.socketPath);
    await expect(open(idle)).rejects.toThrow('The agent is not forwarded now');
    const stop = idle.serve();
    const host = reading(await open(idle));
    stop();
    await vi.waitFor(() => expect(host.ended()).toBe(true));
    await vi.waitFor(() => expect(local.openSockets()).toBe(0));
    await expect(open(idle)).rejects.toThrow('The agent is not forwarded now');
  });

  it('does not carry a conversation asked for under one command into the next', async () => {
    const idle = new SignOnlyAgent(local.socketPath);
    const stop = idle.serve();
    const pending = open(idle);
    stop();
    idle.serve();
    await expect(pending).rejects.toThrow('The agent is not forwarded now');
    await open(idle);
  });

  it('is not stopped under the next command by the end of the one before', async () => {
    const idle = new SignOnlyAgent(local.socketPath);
    const stop = idle.serve();
    stop();
    idle.serve();
    stop();
    await open(idle);
  });

  it('serves nothing any more once revoked', async () => {
    agent.revoke();
    agent.serve();
    await expect(open()).rejects.toThrow('The agent is not forwarded now');
  });

  it('is an agent to ssh2, and logs in through the real one', async () => {
    const { agent: given } = agent;
    expect(given).toBeInstanceOf(ssh2.BaseAgent);
    agent.revoke(); // login does not go through the filtered stream
    const keys = await new Promise<unknown[]>((resolve, reject) =>
      given.getIdentities((err, found) => (err ? reject(err) : resolve(found ?? []))));
    expect(keys).toHaveLength(1);
    const signature = await new Promise<Buffer>((resolve, reject) =>
      given.sign(local.key, Buffer.from('login'), {}, (err, sig) => (err ? reject(err) : resolve(sig!))));
    expect(local.key.verify(Buffer.from('login'), signature)).toBe(true);
  });

  it('closes the local socket when the host closes its end', async () => {
    const stream = await open();
    reading(stream);
    stream.end();
    await vi.waitFor(() => expect(local.openSockets()).toBe(0));
  });

  it.each([
    ['refused', AGENT.REMOVE_ALL], ['answered', AGENT.IDENTITIES],
  ])('ends the conversation of a host that sends %s requests and never reads', async (_what, type) => {
    const stream = await open();
    const batch = Buffer.concat(Array.from({ length: 1_000 }, () => agentMessage(type)));
    let most = 0;
    // The write always completes: ssh2 does not hold a host to its window, so a write kept
    // waiting would only move the growth into ssh2's buffer.
    for (let i = 0; i < 200 && !stream.readableEnded; i++) {
      await new Promise<void>((r) => stream.write(batch, () => r()));
      most = Math.max(most, stream.readableLength);
      if (type === AGENT.IDENTITIES) await new Promise((r) => setTimeout(r, 1));
    }
    expect(most).toBeLessThan(400 * 1024);
    await vi.waitFor(() => expect(local.openSockets()).toBe(0));
  });

  it('ends the conversation of a host that queues requests behind a waiting signature', async () => {
    const release = local.holdSignatures();
    const stream = await open();
    const host = reading(stream);
    stream.write(signRequest());
    for (let i = 0; i < 10; i++) stream.write(Buffer.alloc(32 * 1024, 1));
    await vi.waitFor(() => expect(host.ended()).toBe(true));
    await vi.waitFor(() => expect(local.openSockets()).toBe(0));
    release();
  });

  it('holds a bounded number of conversations at a time', async () => {
    const all = await Promise.all(Array.from({ length: 32 }, () => open()));
    await expect(open()).rejects.toThrow('Too many agent conversations');
    reading(all[0]!);
    all[0]!.end();
    await vi.waitFor(() => open());
  });

  it('counts the ones still being opened, when a host asks for many at once', async () => {
    const asked = await Promise.allSettled(Array.from({ length: 40 }, () => open()));
    expect(asked.filter((a) => a.status === 'fulfilled')).toHaveLength(32);
  });

  it.each([
    // What a host that closes its channel at once leaves behind: nothing reads the end.
    ['when it ends, even if the host never reads that', (stream: Duplex) => { stream.end(); }],
    ['when it is torn down', (stream: Duplex) => { stream.destroy(); }],
  ])('counts a conversation as over %s', async (_when, end) => {
    for (let i = 0; i < 40; i++) {
      const stream = await open();
      end(stream);
      await vi.waitFor(() => expect(local.openSockets()).toBe(0));
    }
  });

  /** ssh2's end of a conversation whose host reads nothing: no write on it ever completes. */
  const unreadChannel = (stream: Duplex) => {
    const channel = new Duplex({ read() {}, write() {}, writableHighWaterMark: 2 * 1024 * 1024 });
    // As ssh2's: it asks the host to close, and is closed when the host has.
    const destroy = vi.fn(() => channel);
    Object.assign(channel, { destroy });
    channel.pipe(stream).pipe(channel);
    return { channel, destroy, hostCloses: () => channel.emit('close') };
  };
  const flood = async (channel: Duplex) => {
    // One batch at a time, as packets arrive: the replies move on into the channel in between.
    for (let i = 0; i < 20; i++) {
      channel.push(Buffer.concat(Array.from({ length: 1_000 }, () => agentMessage(AGENT.EXTENSION))));
      await new Promise((r) => setImmediate(r));
    }
  };

  it('closes the channel of a host that does not read, and holds little for it', async () => {
    const stream = await open();
    const { channel, destroy } = unreadChannel(stream);
    await flood(channel);
    expect(destroy).toHaveBeenCalledOnce();
    expect(channel.writableLength + stream.readableLength).toBeLessThan(32 * 1024);
  });

  it('counts such a conversation until the host has closed the channel, also under the next command', async () => {
    const all = [];
    for (let i = 0; i < 32; i++) {
      all.push(unreadChannel(await open()));
      await flood(all[i]!.channel);
    }
    await expect(open()).rejects.toThrow('Too many agent conversations');
    agent.serve()();
    agent.serve();
    await expect(open()).rejects.toThrow('Too many agent conversations');
    all[0]!.hostCloses();
    await open();
  });

  it('ends the conversation of a host that has read everything without cutting it off', async () => {
    const stream = await open();
    const got: Buffer[] = [];
    const channel = new Duplex({ read() {}, write(c, _e, done) { got.push(c); done(); }, autoDestroy: false });
    const destroy = vi.spyOn(channel, 'destroy');
    channel.pipe(stream).pipe(channel);
    channel.push(signRequest());
    await vi.waitFor(() => expect(got).toHaveLength(1));
    channel.push(null);
    await vi.waitFor(() => expect(channel.writableFinished).toBe(true));
    expect(destroy).not.toHaveBeenCalled();
  });

  it('counts a conversation the local agent refused as over', async () => {
    const missing = serving(`${local.socketPath}-missing`);
    for (let i = 0; i < 33; i++) await expect(open(missing)).rejects.not.toThrow('Too many');
  });

  it("keeps a message to Pageant within its helper's buffer, header included", async () => {
    const real = ssh2.createAgent;
    const create = vi.spyOn(ssh2, 'createAgent').mockImplementation(() => real(local.socketPath));
    const pageant = serving('pageant');
    create.mockRestore();
    const fits = await open(pageant);
    fits.write(agentMessage(AGENT.SIGN, Buffer.alloc(8192 - 5)));
    await vi.waitFor(() => expect(local.requests).toEqual([AGENT.SIGN]));

    const over = await open(pageant);
    const host = reading(over);
    over.write(agentMessage(AGENT.SIGN, Buffer.alloc(8192 - 4)));
    await vi.waitFor(() => expect(host.ended()).toBe(true));
    expect(local.requests).toEqual([AGENT.SIGN]);
  });

  it('reports an agent that is not there instead of throwing', async () => {
    await expect(open(serving(`${local.socketPath}-missing`))).rejects.toThrow();
  });
});

describe('SignOnlyAgent with a local agent that misbehaves', () => {
  let server: Server | undefined;
  const sockets: Socket[] = [];
  afterEach(async () => {
    for (const s of sockets.splice(0)) s.destroy();
    await new Promise<void>((r) => (server ? server.close(() => r()) : r()));
    server = undefined;
  });

  /** An agent that answers every request with these raw bytes, one write each, or hangs up on `null`. */
  async function answering(reply: Buffer[] | null, { unasked = false } = {}): Promise<Duplex> {
    const path = process.platform === 'win32'
      ? `\\\\.\\pipe\\ssh-mcp-agent-${randomUUID()}` : join(tmpdir(), `b-${randomUUID().slice(0, 13)}.sock`);
    server = createServer((socket) => {
      sockets.push(socket);
      socket.on('error', () => {});
      const answer = async () => {
        for (const part of reply ?? []) { socket.write(part); await new Promise((r) => setTimeout(r, 10)); }
      };
      if (unasked) void answer();
      socket.on('data', () => { if (reply) void answer(); else socket.destroy(); });
    });
    await new Promise<void>((r) => server!.listen(path, () => r()));
    return open(serving(path));
  }

  it.each([
    ['sends more than the one reply', [Buffer.concat([agentMessage(AGENT.IDENTITIES_ANSWER), agentMessage(AGENT.FAILURE)])]],
    ['sends a reply with no length', [Buffer.alloc(4)]],
    ['hangs up', null],
  ])('ends the conversation when it %s', async (_what, reply) => {
    const stream = await answering(reply);
    const host = reading(stream);
    stream.write(agentMessage(AGENT.IDENTITIES));
    await vi.waitFor(() => expect(host.ended()).toBe(true));
    expect(host.types()).toEqual([]);
  });

  it('puts a reply that arrives in pieces together', async () => {
    const reply = agentMessage(AGENT.IDENTITIES_ANSWER, Buffer.alloc(20));
    const stream = await answering([reply.subarray(0, 3), reply.subarray(3, 9), reply.subarray(9)]);
    const host = reading(stream);
    stream.write(agentMessage(AGENT.IDENTITIES));
    await vi.waitFor(() => expect(host.types()).toEqual([AGENT.IDENTITIES_ANSWER]));
    expect(host.ended()).toBe(false);
  });

  it('does not pass on a reply nobody asked for', async () => {
    const stream = await answering([agentMessage(AGENT.IDENTITIES_ANSWER)], { unasked: true });
    const host = reading(stream);
    await vi.waitFor(() => expect(host.ended()).toBe(true));
    expect(host.types()).toEqual([]);
  });
});
