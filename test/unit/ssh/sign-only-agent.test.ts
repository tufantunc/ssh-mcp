import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { createServer, type Server, type Socket } from 'node:net';
import type { Duplex } from 'node:stream';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import ssh2 from 'ssh2';
import { SignOnlyAgent } from '../../../src/ssh/sign-only-agent.js';
import { AGENT, agentMessage, fakeAgent, type FakeAgent } from '../../helpers/fake-agent.js';

let local: FakeAgent;
let agent: SignOnlyAgent;
const opened: Duplex[] = [];

beforeEach(async () => {
  local = await fakeAgent();
  agent = new SignOnlyAgent(local.socketPath);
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
    await expect(open()).rejects.toThrow('Agent forwarding is closed');
    expect(host.types()).toEqual([]);
  });

  it('refuses a conversation revoked while the local agent was being reached', async () => {
    const pending = open();
    agent.revoke();
    await expect(pending).rejects.toThrow('Agent forwarding is closed');
    await vi.waitFor(() => expect(local.openSockets()).toBe(0));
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

  it('reports an agent that is not there instead of throwing', async () => {
    await expect(open(new SignOnlyAgent(`${local.socketPath}-missing`))).rejects.toThrow();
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

  /** An agent that answers every request with these raw bytes, or hangs up on `null`. */
  async function answering(reply: Buffer | null): Promise<Duplex> {
    const path = process.platform === 'win32'
      ? `\\\\.\\pipe\\ssh-mcp-agent-${randomUUID()}` : join(tmpdir(), `b-${randomUUID().slice(0, 13)}.sock`);
    server = createServer((socket) => {
      sockets.push(socket);
      socket.on('error', () => {});
      socket.on('data', () => { if (reply) socket.write(reply); else socket.destroy(); });
    });
    await new Promise<void>((r) => server!.listen(path, () => r()));
    return open(new SignOnlyAgent(path));
  }

  it.each([
    ['sends more than the one reply', Buffer.concat([agentMessage(AGENT.IDENTITIES_ANSWER), agentMessage(AGENT.FAILURE)])],
    ['sends a reply with no length', Buffer.alloc(4)],
    ['hangs up', null],
  ])('ends the conversation when it %s', async (_what, reply) => {
    const stream = await answering(reply);
    const host = reading(stream);
    stream.write(agentMessage(AGENT.IDENTITIES));
    await vi.waitFor(() => expect(host.ended()).toBe(true));
    expect(host.types()).toEqual([]);
  });
});
