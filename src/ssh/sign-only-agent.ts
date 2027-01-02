import { Duplex } from 'node:stream';
// Through the default import, so that a test can replace `createAgent` on it.
import ssh2 from 'ssh2';
import type { BaseAgent, GetStreamCallback } from 'ssh2';

/** The two requests a forwarded agent answers (draft-ietf-sshm-ssh-agent, section 6.1). */
const ALLOWED_REQUESTS = new Set([
  11, // SSH_AGENTC_REQUEST_IDENTITIES
  13, // SSH_AGENTC_SIGN_REQUEST
]);

/** A whole SSH_AGENT_FAILURE message: length 1, type 5. */
const FAILURE = Buffer.from([0, 0, 0, 1, 5]);

const HEADER_BYTES = 4;

/** OpenSSH's own ceiling on an agent message (AGENT_MAX_LEN), and its header. */
const MAX_MESSAGE_BYTES = HEADER_BYTES + 256 * 1024;

/**
 * Pageant's, header included. ssh2 reaches it through a helper that copies the message into
 * a mapping of this size without checking that it fits (ssh2 1.17.0, util/pagent.c).
 */
const PAGEANT_MAX_MESSAGE_BYTES = 8192;

/**
 * How many bytes of replies may wait for the host to read them, here and in ssh2's channel,
 * before the next one ends the conversation. A client reads a reply before it sends the next
 * request, so only one that never reads gets here. Small, because the shortest reply is 5
 * bytes and each one waits as an object of its own.
 */
const MAX_UNREAD_BYTES = 16 * 1024;

/** How many conversations a host may hold at once. */
const MAX_CONVERSATIONS = 32;

/** The first whole message in `buf`, `null` while it is incomplete, or `'invalid'`. */
function firstMessage(buf: Buffer, maxBytes = MAX_MESSAGE_BYTES): Buffer | null | 'invalid' {
  if (buf.length < HEADER_BYTES) return null;
  const end = HEADER_BYTES + buf.readUInt32BE(0);
  if (end === HEADER_BYTES || end > maxBytes) return 'invalid';
  return buf.length < end ? null : buf.subarray(0, end);
}

/**
 * The host's end of one agent conversation. It writes requests and reads replies; `agent`
 * is the local agent's socket.
 *
 * One request is outstanding at a time. The protocol has no request ids, so replies must
 * keep the order of the requests, and a refusal produced here must not overtake the reply
 * to a signature that is waiting for a touch.
 *
 * What the host can make this hold is limited both ways, and going over ends the
 * conversation. Holding its writes back instead would not limit it: ssh2 does not enforce
 * the window it grants, so a host that ignores it would fill ssh2's buffer.
 */
class FilteredAgentStream extends Duplex {
  private requests: Buffer = Buffer.alloc(0);
  private replies: Buffer = Buffer.alloc(0);
  private awaitingReply = false;
  private ended = false;
  /** ssh2's channel to the host: it pipes the requests in here and the replies back. */
  private channel: Duplex | undefined;

  constructor(
    private readonly agent: Duplex,
    private readonly maxRequestBytes: number,
    private readonly onEnd: (stream: FilteredAgentStream) => void,
  ) {
    super();
    this.on('pipe', (source) => { this.channel = source as Duplex; });
    agent.on('data', (chunk: Buffer) => this.onAgentData(chunk));
    // Any end of the local agent ends the conversation, never as an 'error' event: ssh2
    // only pipes this stream, and an 'error' nobody listens for would end the process.
    agent.on('error', () => this.finish());
    agent.on('end', () => this.finish());
    agent.on('close', () => this.finish());
  }

  override _write(chunk: Buffer, _encoding: BufferEncoding, done: () => void): void {
    if (!this.ended) {
      this.requests = Buffer.concat([this.requests, chunk]);
      this.pump();
      if (this.requests.length > MAX_MESSAGE_BYTES) this.finish();
    }
    done();
  }

  override _read(): void { /* replies are pushed as they arrive, one per request */ }

  override _final(done: () => void): void {
    this.agent.end();
    done();
  }

  override _destroy(_error: Error | null, done: (error?: Error | null) => void): void {
    this.ended = true;
    this.agent.destroy();
    this.onEnd(this);
    done(null);
  }

  /** End the conversation: the host sees the agent close, and the local socket goes away. */
  finish(): void {
    if (this.ended) return;
    this.ended = true;
    this.requests = Buffer.alloc(0);
    this.agent.destroy();
    const { channel, unread } = this;
    this.push(null);
    if (!channel || unread === 0) return this.onEnd(this);
    // The host does not read, so it never gets to that end: close the channel, or what waits
    // in it stays as long as the connection. Until the host has closed it too, it counts.
    channel.once('close', () => this.onEnd(this));
    channel.destroy();
  }

  private get unread(): number {
    return this.readableLength + (this.channel?.writableLength ?? 0);
  }

  private reply(message: Buffer): void {
    if (this.unread > MAX_UNREAD_BYTES) return this.finish();
    this.push(message);
  }

  private pump(): void {
    while (!this.awaitingReply && !this.ended) {
      const message = firstMessage(this.requests, this.maxRequestBytes);
      if (message === 'invalid') return this.finish();
      if (message === null) return;
      this.requests = this.requests.subarray(message.length);
      if (ALLOWED_REQUESTS.has(message[HEADER_BYTES]!)) {
        this.awaitingReply = true;
        this.agent.write(message);
      } else {
        this.reply(FAILURE);
      }
    }
  }

  private onAgentData(chunk: Buffer): void {
    if (this.ended) return;
    this.replies = Buffer.concat([this.replies, chunk]);
    const message = firstMessage(this.replies);
    if (message === null) return;
    // More than the one reply asked for, or a length no agent sends: not a conversation to continue.
    if (message === 'invalid' || !this.awaitingReply || message.length !== this.replies.length) {
      return this.finish();
    }
    this.replies = Buffer.alloc(0);
    this.awaitingReply = false;
    this.reply(message);
    this.pump();
  }
}

/**
 * The local SSH agent as a host may use it: it lists keys and asks for signatures, and
 * every other request is answered with a failure.
 *
 * A forwarded agent is otherwise the whole agent. Measured against OpenSSH 10.3: `ssh-add
 * -D` on the host removed every key from the agent on this machine.
 *
 * It answers only between `serve()` and the end of what that was called for. The connection
 * may stay open longer, and OpenSSH keeps the agent's socket on the host for as long.
 */
export class SignOnlyAgent {
  /** What ssh2 is given. Logging in uses the real agent; what the host opens is filtered. */
  readonly agent: BaseAgent;
  private readonly streams = new Set<FilteredAgentStream>();
  /** Conversations whose local socket is still being opened. */
  private opening = 0;
  private readonly maxRequestBytes: number;
  private revoked = false;
  /** The command being served, if there is one. */
  private serving: symbol | null = null;

  constructor(socketPath: string) {
    const inner = ssh2.createAgent(socketPath);
    // The name ssh2 knows Pageant by.
    this.maxRequestBytes = socketPath === 'pageant' ? PAGEANT_MAX_MESSAGE_BYTES : MAX_MESSAGE_BYTES;
    // Derived from the real agent rather than from BaseAgent: ssh2 checks `instanceof`, and
    // this keeps it true. The methods run on `inner`, whose own calls to getStream (it signs
    // through one) must not come back through the filter.
    this.agent = Object.create(inner, {
      getIdentities: { value: inner.getIdentities.bind(inner) },
      sign: { value: inner.sign.bind(inner) },
      getStream: { value: (cb: GetStreamCallback) => this.open(inner, cb) },
    }) as BaseAgent;
  }

  /** ssh2 calls this for each connection to the agent that the host opens. */
  private open(inner: BaseAgent, cb: GetStreamCallback): void {
    const refuse = () => cb(new Error('The agent is not forwarded now'));
    const asked = this.serving;
    if (!asked || !inner.getStream) return refuse();
    if (this.streams.size + this.opening >= MAX_CONVERSATIONS) return cb(new Error('Too many agent conversations'));
    this.opening++;
    inner.getStream((err, socket) => {
      this.opening--;
      if (err || !socket) return cb(err ?? new Error('Failed to connect to agent'));
      // The command it was asked for ended while the local agent was being reached.
      if (this.serving !== asked) {
        socket.destroy();
        return refuse();
      }
      // Not on the stream's 'close', which never comes if the host does not read the end.
      const stream = new FilteredAgentStream(socket, this.maxRequestBytes, (ended) => this.streams.delete(ended));
      this.streams.add(stream);
      cb(null, stream);
    });
  }

  /** Answer the host for the length of one command: until the returned function is called. */
  serve(): () => void {
    if (this.revoked) return () => {};
    const command = Symbol('command');
    this.serving = command;
    return () => { if (this.serving === command) this.stop(); };
  }

  /** Stop answering the host for good. */
  revoke(): void {
    this.revoked = true;
    this.stop();
  }

  /** End every conversation, including one whose signature is still waiting for a touch. */
  private stop(): void {
    this.serving = null;
    for (const stream of this.streams) stream.finish();
  }
}
