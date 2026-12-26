import { Duplex } from 'node:stream';
// Through the default import: ssh2 is CommonJS and `createAgent` is not a named ESM export (see sftp.ts).
import ssh2 from 'ssh2';
import type { BaseAgent, GetStreamCallback } from 'ssh2';

/** The two requests a forwarded agent answers (draft-ietf-sshm-ssh-agent, section 6.1). */
const ALLOWED_REQUESTS = new Set([
  11, // SSH_AGENTC_REQUEST_IDENTITIES
  13, // SSH_AGENTC_SIGN_REQUEST
]);

/** A whole SSH_AGENT_FAILURE message: length 1, type 5. */
const FAILURE = Buffer.from([0, 0, 0, 1, 5]);

/** OpenSSH's own ceiling on an agent message (AGENT_MAX_LEN). */
const MAX_MESSAGE_BYTES = 256 * 1024;

const HEADER_BYTES = 4;

/** The first whole message in `buf`, `null` while it is incomplete, or `'invalid'`. */
function firstMessage(buf: Buffer): Buffer | null | 'invalid' {
  if (buf.length < HEADER_BYTES) return null;
  const length = buf.readUInt32BE(0);
  if (length === 0 || length > MAX_MESSAGE_BYTES) return 'invalid';
  const end = HEADER_BYTES + length;
  return buf.length < end ? null : buf.subarray(0, end);
}

/**
 * The host's end of one agent conversation. It writes requests and reads replies; `agent`
 * is the local agent's socket.
 *
 * One request is outstanding at a time. The protocol has no request ids, so replies must
 * keep the order of the requests, and a refusal produced here must not overtake the reply
 * to a signature that is waiting for a touch.
 */
class FilteredAgentStream extends Duplex {
  private requests: Buffer = Buffer.alloc(0);
  private replies: Buffer = Buffer.alloc(0);
  private awaitingReply = false;
  /** The write callback held back while a request is outstanding, so the host cannot queue more. */
  private writeDone: (() => void) | null = null;
  private ended = false;

  constructor(private readonly agent: Duplex) {
    super();
    agent.on('data', (chunk: Buffer) => this.onAgentData(chunk));
    // Any end of the local agent ends the conversation, never as an 'error' event: ssh2
    // only pipes this stream, and an 'error' nobody listens for would end the process.
    agent.on('error', () => this.finish());
    agent.on('end', () => this.finish());
    agent.on('close', () => this.finish());
  }

  override _write(chunk: Buffer, _encoding: BufferEncoding, done: () => void): void {
    if (this.ended) return done();
    this.requests = Buffer.concat([this.requests, chunk]);
    this.writeDone = done;
    this.pump();
  }

  override _read(): void { /* replies are pushed as they arrive, one per request */ }

  override _final(done: () => void): void {
    this.agent.end();
    done();
  }

  override _destroy(_error: Error | null, done: (error?: Error | null) => void): void {
    this.ended = true;
    this.agent.destroy();
    done(null);
  }

  /** End the conversation: the host sees the agent close, and the local socket goes away. */
  finish(): void {
    if (this.ended) return;
    this.ended = true;
    this.agent.destroy();
    this.push(null);
    this.releaseWrite();
  }

  private releaseWrite(): void {
    const done = this.writeDone;
    this.writeDone = null;
    done?.();
  }

  private pump(): void {
    while (!this.awaitingReply && !this.ended) {
      const message = firstMessage(this.requests);
      if (message === 'invalid') return this.finish();
      if (message === null) break;
      this.requests = this.requests.subarray(message.length);
      if (ALLOWED_REQUESTS.has(message[HEADER_BYTES]!)) {
        this.awaitingReply = true;
        this.agent.write(message);
      } else {
        this.push(FAILURE);
      }
    }
    if (!this.awaitingReply) this.releaseWrite();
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
    this.push(message);
    this.pump();
  }
}

/**
 * The local SSH agent as a host may use it: it lists keys and asks for signatures, and
 * every other request is answered with a failure.
 *
 * A forwarded agent is otherwise the whole agent. Measured against OpenSSH 10.3: `ssh-add
 * -D` on the host removed every key from the agent on this machine.
 */
export class SignOnlyAgent {
  /** What ssh2 is given. Logging in uses the real agent; what the host opens is filtered. */
  readonly agent: BaseAgent;
  private readonly streams = new Set<FilteredAgentStream>();
  private revoked = false;

  constructor(socketPath: string) {
    const inner = ssh2.createAgent(socketPath);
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
    const refuse = () => cb(new Error('Agent forwarding is closed'));
    if (this.revoked || !inner.getStream) return refuse();
    inner.getStream((err, socket) => {
      if (err || !socket) return cb(err ?? new Error('Failed to connect to agent'));
      // Revoked while the local agent was being reached.
      if (this.revoked) {
        socket.destroy();
        return refuse();
      }
      const stream = new FilteredAgentStream(socket);
      this.streams.add(stream);
      stream.once('close', () => this.streams.delete(stream));
      cb(null, stream);
    });
  }

  /** Stop answering the host, including a signature that is still waiting for a touch. */
  revoke(): void {
    this.revoked = true;
    for (const stream of this.streams) stream.finish();
    this.streams.clear();
  }
}
