import { randomUUID } from 'node:crypto';
import { createServer, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import ssh2, { type ParsedKey } from 'ssh2';
import { ed25519KeyPair } from './ed25519.js';

/** SSH agent message types, for reading `requests` and building raw ones. */
export const AGENT = { FAILURE: 5, IDENTITIES: 11, IDENTITIES_ANSWER: 12, SIGN: 13, SIGN_RESPONSE: 14, REMOVE_ALL: 19, ADD: 17, LOCK: 22, EXTENSION: 27 } as const;

/** One agent message: a length, a type, and whatever follows it. */
export const agentMessage = (type: number, body: Buffer = Buffer.alloc(0)): Buffer => {
  const header = Buffer.alloc(5);
  header.writeUInt32BE(1 + body.length, 0);
  header[4] = type;
  return Buffer.concat([header, body]);
};

export interface FakeAgent {
  socketPath: string;
  /** The public key it holds, for a server to accept. */
  key: ParsedKey;
  /** The type of every message that reached it, in order. */
  requests: number[];
  /** Hold signatures back until the returned function is called, as an unanswered touch does. */
  holdSignatures(): () => void;
  openSockets(): number;
  close(): Promise<void>;
}

/**
 * A local SSH agent holding one throwaway ed25519 key, on a socket of its own. It answers
 * through ssh2's own AgentProtocol, so the bytes are the real protocol.
 */
export async function fakeAgent(): Promise<FakeAgent> {
  const key = ssh2.utils.parseKey(ed25519KeyPair().private) as ParsedKey;
  const socketPath = process.platform === 'win32'
    ? `\\\\.\\pipe\\ssh-mcp-agent-${randomUUID()}`
    : join(tmpdir(), `a-${randomUUID().slice(0, 13)}.sock`);
  const requests: number[] = [];
  const sockets = new Set<Socket>();
  let gate: Promise<void> | null = null;

  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => { /* the client hangs up mid-test */ });
    let buffered = Buffer.alloc(0);
    socket.on('data', (chunk: Buffer) => {
      buffered = Buffer.concat([buffered, chunk]);
      while (buffered.length >= 5 && buffered.length >= 4 + buffered.readUInt32BE(0)) {
        requests.push(buffered[4]!);
        buffered = buffered.subarray(4 + buffered.readUInt32BE(0));
      }
    });
    const protocol = new ssh2.AgentProtocol(false);
    protocol.on('identities', (req) => protocol.getIdentitiesReply(req, [key]));
    protocol.on('sign', (req, _pubKey, data) => {
      void Promise.resolve(gate).then(() => {
        if (!socket.destroyed) protocol.signReply(req, key.sign(data) as Buffer);
      });
    });
    protocol.on('error', () => socket.destroy());
    socket.pipe(protocol).pipe(socket);
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, () => resolve());
  });

  return {
    socketPath, key, requests,
    holdSignatures() {
      let release!: () => void;
      gate = new Promise((resolve) => { release = resolve; });
      return () => { gate = null; release(); };
    },
    openSockets: () => sockets.size,
    close: () => new Promise((resolve) => {
      for (const socket of sockets) socket.destroy();
      server.close(() => resolve());
    }),
  };
}
