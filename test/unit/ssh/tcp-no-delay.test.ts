import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'events';
import type { ClientChannel } from 'ssh2';
import type { Profile } from '../../../src/types.js';

/**
 * #368: every connection asks for TCP_NODELAY once it is ready, so SFTP's small
 * request/acknowledgement packets are not held back by Nagle's algorithm.
 *
 * ssh2's `Client#setNoDelay` passes the option to its socket only when that socket has a
 * `setNoDelay` (node_modules/ssh2/lib/client.js), so for a connection carried over a
 * bastion (a forwarded channel, not a TCP socket) it does nothing; the bastion's own
 * connection sets it on the TCP socket underneath. The option is an optimisation: a
 * failure to set it must not cost a connection that is otherwise up.
 */

interface Fake extends EventEmitter {
  ended: boolean;
  noDelay: boolean[];
}

let clients: Fake[];
let setNoDelayThrows: boolean;

beforeEach(() => {
  clients = [];
  setNoDelayThrows = false;
  vi.resetModules();
  vi.doMock('ssh2', () => {
    class FakeClient extends EventEmitter {
      ended = false;
      noDelay: boolean[] = [];
      // Like ssh2, which passes the option on only once connect() has given it a socket.
      hasSocket = false;
      constructor() {
        super();
        clients.push(this as unknown as Fake);
      }
      connect() {
        this.hasSocket = true;
        setTimeout(() => this.emit('ready'), 0);
        return this;
      }
      setNoDelay(value: boolean) {
        if (setNoDelayThrows) throw new Error('EBADF');
        if (this.hasSocket) this.noDelay.push(value);
        return this;
      }
      end() { this.ended = true; }
    }
    return { Client: FakeClient, default: { Client: FakeClient } };
  });
});

afterEach(() => {
  vi.doUnmock('ssh2');
  vi.resetModules();
});

const profile = {
  name: 'p', host: 'h', port: 22, user: 'u', role: 'admin', auth: 'password', group: 'dev',
  tty: false, timeout: 1000, maxChars: 100, maxOutputBytes: 1000, readOnly: false,
  approvalPolicy: 'auto', cert: false, sessionMaxPerConnection: 5, sessionIdleTimeoutMs: 1000,
  sessionBackgroundMaxMs: 1000, commandQuotaPerDay: 0,
  transferMaxBytes: 268_435_456, transferTimeoutMs: 300_000,
} as unknown as Profile;

async function connection(bastionSock?: ClientChannel) {
  const { SSHConnection } = await import('../../../src/ssh/connection.js');
  return new SSHConnection(profile, { password: 'x' } as never, new Map(), 'insecure', bastionSock);
}

describe('TCP_NODELAY on each connection', () => {
  it('is asked for once the connection is ready, and again on the next connect', async () => {
    const conn = await connection();
    await conn.ensureConnected();
    expect(clients.map((c) => c.noDelay)).toEqual([[true]]);

    await conn.close();
    await conn.ensureConnected();
    expect(clients.map((c) => c.noDelay)).toEqual([[true], [true]]);
    await conn.close();
  });

  it('is asked for on a connection carried over a bastion too (ssh2 makes it a no-op there)', async () => {
    const conn = await connection(new EventEmitter() as unknown as ClientChannel);
    await conn.ensureConnected();
    expect(clients.map((c) => c.noDelay)).toEqual([[true]]);
    await conn.close();
  });

  it('does not cost the connection when the option cannot be set', async () => {
    setNoDelayThrows = true;
    const conn = await connection();
    await conn.ensureConnected();
    expect(conn.isConnected()).toBe(true);
    expect(clients).toHaveLength(1);
    expect(clients[0]!.ended).toBe(false);
    await conn.close();
  });
});
