import { describe, it, expect, afterEach } from 'vitest';
import { SSHConnection } from '../../../src/ssh/connection.js';
import { SftpClient } from '../../../src/ssh/sftp.js';
import { makeProfile } from '../../fixtures/profile.js';
import { sshHost, type SshHost, type SshHostOptions } from '../../helpers/ssh-host.js';

/**
 * Measured against Dropbear 2024.85: a command sent while an sftp channel was still closing
 * ran and was never answered (4694 of 4764), and none was lost once the close was awaited
 * (0 of 3550). A shell being closed did the same.
 */

let host: SshHost;
let conn: SSHConnection;
afterEach(async () => { await conn.close(); await host.close(); });

const use = {
  sftp: () => new SftpClient(conn).list('/d', { maxEntries: 5, maxResponseBytes: 10_000, idleTimeoutMs: 5_000 }),
  shell: async () => {
    await conn.openSession({ name: 's', type: 'interactive' });
    await conn.closeSession('s');
  },
};

async function thenRun(kind: keyof typeof use, opts: SshHostOptions) {
  host = await sshHost(opts);
  const profile = makeProfile({ name: 'web', host: '127.0.0.1', port: host.port, user: 'u', announceAgent: false });
  conn = new SSHConnection(profile, { password: 'x' } as never, new Map(), 'insecure');
  await use[kind]();
  await conn.exec('next');
  return host.logins[0]!.log;
}

describe.each(['sftp', 'shell'] as const)('closing an %s channel', (kind) => {
  it('is over only when the host has closed it too', async () => {
    expect(await thenRun(kind, { closeAfter: 100 })).toEqual([kind, `${kind} closed`, 'exec next']);
  });

  it('does not wait long for a host that never does', async () => {
    const started = Date.now();
    expect(await thenRun(kind, { closeAfter: 'never' })).toEqual([kind, 'exec next']);
    expect(Date.now() - started).toBeLessThan(3_000);
  });
});
