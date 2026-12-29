import { describe, it, expect, afterEach } from 'vitest';
import { SSHConnection } from '../../../src/ssh/connection.js';
import { makeProfile } from '../../fixtures/profile.js';
import { sshHost, type SshHost, type SshHostOptions } from '../../helpers/ssh-host.js';

/**
 * ssh2's exec() opens the channel and sends the command in one call, and reports one error
 * for a command the host refused and for a link that dropped before the host answered.
 * OpenSSH answers after it has started the command, so in the second case it may be running:
 * sending it again could run it twice under one approval.
 */

let host: SshHost;
let conn: SSHConnection;
afterEach(async () => { await conn.close(); await host.close(); });

async function connect(opts: SshHostOptions) {
  host = await sshHost(opts);
  const profile = makeProfile({ name: 'web', host: '127.0.0.1', port: host.port, user: 'u', announceAgent: false });
  conn = new SSHConnection(profile, { password: 'x' } as never, new Map(), 'insecure');
}
const sent = () => host.logins.flatMap((l) => l.log).filter((e) => e.startsWith('exec '));

describe('a command the host may have started', () => {
  it.each(['hang up', 'refuse'] as const)('is not sent again (%s)', async (failExec) => {
    await connect({ failExec });
    await expect(conn.exec('append once')).rejects.toThrow(/may have run/);
    expect(sent()).toEqual(['exec append once']);
  });

  it('is not sent again as a background session', async () => {
    await connect({ failExec: 'hang up' });
    await expect(conn.openSession({ name: 's', type: 'background', command: 'append once' }))
      .rejects.toThrow(/Failed to open background session: .*may have run/);
    expect(sent()).toEqual(['exec append once']);
  });

  it('is sent once when the host refused the terminal before it', async () => {
    await connect({ refusePty: 1 });
    await expect(conn.exec('append once', { tty: true })).resolves.toMatchObject({ exitCode: 0 });
    expect(host.logins.map((l) => l.log)).toEqual([['pty refused', 'exec append once']]);
  });

  it('leaves the connection usable', async () => {
    const opts: SshHostOptions = { failExec: 'hang up' };
    await connect(opts);
    await expect(conn.exec('first')).rejects.toThrow(/may have run/);
    delete opts.failExec;
    await expect(conn.exec('second')).resolves.toMatchObject({ exitCode: 0 });
    expect(sent()).toEqual(['exec first', 'exec second']);
  });
});
