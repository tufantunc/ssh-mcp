import { describe, it, expect, afterEach, vi } from 'vitest';
import { ConnectionRegistry } from '../../../src/ssh/connection-registry.js';
import type { Profile } from '../../../src/types.js';
import { makeProfile } from '../../fixtures/profile.js';
import { configOf } from '../../helpers/registry.js';
import { sshHost, type SshHost, type SshHostOptions } from '../../helpers/ssh-host.js';

/**
 * Closing a connection stops its background commands with signals, INT then TERM a second
 * later, and behind a bastion those travel over the bastion's link. Closed at the same time,
 * the bastion had nothing of its own to wait for and took the link down after the INT.
 */

const hosts: SshHost[] = [];
const start = async (opts?: SshHostOptions) => { const h = await sshHost(opts); hosts.push(h); return h; };
afterEach(async () => {
  await Promise.all(hosts.splice(0).map((h) => h.close()));
  vi.unstubAllEnvs();
});

const profile = (name: string, port: number, over: Partial<Profile> = {}) => {
  vi.stubEnv(`SSH_MCP_${name.toUpperCase()}_PASSWORD`, 'x');
  return makeProfile({ name, host: '127.0.0.1', port, user: 'u', auth: 'password', announceAgent: false, ...over });
};
const sleepOn = async (r: ConnectionRegistry, name: string) => {
  const conn = await r.getOrCreate(name);
  await conn.openSession({ name: 's', type: 'background', command: 'sleep 60' });
};
const stopped = ['exec sleep 60', 'signal INT', 'signal TERM', 'stopped'];

describe('ConnectionRegistry.closeAll', () => {
  it('closes a bastion only after what runs through it, over two hops', async () => {
    const [outer, inner, web] = [await start(), await start(), await start({ ignore: ['INT'] })];
    const r = new ConnectionRegistry(configOf(
      profile('outer', outer.port), profile('inner', inner.port, { via: 'outer' }), profile('web', web.port, { via: 'inner' }),
    ), 'insecure');
    await sleepOn(r, 'web');
    await r.closeAll();
    expect(web.logins[0]!.log).toEqual(stopped);
    await vi.waitFor(() => expect([outer, inner, web].map((h) => h.logins[0]!.up)).toEqual([false, false, false]));
    expect(r.liveConnections()).toEqual([]);
  });

  it("stops the bastion's own commands at the same time, so shutdown takes one wait and not two", async () => {
    const [jump, web] = [await start({ ignore: ['INT'] }), await start({ ignore: ['INT'] })];
    const r = new ConnectionRegistry(configOf(
      profile('jump', jump.port), profile('web', web.port, { via: 'jump' }),
    ), 'insecure');
    await sleepOn(r, 'web');
    await sleepOn(r, 'jump');
    const closing = r.closeAll();
    // Both have had their first signal before either has stopped.
    await vi.waitFor(() => expect(jump.logins[0]!.log).toContain('signal INT'), { timeout: 900 });
    expect(web.logins[0]!.log).not.toContain('stopped');
    await closing;
    expect(jump.logins[0]!.log.filter((e) => !e.startsWith('tcpip'))).toEqual(stopped);
    expect(web.logins[0]!.log).toEqual(stopped);
  });
});
