import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { connect as tcpConnect } from 'node:net';
import ssh2 from 'ssh2';
import { ConnectionRegistry } from '../../../src/ssh/connection-registry.js';
import type { SSHConnection } from '../../../src/ssh/connection.js';
import type { Profile } from '../../../src/types.js';
import { makeProfile } from '../../fixtures/profile.js';
import { configOf } from '../../helpers/registry.js';
import { ed25519KeyPair } from '../../helpers/ed25519.js';
import { fakeAgent, type FakeAgent } from '../../helpers/fake-agent.js';

const { Server } = ssh2;
const hostKey = ed25519KeyPair().private;

/** One login on a server below: what it was asked for, in order, and whether it is still up. */
interface Login { log: string[]; up: boolean }
interface Host { port: number; logins: Login[]; close(): Promise<void> }

/**
 * A host that accepts the agent's key and records, per login, each `agent` (forwarding asked
 * for), `exec` and signal. `sleep` runs until it is signalled; everything else exits 0.
 */
async function host(opts: { refuseForwarding?: boolean; onLogin?: () => void } = {}): Promise<Host> {
  const logins: Login[] = [];
  const clients = new Set<{ end(): void }>();
  // ssh2's server emits no 'signal' event once a command has started, so the request is read
  // from its debug line. Only the latest login runs `sleep` in these tests.
  let onSignal = (_name: string) => {};
  const debug = (line: string) => {
    const name = /CHANNEL_REQUEST \(r:\d+, signal: (\w+)\)/.exec(line)?.[1];
    if (name) onSignal(name);
  };
  const server = new Server({ hostKeys: [hostKey], debug }, (client) => {
    const login: Login = { log: [], up: true };
    clients.add(client);
    client.on('authentication', (ctx) => {
      if (ctx.method === 'publickey') ctx.accept();
      else ctx.reject(['publickey']);
    });
    client.on('ready', () => { logins.push(login); opts.onLogin?.(); });
    client.on('close', () => { login.up = false; clients.delete(client); });
    client.on('error', () => { /* the client hangs up mid-test */ });
    client.on('tcpip', (accept, _reject, info) => {
      login.log.push('tcpip');
      const out = tcpConnect(info.destPort, '127.0.0.1');
      out.on('error', () => {});
      const channel = accept();
      channel.on('error', () => {});
      channel.pipe(out).pipe(channel);
    });
    client.on('session', (accept) => {
      const session = accept();
      session.on('auth-agent', (ok, no) => {
        login.log.push('agent');
        if (opts.refuseForwarding) no?.(); else ok?.();
      });
      session.on('exec', (ok, _no, info) => {
        login.log.push(`exec ${info.command}`);
        const channel = ok();
        if (!info.command.includes('sleep')) { channel.exit(0); channel.end(); return; }
        onSignal = (name) => {
          login.log.push(`signal ${name}`);
          // Not at once: a host takes a moment to end a command.
          setTimeout(() => {
            login.log.push(login.up ? 'stopped' : 'link lost');
            channel.exit(130);
            channel.end();
          }, 50);
        };
      });
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  return {
    port: (server.address() as { port: number }).port,
    logins,
    close: () => new Promise((resolve) => {
      for (const c of clients) c.end();
      server.close(() => resolve());
    }),
  };
}

let local: FakeAgent;
let registry: ConnectionRegistry | undefined;
const hosts: Host[] = [];
const start = async (opts?: Parameters<typeof host>[0]) => { const h = await host(opts); hosts.push(h); return h; };

beforeEach(async () => {
  local = await fakeAgent();
  vi.stubEnv('SSH_AUTH_SOCK', local.socketPath);
});
afterEach(async () => {
  await registry?.closeAll();
  registry = undefined;
  await Promise.all(hosts.splice(0).map((h) => h.close()));
  await local.close();
  vi.unstubAllEnvs();
});

const web = (port: number, over: Partial<Profile> = {}): Profile => makeProfile({
  name: 'web', host: '127.0.0.1', port, user: 'u', auth: 'agent', forwardAgent: true, announceAgent: false, ...over,
});
const registryOf = (...profiles: Profile[]) => (registry = new ConnectionRegistry(configOf(...profiles), 'insecure'));
const agentOf = (conn: SSHConnection) => (conn as any).forwardedAgent;

describe('ConnectionRegistry.openWithAgent', () => {
  it('asks for forwarding on a login of its own, and never on the stored connection', async () => {
    const h = await start();
    const r = registryOf(web(h.port));
    const stored = await r.getOrCreate('web');
    await stored.exec('before');

    const conn = await r.openWithAgent('web');
    expect(conn).not.toBe(stored);
    await conn.exec('id');
    await r.closeWithAgent(conn);
    await stored.exec('after');

    expect(h.logins.map((l) => l.log)).toEqual([
      ['exec before', 'exec after'],
      ['agent', 'exec id'],
    ]);
    // The stored connection is still the one the registry hands out and lists.
    expect(r.liveConnections()).toEqual([stored]);
    expect(await r.getOrCreate('web')).toBe(stored);
  });

  it('logs out and takes the agent back once the command is over', async () => {
    const h = await start();
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    const revoke = vi.spyOn(agentOf(conn), 'revoke');
    await conn.exec('id');
    await r.closeWithAgent(conn);
    expect(revoke).toHaveBeenCalled();
    expect(conn.isConnected()).toBe(false);
    await vi.waitFor(() => expect(h.logins[0]!.up).toBe(false));
  });

  it('keeps the link until a timed-out command has been stopped, but not the agent', async () => {
    const h = await start();
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    await expect(conn.exec('sleep 30', { timeoutMs: 50 })).rejects.toThrow(/timed out/i);
    const revoke = vi.spyOn(agentOf(conn), 'revoke');
    const closing = r.closeWithAgent(conn);
    expect(revoke).toHaveBeenCalled();
    await closing;
    // Had it closed at once, the host would have lost the link before the command ended.
    expect(h.logins[0]!.log).toEqual(['agent', 'exec sleep 30', 'signal INT', 'stopped']);
  });

  it('does the same for a cancelled command', async () => {
    const h = await start();
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    const controller = new AbortController();
    const running = conn.exec('sleep 30', { abortSignal: controller.signal });
    await vi.waitFor(() => expect(h.logins[0]!.log).toContain('exec sleep 30'));
    controller.abort();
    await expect(running).rejects.toThrow(/abort/i);
    await r.closeWithAgent(conn);
    expect(h.logins[0]!.log).toEqual(['agent', 'exec sleep 30', 'signal INT', 'stopped']);
  });

  it('says what to check when the host refuses forwarding, and runs nothing', async () => {
    const h = await start({ refuseForwarding: true });
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    await expect(conn.exec('id')).rejects.toThrow(/refused agent forwarding.*"web".*AllowAgentForwarding/s);
    expect(h.logins[0]!.log.filter((e) => e !== 'agent')).toEqual([]);
    // Ordinary commands do not depend on it.
    expect((await (await r.getOrCreate('web')).exec('id')).exitCode).toBe(0);
  });

  it('hands ssh2 the filtered agent, not the socket', async () => {
    const h = await start();
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    expect((conn.getClient() as any).config.agent).toBe(agentOf(conn).agent);
    await r.closeWithAgent(conn);
  });

  it('refuses without an agent, before dialling, even when it could log in another way', async () => {
    const h = await start();
    const r = registryOf(web(h.port));
    vi.stubEnv('SSH_AUTH_SOCK', '');
    vi.stubEnv('SSH_MCP_WEB_PASSWORD', 'secret');
    await expect(r.openWithAgent('web')).rejects.toThrow(/forwardAgent, but SSH_AUTH_SOCK is not set/);
    expect(h.logins).toEqual([]);
  });

  it('reaches a host behind a bastion without offering the bastion the agent', async () => {
    const jump = await start();
    const h = await start();
    const r = registryOf(
      web(jump.port, { name: 'jump', forwardAgent: false }),
      web(h.port, { via: 'jump' }),
    );
    const conn = await r.openWithAgent('web');
    await conn.exec('id');
    await r.closeWithAgent(conn);
    expect(h.logins[0]!.log).toEqual(['agent', 'exec id']);
    expect(jump.logins.map((l) => l.log)).toEqual([['tcpip']]);
    expect(r.get('jump')?.isConnected()).toBe(true);
  });

  it('refuses and logs out when the config was reloaded while it connected', async () => {
    let reload = () => {};
    const h = await start({ onLogin: () => reload() });
    const profile = web(h.port);
    const r = registryOf(profile);
    reload = () => { r.applyConfig(configOf({ ...profile, readOnly: true })); };
    await expect(r.openWithAgent('web')).rejects.toThrow(/reload/i);
    await vi.waitFor(() => expect(h.logins[0]!.up).toBe(false));
    expect(h.logins[0]!.log).toEqual([]);
  });

  it('is closed by a reload that removes its profile, and by nothing less', async () => {
    const h = await start();
    const profile = web(h.port);
    const r = registryOf(profile);
    const conn = await r.openWithAgent('web');
    expect(r.applyConfig(configOf({ ...profile, readOnly: true })).toClose).toEqual([]);
    expect(conn.isConnected()).toBe(true);
    expect(r.applyConfig(configOf(web(h.port, { name: 'other' }))).toClose)
      .toEqual([{ conn, profile: 'web', reason: 'removed' }]);
  });

  it('is closed with everything else on shutdown', async () => {
    const h = await start();
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    await r.closeAll();
    expect(conn.isConnected()).toBe(false);
  });
});
