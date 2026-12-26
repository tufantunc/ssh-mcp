import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { ConnectionRegistry } from '../../../src/ssh/connection-registry.js';
import { SSHConnection } from '../../../src/ssh/connection.js';
import type { Profile } from '../../../src/types.js';
import { makeProfile } from '../../fixtures/profile.js';
import { configOf } from '../../helpers/registry.js';
import { fakeAgent, type FakeAgent } from '../../helpers/fake-agent.js';
import { SftpClient } from '../../../src/ssh/sftp.js';
import { sshHost, type SshHost, type SshHostOptions } from '../../helpers/ssh-host.js';

/** Not replaced by fake timers. */
const realTimeout = setTimeout;
const pause = (ms: number) => new Promise<void>((r) => { realTimeout(r, ms); });

let local: FakeAgent;
let registry: ConnectionRegistry | undefined;
const hosts: SshHost[] = [];
const start = async (opts?: SshHostOptions) => { const h = await sshHost(opts); hosts.push(h); return h; };

beforeEach(async () => {
  local = await fakeAgent();
  vi.stubEnv('SSH_AUTH_SOCK', local.socketPath);
});
afterEach(async () => {
  vi.useRealTimers();
  await registry?.closeAll();
  registry = undefined;
  await Promise.all(hosts.splice(0).map((h) => h.close()));
  await local.close();
  vi.unstubAllEnvs();
});

const web = (port: number, over: Partial<Profile> = {}): Profile => makeProfile({
  name: 'web', host: '127.0.0.1', port, user: 'u', auth: 'agent', forwardAgent: true, announceAgent: false, ...over,
});
const registryOf = (...profiles: Profile[]) => (registry = new ConnectionRegistry(configOf(...profiles)));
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
    // One signal for both, as the pipeline passes it: the dial must have let go of it.
    const controller = new AbortController();
    const conn = await r.openWithAgent('web', controller.signal);
    const running = conn.exec('sleep 30', { abortSignal: controller.signal });
    await vi.waitFor(() => expect(conn.toInfo().activeChannels).toBe(1));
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
    expect(jump.logins).toHaveLength(1);
    expect(jump.logins[0]!.log).not.toContain('agent');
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
    await conn.close();
    // Terminal: nothing still holding it can log in to the removed profile again.
    await expect(conn.exec('id')).rejects.toThrow(/closed by a configuration reload/);
    expect(h.logins).toHaveLength(1);
  });

  it('is closed with everything else on shutdown', async () => {
    const h = await start();
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    const given = agentOf(conn).agent;
    await r.closeAll();
    expect(conn.isConnected()).toBe(false);
    const refused = await new Promise<Error | undefined>((done) => given.getStream((err?: Error) => done(err)));
    expect(refused?.message).toBe('Agent forwarding is closed');
  });

  it('serves one command: handed back, it does not log in again', async () => {
    const h = await start();
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    await conn.exec('id');
    await r.closeWithAgent(conn);
    await expect(conn.exec('again')).rejects.toThrow(/one command/);
    expect(h.connections()).toBe(1);
    // And the registry has forgotten it: a reload finds nothing to close.
    expect(r.applyConfig(configOf(web(h.port, { name: 'other' }))).toClose).toEqual([]);
  });
});

describe('a privileged command that does not stop at the first signal', () => {
  it.each([
    ['a timeout hand-back', (r: ConnectionRegistry, conn: SSHConnection) => r.closeWithAgent(conn)],
    ['shutdown', (r: ConnectionRegistry) => r.closeAll()],
    ['shutdown after the hand-back began', (r: ConnectionRegistry, conn: SSHConnection) => {
      void r.closeWithAgent(conn);
      return r.closeAll();
    }],
    ['a reload', (r: ConnectionRegistry, conn: SSHConnection) => {
      expect(r.applyConfig(configOf(web(1, { name: 'other' }))).toClose).toHaveLength(1);
      return conn.close();
    }],
  ])('still gets TERM when the link is closed by %s', async (_by, close) => {
    const h = await start({ ignore: ['INT'] });
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    await expect(conn.exec('sleep 30', { timeoutMs: 50 })).rejects.toThrow(/timed out/i);
    await close(r, conn);
    expect(h.logins[0]!.log).toEqual(['agent', 'exec sleep 30', 'signal INT', 'signal TERM', 'stopped']);
  });

  it('is stopped when its channel opens only after the timeout, with time for every signal', async () => {
    const h = await start({ answerExec: 2_300, ignore: ['INT', 'TERM'] });
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    await expect(conn.exec('sleep 30', { timeoutMs: 50 })).rejects.toThrow(/timed out/i);
    await r.closeWithAgent(conn);
    expect(h.logins[0]!.log).toEqual(['agent', 'exec sleep 30', 'signal INT', 'signal TERM', 'signal KILL', 'stopped']);
  }, 10_000);

  it('does not hold up the close once it has stopped, even when its channel opened late', async () => {
    const h = await start({ answerExec: 200 });
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    await expect(conn.exec('sleep 30', { timeoutMs: 50 })).rejects.toThrow(/timed out/i);
    const from = Date.now();
    await r.closeWithAgent(conn);
    expect(h.logins[0]!.log).toEqual(['agent', 'exec sleep 30', 'signal INT', 'stopped']);
    expect(Date.now() - from).toBeLessThan(2_000);
  });

  it('is not sent again when the host never answered, and the wait for it ends', async () => {
    const h = await start({ answerExec: 'never' });
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const timedOut = expect(conn.exec('sudo reboot', { timeoutMs: 50 })).rejects.toThrow(/timed out/i);
    await vi.waitFor(() => expect(h.logins[0]!.log).toContain('exec sudo reboot'));
    await vi.advanceTimersByTimeAsync(50);
    await timedOut;
    let closed = false;
    void r.closeWithAgent(conn).then(() => { closed = true; });
    await vi.advanceTimersByTimeAsync(4_000);
    await vi.waitFor(() => expect(closed).toBe(true));
    // Closing fails the open that was still pending, which its retry loop would take for a refusal.
    for (let i = 0; i < 10; i++) { await vi.advanceTimersByTimeAsync(100); await pause(10); }
    expect(h.connections()).toBe(1);
    expect(h.logins[0]!.log).toEqual(['agent', 'exec sudo reboot']);
    expect(conn.isConnected()).toBe(false);
  });

  it.each(['refuse', 'hang up'] as const)('is not retried on a shared connection when the host answers late with: %s', async (failExec) => {
    const h = await start({ answerExec: 100, failExec });
    const stored = await registryOf(web(h.port)).getOrCreate('web');
    await expect(stored.exec('reboot', { timeoutMs: 50 })).rejects.toThrow(/timed out/i);
    await pause(700); // past both retries
    expect(h.connections()).toBe(1);
    expect(h.logins[0]!.log).toEqual(['exec reboot']);
  });

  it('is not sent on a shared connection that logged in again after the cancellation', async () => {
    const opts: SshHostOptions = { failExec: 'hang up' };
    const h = await start(opts);
    const stored = await registryOf(web(h.port)).getOrCreate('web');
    const controller = new AbortController();
    opts.onLogin = () => { opts.failExec = undefined; controller.abort(); };
    await expect(stored.exec('reboot', { abortSignal: controller.signal })).rejects.toThrow('Command aborted');
    await pause(700); // past both retries
    expect(h.logins.map((l) => l.log)).toEqual([['exec reboot'], []]);
  });

  it('settles a cancellation at once while the host withholds its answer', async () => {
    const h = await start({ answerExec: 'never' });
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    const controller = new AbortController();
    const running = conn.exec('sudo id', { timeoutMs: 60_000, abortSignal: controller.signal });
    await vi.waitFor(() => expect(h.logins[0]!.log).toContain('exec sudo id'));
    controller.abort();
    await expect(running).rejects.toThrow('Command aborted');
  });

  it('sends nothing for a command cancelled before it started', async () => {
    const h = await start();
    const r = registryOf(web(h.port));
    const conn = await r.openWithAgent('web');
    await expect(conn.exec('sudo id', { abortSignal: AbortSignal.abort() })).rejects.toThrow('Command aborted before execution');
    expect(h.logins[0]!.log).toEqual([]);
  });
});

describe('closing a shared connection', () => {
  it('waits for a timed-out command that does not stop at the first signal', async () => {
    const h = await start({ ignore: ['INT'] });
    const r = registryOf(web(h.port));
    await expect((await r.getOrCreate('web')).exec('sleep 30', { timeoutMs: 50 })).rejects.toThrow(/timed out/i);
    await r.closeAll();
    expect(h.logins[0]!.log).toEqual(['exec sleep 30', 'signal INT', 'signal TERM', 'stopped']);
  });

  it('waits for a command that is stopped while it waits for another', async () => {
    const h = await start({ ignore: ['INT'] });
    const conn = await registryOf(web(h.port)).getOrCreate('web');
    const first = expect(conn.exec('sleep 1', { timeoutMs: 50 })).rejects.toThrow(/timed out/i);
    const second = expect(conn.exec('sleep 2', { timeoutMs: 600 })).rejects.toThrow(/timed out/i);
    await first;
    await conn.close();
    await second;
    expect(h.logins[0]!.log.filter((e) => e.startsWith('signal') || e === 'stopped'))
      .toEqual(['signal INT', 'signal INT', 'signal TERM', 'stopped', 'signal TERM', 'stopped']);
  });

  it('takes no new command while it waits', async () => {
    const h = await start({ ignore: ['INT'] });
    const conn = await registryOf(web(h.port)).getOrCreate('web');
    await expect(conn.exec('sleep 30', { timeoutMs: 50 })).rejects.toThrow(/timed out/i);
    const closing = conn.close();
    await expect(conn.exec('reboot')).rejects.toThrow('The SSH connection was closed');
    await closing;
    expect(h.logins[0]!.log).not.toContain('exec reboot');
    // Not for good: a call that held it through an approval, while it was reaped, logs in again.
    expect((await conn.exec('id')).exitCode).toBe(0);
    await conn.close();
  });

  const close = {
    shutdown: (r: ConnectionRegistry) => { void r.closeAll(); },
    'the idle reaper': (r: ConnectionRegistry) => {
      vi.spyOn(Date, 'now').mockReturnValueOnce(Number.MAX_SAFE_INTEGER);
      r.reapIdleConnections();
    },
  };
  const open: Record<string, (conn: SSHConnection) => Promise<unknown>> = {
    'a command': (conn) => conn.exec('reboot'),
    'a background session': (conn) => conn.openSession({ name: 's', type: 'background', command: 'reboot' }),
    'a file transfer': (conn) => new SftpClient(conn).stat('/'),
  };
  it.each([
    ['a command', 'shutdown'], ['a command', 'the idle reaper'],
    ['a background session', 'shutdown'], ['a file transfer', 'shutdown'],
  ] as const)('ends %s that was logging in again, by %s, and does not start it', async (what, by) => {
    const opts: SshHostOptions = { failExec: 'hang up' };
    const h = await start(opts);
    const r = registryOf(web(h.port));
    const conn = await r.getOrCreate('web');
    // The link drops as the channel opens; the second login stalls, and is closed there.
    opts.stallLogin = () => { opts.stallLogin = undefined; opts.failExec = undefined; close[by](r); };
    await expect(open[what]!(conn)).rejects.toThrow('The SSH connection was closed');
    await pause(700); // past both retries
    expect(h.connections()).toBe(2);
    expect(h.logins).toHaveLength(1);
    expect(conn.isConnected()).toBe(false);
  });

  it.each([
    ['', false, 'The SSH connection was closed'],
    [' after a reload', true, /closed by a configuration reload/],
  ] as const)('ends a login in progress at once%s', async (_when, retired, message) => {
    let conn!: SSHConnection;
    const h = await start({ stallLogin: () => { if (retired) conn.retire(); void conn.close(); } });
    conn = new SSHConnection(web(h.port, { connectTimeoutMs: 60_000 }), { agentSocket: local.socketPath } as never, new Map());
    await expect(conn.ensureConnected()).rejects.toThrow(message);
  });
});

describe('openWithAgent and the host key', () => {
  it('does not offer the agent to a host whose key nothing checks', async () => {
    const h = await start();
    registry = new ConnectionRegistry(configOf(web(h.port)), 'insecure');
    await expect(registry.openWithAgent('web')).rejects.toThrow(/"web".*--insecureHostKey.*trustedHostKey/s);
    expect(h.connections()).toBe(0);
  });

  it('does when the key is pinned, which --insecureHostKey does not override', async () => {
    const h = await start();
    registry = new ConnectionRegistry(configOf(web(h.port, { trustedHostKey: h.fingerprint })), 'insecure');
    const conn = await registry.openWithAgent('web');
    expect((await conn.exec('id')).exitCode).toBe(0);
    await registry.closeWithAgent(conn);
  });
});

describe('openWithAgent interrupted while it dials', () => {
  it('ends at once when the request is cancelled and the bastion does not answer', async () => {
    const jump = await start({ answerTcpip: 1_000 });
    const h = await start();
    const r = registryOf(web(jump.port, { name: 'jump', forwardAgent: false }), web(h.port, { via: 'jump' }));
    const controller = new AbortController();
    const opening = r.openWithAgent('web', controller.signal);
    await vi.waitFor(() => expect(jump.logins[0]?.log).toEqual(['tcpip']));
    const from = Date.now();
    controller.abort();
    await expect(opening).rejects.toThrow('Cancelled while connecting');
    expect(Date.now() - from).toBeLessThan(700);
    // The channel that opens after all is given back, and the host is never reached.
    await vi.waitFor(() => expect(jump.logins[0]!.log).toEqual(['tcpip', 'tcpip closed']), { timeout: 3_000 });
    expect(h.logins).toEqual([]);
  });

  it.each([
    ['openWithAgent', (r: ConnectionRegistry) => r.openWithAgent('web')],
    ['getOrCreate', (r: ConnectionRegistry) => r.getOrCreate('web')],
  ])('gives a bastion connectTimeoutMs to open the channel: %s', async (_how, dial) => {
    const jump = await start({ answerTcpip: 400 });
    const h = await start();
    const r = registryOf(
      web(jump.port, { name: 'jump', forwardAgent: false }), web(h.port, { via: 'jump', connectTimeoutMs: 150 }),
    );
    await expect(dial(r)).rejects.toThrow(/via "jump".*150 ms.*connectTimeoutMs/s);
    await vi.waitFor(() => expect(jump.logins[0]!.log).toEqual(['tcpip', 'tcpip closed']));
    expect(h.logins).toEqual([]);
    expect(r.get('jump')?.isConnected()).toBe(true);
  });

  it('ends at once when a reload closes its profile', async () => {
    let r!: ConnectionRegistry;
    const h = await start({
      stallLogin: () => { for (const e of r.applyConfig(configOf(web(1, { name: 'other' }))).toClose) void e.conn.close(); },
    });
    r = registryOf(web(h.port, { connectTimeoutMs: 60_000 }));
    await expect(r.openWithAgent('web')).rejects.toThrow(/reload/i);
  });

  it('ends at once when the request is cancelled', async () => {
    const controller = new AbortController();
    const h = await start({ stallLogin: () => controller.abort() });
    const r = registryOf(web(h.port, { connectTimeoutMs: 60_000 }));
    await expect(r.openWithAgent('web', controller.signal)).rejects.toThrow();
    // Nothing is left for shutdown to close.
    expect(r.applyConfig(configOf(web(1, { name: 'other' }))).toClose).toEqual([]);
  });

  it.each([
    ['a reload', (r: ConnectionRegistry, _c: AbortController, jump: number, target: number) => {
      r.applyConfig(configOf(web(jump, { name: 'jump', forwardAgent: false }), web(target, { via: 'jump', readOnly: true })));
    }],
    ['a cancellation', (_r: ConnectionRegistry, c: AbortController) => c.abort()],
  ])('does not dial at all after %s while the bastion connected, and gives its channel back', async (_what, interrupt) => {
    let onJump = () => {};
    const jump = await start({ onLogin: () => onJump() });
    const h = await start();
    const r = registryOf(web(jump.port, { name: 'jump', forwardAgent: false }), web(h.port, { via: 'jump' }));
    const controller = new AbortController();
    onJump = () => interrupt(r, controller, jump.port, h.port);
    await expect(r.openWithAgent('web', controller.signal)).rejects.toThrow();
    expect(h.logins).toEqual([]);
    await vi.waitFor(() => expect(jump.logins[0]!.log).toEqual(['tcpip', 'tcpip closed']));
  });

  it('gives the bastion channel back when there is no agent to forward', async () => {
    const jump = await start();
    const h = await start();
    const r = registryOf(
      web(jump.port, { name: 'jump', forwardAgent: false }), web(h.port, { via: 'jump' }),
    );
    await r.getOrCreate('jump');
    vi.stubEnv('SSH_AUTH_SOCK', '');
    vi.stubEnv('SSH_MCP_WEB_PASSWORD', 'secret');
    await expect(r.openWithAgent('web')).rejects.toThrow(/SSH_AUTH_SOCK is not set/);
    await vi.waitFor(() => expect(jump.logins[0]!.log).toEqual(['tcpip', 'tcpip closed']));
  });
});
