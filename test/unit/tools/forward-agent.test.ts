import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { requestApproval } from '../../../src/guard/elicitation.js';
import { resolveSudoKeychainPassword } from '../../../src/config/credential-resolver.js';
import { createPipeline } from '../../../src/tools/pipeline.js';
import { PolicyEngine, DEFAULT_RULES } from '../../../src/policy/engine.js';
import { ConnectionRegistry } from '../../../src/ssh/connection-registry.js';
import { configWithDefaults, plant } from '../../helpers/registry.js';
import { testProfile } from './harness.js';
import type { Profile } from '../../../src/types.js';
import { fakeAgent } from '../../helpers/fake-agent.js';
import { sshHost } from '../../helpers/ssh-host.js';

vi.mock('../../../src/guard/elicitation.js', () => ({ requestApproval: vi.fn() }));
vi.mock('../../../src/config/credential-resolver.js', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../src/config/credential-resolver.js')>(),
  resolveSudoKeychainPassword: vi.fn(),
}));
const approve = vi.mocked(requestApproval);
const lookup = vi.mocked(resolveSudoKeychainPassword);

beforeEach(() => {
  approve.mockReset().mockResolvedValue({ approved: true, approver: 'mcp-client' });
  lookup.mockReset().mockResolvedValue('dummy password');
});

/** The privileged-command path over a stored connection and a stand-in for the forwarding one. */
function setup(overrides: Partial<Profile> = {}) {
  const profile: Profile = { ...testProfile, auth: 'agent', approvalPolicy: 'ask-all', forwardAgent: true, ...overrides };
  const config = (p: Profile) => configWithDefaults({ approvalGrantTtlMs: 0 }, p);
  const registry = new ConnectionRegistry(config(profile));
  const stored = plant(registry, profile);
  vi.spyOn(stored, 'isConnected').mockReturnValue(true);
  vi.spyOn(stored, 'getSudoPassword').mockReturnValue(undefined);
  const result = { stdout: 'root', stderr: '', exitCode: 0, durationMs: 1, profile: profile.name };
  const onStored = vi.spyOn(stored, 'exec').mockResolvedValue(result);
  const onOwn = vi.fn().mockResolvedValue(result);
  const ownPassword = vi.fn<() => string | undefined>();
  const own = { exec: onOwn, profile, getSudoPassword: ownPassword } as any;
  const open = vi.spyOn(registry, 'openWithAgent').mockResolvedValue(own);
  const close = vi.spyOn(registry, 'closeWithAgent').mockResolvedValue();
  const keep = vi.spyOn(registry, 'keepWithAgent').mockReturnValue();
  const records: any[] = [];
  const command = `sudo -p "" -S sh -c 'exec 0</dev/null; id -u'`;
  const pipeline = createPipeline({
    server: {} as any, registry, policy: new PolicyEngine(DEFAULT_RULES),
    audit: { record: async (r: any) => { records.push(r); } } as any,
  });
  const run = (sudo = true, signal = new AbortController().signal) => pipeline.runAudited(
    sudo ? command : 'hostname',
    { toolName: sudo ? 'privileged-command' : 'run-command', failureClass: sudo ? 'privileged' : 'safe', profile: profile.name,
      mcpCtx: { mcpReq: { id: 1, signal, notify: async () => {}, _meta: { progressToken: 't' } } } as any },
    pipeline.execAndReport({ sudo }),
  );
  const reload = () => registry.applyConfig(config({ ...profile, readOnly: true }));
  return { run, reload, open, close, keep, own, ownPassword, onOwn, onStored, records, registry, stored, command, profile };
}

describe('privileged-command on a profile with forwardAgent', () => {
  it('runs on a connection of its own, taken after the approval and kept after the command', async () => {
    const s = setup();
    s.open.mockImplementation(async () => { expect(approve).toHaveBeenCalledTimes(1); return s.own; });
    s.onOwn.mockImplementation(async () => { expect(s.keep).not.toHaveBeenCalled(); return { stdout: 'root', stderr: '', exitCode: 0, durationMs: 1, profile: 'dev' }; });
    const { signal } = new AbortController();
    await s.run(true, signal);
    expect(s.open).toHaveBeenCalledExactlyOnceWith(s.profile.name, signal);
    expect(s.onOwn).toHaveBeenCalledExactlyOnceWith(s.command, expect.objectContaining({
      abortSignal: signal, onProgress: expect.any(Function), stdin: undefined,
    }));
    expect(s.onStored).not.toHaveBeenCalled();
    expect(s.keep).toHaveBeenCalledExactlyOnceWith(s.own);
    expect(s.close).not.toHaveBeenCalled();
    expect(s.records.at(-1)).toMatchObject({ approver: 'mcp-client', exitCode: 0 });
  });

  it('takes the sudo password with it, from the profile or from the keychain', async () => {
    const own = setup();
    own.ownPassword.mockReturnValue('from env');
    await own.run();
    expect(own.onOwn.mock.calls[0]![1]).toMatchObject({ stdin: 'from env\n', literalSecrets: ['from env'] });

    const keychain = setup({ sudoKeychainEntry: 'ssh-mcp/test-sudo' });
    await keychain.run();
    expect(keychain.onOwn.mock.calls[0]![1]).toMatchObject({
      stdin: 'dummy password\n', literalSecrets: ['dummy password'], noPty: true,
    });
  });

  it('opens nothing for an ordinary command, for a declined one, or without the option', async () => {
    const ordinary = setup();
    await ordinary.run(false);
    expect(ordinary.open).not.toHaveBeenCalled();
    expect(ordinary.onStored).toHaveBeenCalledTimes(1);

    const without = setup({ forwardAgent: false });
    await without.run();
    expect(without.open).not.toHaveBeenCalled();
    expect(without.onStored).toHaveBeenCalledTimes(1);

    const declined = setup();
    approve.mockResolvedValue({ approved: false });
    await expect(declined.run()).rejects.toThrow(/APPROVAL/);
    expect(declined.open).not.toHaveBeenCalled();
  });

  it('keeps the connection after a command that failed on the host', async () => {
    const s = setup();
    s.onOwn.mockResolvedValue({ stdout: '', stderr: 'no', exitCode: 1, durationMs: 1, profile: 'dev' });
    await s.run();
    expect(s.keep).toHaveBeenCalledExactlyOnceWith(s.own);
    expect(s.close).not.toHaveBeenCalled();
    expect(s.records.at(-1)).toMatchObject({ exitCode: 1 });
  });

  it('closes the connection when the command was stopped, rather than keep it', async () => {
    const s = setup();
    s.onOwn.mockRejectedValue(new Error('Command timed out'));
    // Closing can take seconds, while the command is stopped: the caller does not wait for it.
    s.close.mockReturnValue(new Promise(() => {}));
    await expect(s.run()).rejects.toThrow('Command timed out');
    expect(s.close).toHaveBeenCalledExactlyOnceWith(s.own);
    expect(s.keep).not.toHaveBeenCalled();
  });

  it('runs nothing when the connection cannot be opened', async () => {
    const s = setup();
    s.open.mockRejectedValue(new Error('no route'));
    await expect(s.run()).rejects.toThrow('no route');
    expect(s.onStored).not.toHaveBeenCalled();
  });

  it.each([
    ['as the connection opened', {}],
    ['during the keychain lookup that follows', { sudoKeychainEntry: 'ssh-mcp/test-sudo' }],
  ])('refuses a config reloaded %s', async (_when, overrides) => {
    const s = setup(overrides);
    if ('sudoKeychainEntry' in overrides) lookup.mockImplementation(async () => { s.reload(); return 'dummy password'; });
    else s.open.mockImplementation(async () => { s.reload(); return s.own; });
    await expect(s.run()).rejects.toThrow(/^CONFIG_RELOADED: /);
    expect(s.onOwn).not.toHaveBeenCalled();
    expect(s.close).toHaveBeenCalledExactlyOnceWith(s.own);
    expect(s.records.at(-1)).toMatchObject({ decision: 'deny', ruleId: 'config-reloaded' });
  });

  it('refuses a request cancelled while the connection opened', async () => {
    const s = setup();
    const controller = new AbortController();
    s.open.mockImplementation(async () => { controller.abort(); return s.own; });
    await expect(s.run(true, controller.signal)).rejects.toThrow(/cancelled before execution/);
    expect(s.onOwn).not.toHaveBeenCalled();
    expect(s.close).toHaveBeenCalledExactlyOnceWith(s.own);
  });

  it('reports a request cancelled during the dial as cancelled, not as a failed connection', async () => {
    const s = setup();
    const controller = new AbortController();
    s.open.mockImplementation(async () => { controller.abort(); throw new Error('closed while it was being opened'); });
    await expect(s.run(true, controller.signal)).rejects.toThrow(/cancelled before execution/);
  });
});

describe('a config reloaded during a real dial', () => {
  const cleanup: (() => unknown)[] = [];
  afterEach(async () => {
    vi.unstubAllEnvs();
    for (const f of cleanup.splice(0).reverse()) await f();
  });

  it.each([
    ['that keeps the profile', 'onLogin', (p: Profile) => ({ ...p, readOnly: true })],
    ['that closes it', 'stallLogin', (p: Profile) => ({ ...p, name: 'other' })],
  ] as const)('is refused and audited as CONFIG_RELOADED: one %s', async (_which, when, next) => {
    const local = await fakeAgent();
    cleanup.push(() => local.close());
    vi.stubEnv('SSH_AUTH_SOCK', local.socketPath);
    let reload = () => {};
    const h = await sshHost({ [when]: () => reload() });
    cleanup.push(() => h.close());
    const s = setup({ host: '127.0.0.1', port: h.port, connectTimeoutMs: 60_000 });
    s.open.mockRestore();
    s.close.mockRestore();
    vi.spyOn(s.stored, 'close').mockResolvedValue();
    reload = () => {
      const applied = s.registry.applyConfig(configWithDefaults({ approvalGrantTtlMs: 0 }, next(s.profile)));
      for (const e of applied.toClose) void e.conn.close();
    };
    await expect(s.run()).rejects.toThrow(/^CONFIG_RELOADED: /);
    expect(s.records.at(-1)).toMatchObject({ decision: 'deny', ruleId: 'config-reloaded' });
    expect(h.logins.flatMap((l) => l.log)).toEqual([]);
  });
});
