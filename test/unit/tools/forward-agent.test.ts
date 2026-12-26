import { describe, it, expect, vi, beforeEach } from 'vitest';
import { requestApproval } from '../../../src/guard/elicitation.js';
import { resolveSudoKeychainPassword } from '../../../src/config/credential-resolver.js';
import { createPipeline } from '../../../src/tools/pipeline.js';
import { PolicyEngine, DEFAULT_RULES } from '../../../src/policy/engine.js';
import { ConnectionRegistry } from '../../../src/ssh/connection-registry.js';
import { configWithDefaults, plant } from '../../helpers/registry.js';
import { testProfile } from './harness.js';
import type { Profile } from '../../../src/types.js';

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
  const own = { exec: onOwn, profile } as any;
  const open = vi.spyOn(registry, 'openWithAgent').mockResolvedValue(own);
  const close = vi.spyOn(registry, 'closeWithAgent').mockResolvedValue();
  const records: any[] = [];
  const pipeline = createPipeline({
    server: {} as any, registry, policy: new PolicyEngine(DEFAULT_RULES),
    audit: { record: async (r: any) => { records.push(r); } } as any,
  });
  const run = (sudo = true, signal = new AbortController().signal) => pipeline.runAudited(
    sudo ? `sudo -p "" -S sh -c 'exec 0</dev/null; id -u'` : 'hostname',
    { toolName: sudo ? 'privileged-command' : 'run-command', failureClass: sudo ? 'privileged' : 'safe', profile: profile.name,
      mcpCtx: { mcpReq: { id: 1, signal, notify: async () => {} } } as any },
    pipeline.execAndReport({ sudo }),
  );
  const reload = () => registry.applyConfig(config({ ...profile, readOnly: true }));
  return { run, reload, open, close, own, onOwn, onStored, records };
}

describe('privileged-command on a profile with forwardAgent', () => {
  it('runs on a connection of its own, opened after the approval and closed after the command', async () => {
    const s = setup();
    s.open.mockImplementation(async () => { expect(approve).toHaveBeenCalledTimes(1); return s.own; });
    s.onOwn.mockImplementation(async () => { expect(s.close).not.toHaveBeenCalled(); return { stdout: 'root', stderr: '', exitCode: 0, durationMs: 1, profile: 'dev' }; });
    await s.run();
    expect(s.onOwn).toHaveBeenCalledTimes(1);
    expect(s.onStored).not.toHaveBeenCalled();
    expect(s.close).toHaveBeenCalledExactlyOnceWith(s.own);
    expect(s.records.at(-1)).toMatchObject({ approver: 'mcp-client', exitCode: 0 });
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

  it('closes the connection when the command fails', async () => {
    const s = setup();
    s.onOwn.mockRejectedValue(new Error('Command timed out'));
    await expect(s.run()).rejects.toThrow('Command timed out');
    expect(s.close).toHaveBeenCalledExactlyOnceWith(s.own);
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
});
