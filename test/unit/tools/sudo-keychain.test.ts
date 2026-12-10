import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { requestApproval } from '../../../src/guard/elicitation.js';
import {
  KeychainLookupCancelledError, KEYCHAIN_LOOKUP_TIMEOUT_MS, resolveSudoKeychainPassword,
} from '../../../src/config/credential-resolver.js';
import { createPipeline, PolicyRefusedError } from '../../../src/tools/pipeline.js';
import { PolicyEngine, DEFAULT_RULES } from '../../../src/policy/engine.js';
import { ConnectionRegistry } from '../../../src/ssh/connection-registry.js';
import { configWithDefaults, plant } from '../../helpers/registry.js';
import { createHarness, testProfile, textOf, type Harness } from './harness.js';
import { redactText } from '../../../src/guard/redactor.js';
import type { Profile } from '../../../src/types.js';

vi.mock('../../../src/guard/elicitation.js', () => ({ requestApproval: vi.fn() }));
vi.mock('../../../src/config/credential-resolver.js', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../src/config/credential-resolver.js')>(),
  resolveSudoKeychainPassword: vi.fn(),
}));
// The keyring module itself, stubbed for the one test that drives the real
// resolver end to end: never touches an OS keychain, and never settles unless
// the test says so.
const keyringStub = vi.hoisted(() => ({ getPassword: vi.fn() }));
vi.mock('@napi-rs/keyring', () => ({
  AsyncEntry: class {
    getPassword(signal?: AbortSignal) { return keyringStub.getPassword(signal); }
  },
}));

const approve = vi.mocked(requestApproval);
const lookup = vi.mocked(resolveSudoKeychainPassword);
const password = 'dummy password';
const profile: Profile = {
  ...testProfile, approvalPolicy: 'ask-all', sudoKeychainEntry: 'ssh-mcp/test-sudo', tty: true,
};
let h: Harness | undefined;

beforeEach(() => {
  approve.mockReset();
  approve.mockResolvedValue({ approved: true, approver: 'mcp-client' });
  lookup.mockReset();
  lookup.mockResolvedValue(password);
  keyringStub.getPassword.mockReset();
});
afterEach(async () => { await h?.close(); h = undefined; vi.restoreAllMocks(); });

function setup(overrides: Partial<Profile> = {}) {
  const current = { ...profile, ...overrides };
  const config = (p: Profile) => configWithDefaults({ approvalGrantTtlMs: 0 }, p);
  const registry = new ConnectionRegistry(config(current));
  const conn = plant(registry, current);
  vi.spyOn(conn, 'isConnected').mockReturnValue(true);
  const legacy = vi.spyOn(conn, 'getSudoPassword').mockReturnValue('legacy-secret');
  const notifications: any[] = [];
  const records: any[] = [];
  const exec = vi.spyOn(conn, 'exec').mockImplementation(async (_command, opts) => {
    // Mirrors the connection's #354 behaviour: the progress tail is redacted
    // with the literalSecrets exec was handed before it reaches the client.
    const scrub = (text: string) => redactText(text, { literalSecrets: opts?.literalSecrets });
    opts?.onProgress?.(10, scrub(password.slice(0, 5)));
    opts?.onProgress?.(20, scrub(password));
    return { stdout: password, stderr: password, exitCode: 0, durationMs: 1, profile: current.name };
  });
  const pipeline = createPipeline({
    server: {} as any, registry, policy: new PolicyEngine(DEFAULT_RULES),
    audit: { record: async (r: any) => { records.push(r); } } as any,
  });
  // The v2 SDK moved the request's signal, progress token and notification
  // sender under `ctx.mcpReq` (#364); the pipeline reads them from there.
  const run = (signal: AbortSignal = new AbortController().signal, sudo = true) => pipeline.runAudited(
    sudo ? `sudo -p "" -S sh -c 'exec 0</dev/null; id -u'` : 'hostname',
    { toolName: sudo ? 'privileged-command' : 'run-command', failureClass: sudo ? 'privileged' : 'safe', profile: current.name,
      extra: { mcpReq: { id: 1, _meta: { progressToken: 'test' }, signal, notify: async (n: any) => { notifications.push(n); } } } as any },
    pipeline.execAndReport({ sudo }),
  );
  return { registry, conn, config, current, legacy, exec, notifications, records, run };
}

describe('just-in-time sudo keychain execution', () => {
  it('looks up only after approval and wires the registered privileged tool to stdin', async () => {
    h = await createHarness(profile);
    lookup.mockImplementation(async () => {
      expect(approve).toHaveBeenCalledTimes(1);
      expect(h!.execCalls).toHaveLength(0);
      return password;
    });
    const result = await h.client.callTool({ name: 'privileged-command', arguments: { command: 'id -u' } });
    expect(result.isError).toBeFalsy();
    expect(lookup).toHaveBeenCalledTimes(1);
    // The v2 pipeline hands exec a live abort signal, and #354's redaction
    // rides along as literalSecrets; both are part of what exec is asked for.
    expect(h.execCalls[0]).toEqual({
      command: `sudo -p "" -S sh -c 'exec 0</dev/null; id -u'`,
      stdin: password + '\n',
      literalSecrets: [password],
      abortSignal: expect.any(AbortSignal),
    });
    expect(JSON.stringify(h.auditRecords)).not.toContain(password);
  });

  it('does not look up or execute after a declined approval', async () => {
    const { run, exec } = setup();
    approve.mockResolvedValue({ approved: false });
    await expect(run()).rejects.toThrow(/APPROVAL/);
    expect(lookup).not.toHaveBeenCalled();
    expect(exec).not.toHaveBeenCalled();
  });

  it('does not look up credentials for a policy denial or an ordinary command', async () => {
    const denied = setup({ readOnly: true });
    await expect(denied.run()).rejects.toThrow(/POLICY_DENIED/);
    expect(lookup).not.toHaveBeenCalled();
    expect(denied.exec).not.toHaveBeenCalled();
    const normal = setup();
    await normal.run(undefined, false);
    expect(lookup).not.toHaveBeenCalled();
    expect(normal.exec.mock.calls[0]?.[1]?.stdin).toBeUndefined();
  });

  it('retrieves on each approved invocation without legacy fallback', async () => {
    const { run, exec, legacy } = setup();
    lookup.mockResolvedValueOnce('first-password').mockResolvedValueOnce('second-password');
    await run();
    await run();
    expect(approve).toHaveBeenCalledTimes(2);
    expect(lookup).toHaveBeenCalledTimes(2);
    expect(legacy).not.toHaveBeenCalled();
    expect(exec.mock.calls.map(([, opts]) => opts?.stdin)).toEqual(['first-password\n', 'second-password\n']);
  });

  it('fails closed if lookup fails or returns no credential', async () => {
    const { run, exec, legacy } = setup();
    lookup.mockRejectedValueOnce(new Error('Sudo keychain lookup failed.')).mockResolvedValueOnce(undefined);
    await expect(run()).rejects.toThrow(/keychain/);
    await expect(run()).rejects.toThrow(/keychain/);
    expect(exec).not.toHaveBeenCalled();
    expect(legacy).not.toHaveBeenCalled();
  });

  it('refuses a command cancelled before execution when its signal was already aborted', async () => {
    const { run, exec, legacy } = setup();
    const controller = new AbortController();
    controller.abort();
    await expect(run(controller.signal)).rejects.toThrow(/cancelled/);
    // The pre-lookup check is what stops this: the keychain is never touched and
    // the command never runs.
    expect(lookup).not.toHaveBeenCalled();
    expect(exec).not.toHaveBeenCalled();
    expect(legacy).not.toHaveBeenCalled();
  });

  it('fails closed with the resolver module-unavailable refusal, without executing', async () => {
    const { run, exec, legacy } = setup();
    // Order-independent: a fresh resolver against a keyring module that throws
    // on load (the same setup the resolver test uses), so the unavailable-module
    // assertion never depends on whether another test initialized the keychain.
    vi.resetModules();
    vi.doMock('@napi-rs/keyring', () => { throw new Error("Cannot find module '@napi-rs/keyring'"); });
    try {
      const fresh = await vi.importActual<typeof import('../../../src/config/credential-resolver.js')>(
        '../../../src/config/credential-resolver.js',
      );
      expect(await fresh.initKeychain()).toBe(false);
      lookup.mockImplementation(fresh.resolveSudoKeychainPassword);
      await expect(run()).rejects.toThrow(
        'Sudo keychain module unavailable for profile "dev", entry "ssh-mcp/test-sudo"',
      );
      expect(exec).not.toHaveBeenCalled();
      expect(legacy).not.toHaveBeenCalled();
    } finally {
      // doUnmock also clears the file-level registration for this path, so
      // re-register the equivalent stub factory: later tests must keep seeing
      // the stub, never the real keychain module.
      vi.doUnmock('@napi-rs/keyring');
      vi.doMock('@napi-rs/keyring', () => ({
        AsyncEntry: class {
          getPassword(signal?: AbortSignal) { return keyringStub.getPassword(signal); }
        },
      }));
      vi.resetModules();
    }
  });

  it('bounds a never-settling lookup and never executes the late result', async () => {
    const { run, exec, legacy } = setup();
    // The real resolver end to end: initKeychain binds the stubbed module, and
    // the stubbed lookup never answers unless the test releases it late.
    const real = await vi.importActual<typeof import('../../../src/config/credential-resolver.js')>(
      '../../../src/config/credential-resolver.js',
    );
    expect(await real.initKeychain()).toBe(true);
    lookup.mockImplementation(real.resolveSudoKeychainPassword);
    let resolveLate: ((p: string) => void) | undefined;
    keyringStub.getPassword.mockImplementation((_signal?: AbortSignal) => new Promise<string>((resolve) => {
      resolveLate = resolve;
    }));
    vi.useFakeTimers();
    try {
      const pending = run();
      const rejection = expect(pending).rejects.toThrow(/timed out/);
      await vi.advanceTimersByTimeAsync(KEYCHAIN_LOOKUP_TIMEOUT_MS);
      await rejection;
      expect(exec).not.toHaveBeenCalled();
      expect(legacy).not.toHaveBeenCalled();
      // Cancellation was requested on the underlying lookup even though it never answered.
      const signal = keyringStub.getPassword.mock.calls[0]?.[0];
      expect(signal?.aborted).toBe(true);
      // The late result must never reach SSH execution.
      resolveLate!(password);
      await Promise.resolve();
      expect(exec).not.toHaveBeenCalled();
      expect(legacy).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it('settles promptly with the cancellation outcome when the request is cancelled during a pending lookup', async () => {
    const { run, exec, legacy } = setup();
    // The real resolver end to end: the stubbed platform lookup never answers on
    // its own, and the request is cancelled while the lookup is pending.
    const real = await vi.importActual<typeof import('../../../src/config/credential-resolver.js')>(
      '../../../src/config/credential-resolver.js',
    );
    expect(await real.initKeychain()).toBe(true);
    // An earlier test in this file reset the module registry, so this fresh
    // module instance carries its own copy of the sentinel class: re-tag it as
    // the instance the pipeline checks against, so the mapping under test stays
    // the real one while the race itself remains the resolver's.
    lookup.mockImplementation((p: Profile, signal?: AbortSignal) =>
      real.resolveSudoKeychainPassword(p, signal).catch((err: unknown) => {
        if (err instanceof real.KeychainLookupCancelledError) throw new KeychainLookupCancelledError();
        throw err;
      }));
    let resolveLate: ((p: string) => void) | undefined;
    keyringStub.getPassword.mockImplementation((_signal?: AbortSignal) => new Promise<string>((resolve) => {
      resolveLate = resolve;
    }));
    vi.useFakeTimers();
    try {
      const controller = new AbortController();
      const pending = run(controller.signal);
      const rejection = expect(pending).rejects.toThrow('Privileged command cancelled before execution.');
      // Let the pipeline reach the lookup (approval already resolved) without
      // advancing the clock anywhere near the 10s bound.
      for (let i = 0; i < 20 && keyringStub.getPassword.mock.calls.length === 0; i++) {
        await vi.advanceTimersByTimeAsync(0);
      }
      expect(keyringStub.getPassword).toHaveBeenCalledTimes(1);
      const signal = keyringStub.getPassword.mock.calls[0]?.[0];
      expect(signal?.aborted).toBe(false);
      // Cancel the request while the lookup is pending: the resolver must stop
      // waiting even though the platform call ignores the signal, so this settles
      // without ever reaching KEYCHAIN_LOOKUP_TIMEOUT_MS (the clock never does).
      controller.abort();
      await rejection;
      // The combined signal handed to the native lookup is aborted.
      expect(signal?.aborted).toBe(true);
      expect(exec).not.toHaveBeenCalled();
      expect(legacy).not.toHaveBeenCalled();
      // The late result must never reach SSH execution.
      resolveLate!(password);
      await vi.advanceTimersByTimeAsync(0);
      expect(exec).not.toHaveBeenCalled();
      expect(legacy).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it('refuses with CONFIG_RELOADED if config changes while the lookup is pending', async () => {
    const { run, exec, registry, config, current, records } = setup();
    lookup.mockImplementation(async () => {
      registry.applyConfig(config({ ...current, approvalPolicy: 'deny' }));
      return password;
    });
    const err: any = await run().catch((e) => e);
    expect(err).toBeInstanceOf(PolicyRefusedError);
    expect(err.message).toMatch(/^CONFIG_RELOADED: /);
    expect(exec).not.toHaveBeenCalled();
    // The refusal is audited as a deny under the config-reloaded rule, and the
    // call is not re-prompted within itself.
    expect(records.at(-1)).toMatchObject({ decision: 'deny', ruleId: 'config-reloaded' });
    expect(approve).toHaveBeenCalledTimes(1);
  });

  it('refuses a command cancelled during credential lookup', async () => {
    const { run, exec } = setup();
    const controller = new AbortController();
    lookup.mockImplementation(async () => { controller.abort(); return password; });
    await expect(run(controller.signal)).rejects.toThrow(/cancelled/);
    expect(exec).not.toHaveBeenCalled();
  });

  it('isolates stdin, forces the internal no-PTY option and redacts via the shared path', async () => {
    const { run, exec, notifications, records } = setup();
    const result = await run();
    // The keychain path opts out of the PTY through the internal option and
    // leaves output to the existing capped path: no special truncation
    // suppression, no PTY request, the credential only as literalSecrets.
    expect(exec.mock.calls[0]?.[1]).toEqual({
      stdin: password + '\n',
      noPty: true,
      onProgress: expect.any(Function),
      literalSecrets: [password],
      abortSignal: expect.any(AbortSignal),
    });
    expect(textOf(result)).not.toContain(password);
    expect(textOf(result)).toContain('[REDACTED:secret:14]');
    // Progress is no longer withheld: #354's connection-side redaction handles
    // the tail, which the exec mock above mirrors.
    expect(notifications).toHaveLength(2);
    expect(notifications.map(n => n.params.progress)).toEqual([10, 20]);
    expect(notifications.map(n => n.params.message)).toEqual(['dummy', '[REDACTED:secret:14]']);
    expect(JSON.stringify(records)).not.toContain(password);
  });

  it('redacts short keychain credentials from both output streams', async () => {
    const { run, exec } = setup();
    // The shortest credential the shared redactor scrubs verbatim (its
    // literal layer ignores values under 4 characters).
    lookup.mockResolvedValue('abcd');
    exec.mockResolvedValue({ stdout: 'abcd', stderr: 'abcd', exitCode: 1, durationMs: 1, profile: profile.name });
    const result = await run();
    expect(result.isError).toBe(true);
    expect(textOf(result)).not.toContain('abcd');
    expect(textOf(result)).toContain('[REDACTED:secret:4]');
  });

  it('surfaces an execution error with its original message and audit details', async () => {
    const { run, exec, records } = setup();
    exec.mockRejectedValue(new Error('Command timed out after 30000ms'));
    await expect(run()).rejects.toThrow('Command timed out after 30000ms');
    // The original error reaches the audit record, not a rewritten catch-all.
    expect(records.at(-1)?.error).toBe('Command timed out after 30000ms');
    expect(records.at(-1)?.approver).toBe('mcp-client');
  });
});
