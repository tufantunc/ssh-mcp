import { describe, it, expect, vi, beforeEach } from 'vitest';
import { requestApproval } from '../../../src/guard/elicitation.js';
import { createPipeline } from '../../../src/tools/pipeline.js';
import { PolicyEngine, DEFAULT_RULES } from '../../../src/policy/engine.js';
import { ConnectionRegistry } from '../../../src/ssh/connection-registry.js';
import type { SSHConnection } from '../../../src/ssh/connection.js';
import { testProfile } from './harness.js';
import { configOf, plant } from '../../helpers/registry.js';

/**
 * A call holds its connection from the moment it has one to the moment it is over, and
 * a link that dropped while the call was being decided is replaced through the registry.
 * The same against a real sshd: test/integration/idle-reap.test.ts.
 */
vi.mock('../../../src/guard/elicitation.js', () => ({ requestApproval: vi.fn() }));
const approve = vi.mocked(requestApproval);
const COMMAND = 'rm -rf /tmp/build';

function live(registry: ConnectionRegistry): { conn: SSHConnection; drop: () => void } {
  const conn = plant(registry, testProfile);
  let connected = true;
  vi.spyOn(conn, 'isConnected').mockImplementation(() => connected);
  return { conn, drop: () => { connected = false; } };
}

function setup() {
  const registry = new ConnectionRegistry(configOf(testProfile));
  const records: any[] = [];
  const pipeline = createPipeline({
    server: {} as any, registry, policy: new PolicyEngine(DEFAULT_RULES),
    audit: { record: async (r: any) => { records.push(r); } } as any,
  });
  const ran: SSHConnection[] = [];
  const run = (during: (conn: SSHConnection) => Promise<void> = async () => {}) => pipeline.runAudited(
    COMMAND,
    { toolName: 'run-command', failureClass: 'safe', profile: testProfile.name, mcpCtx: undefined },
    async (rt) => {
      ran.push(rt.conn);
      await during(rt.conn);
      return {
        audited: { stdout: '', stderr: '', exitCode: 0, durationMs: 1, profile: testProfile.name },
        output: { content: [] },
      };
    },
  );
  return { registry, records, ran, run, ...live(registry) };
}

beforeEach(() => {
  approve.mockReset();
  approve.mockResolvedValue({ approved: true, approver: 'elicitation' });
});

describe('the connection of a call in progress', () => {
  it('is in use while a human is asked and while the call runs, and not after', async () => {
    const { conn, run } = setup();
    const seen: boolean[] = [];
    approve.mockImplementation(async () => { seen.push(conn.inUse); return { approved: true, approver: 'elicitation' }; });
    await run(async () => { seen.push(conn.inUse); });
    expect(seen).toEqual([true, true]);
    expect(conn.inUse).toBe(false);
  });

  it('is let go when the approval is refused, and when the call fails', async () => {
    const { conn, run } = setup();
    await expect(run(async () => { throw new Error('boom'); })).rejects.toThrow('boom');
    expect(conn.inUse).toBe(false);
    approve.mockResolvedValue({ approved: false } as never);
    await expect(run()).rejects.toThrow('APPROVAL_DENIED');
    expect(conn.inUse).toBe(false);
  });
});

describe('a link that dropped while the call was being decided', () => {
  it('is replaced by the connection the registry holds, and only that one is held', async () => {
    const { registry, conn, drop, ran, run } = setup();
    let next!: SSHConnection;
    approve.mockImplementation(async () => {
      drop();
      next = live(registry).conn; // another call has reconnected the profile meanwhile
      return { approved: true, approver: 'elicitation' };
    });
    const held: boolean[] = [];
    await run(async () => { held.push(conn.inUse, next.inUse); });
    expect(ran).toEqual([next]);
    expect(held).toEqual([false, true]);
    expect(next.inUse).toBe(false);
  });

  it.each([
    ['and the new connection is made', true],
    ['and the new connection fails', false],
  ])('is refused when the configuration is reloaded while it reconnects, %s', async (_name, connects) => {
    const { registry, conn, drop, ran, records, run } = setup();
    approve.mockImplementation(async () => { drop(); return { approved: true, approver: 'elicitation' }; });
    vi.spyOn(conn, 'ensureConnected').mockImplementation(async () => {
      registry.applyConfig(configOf({ ...testProfile, approvalPolicy: 'deny' }));
      if (!connects) throw new Error('refused by the host');
    });
    await expect(run()).rejects.toThrow('CONFIG_RELOADED');
    expect(ran).toEqual([]);
    expect(records).toMatchObject([{ decision: 'deny', ruleId: 'config-reloaded', approver: 'elicitation' }]);
    expect(conn.inUse).toBe(false);
  });

  it('reports the connection error, with the approver, when it cannot be replaced', async () => {
    const { registry, conn, drop, ran, records, run } = setup();
    approve.mockImplementation(async () => { drop(); return { approved: true, approver: 'elicitation' }; });
    vi.spyOn(conn, 'ensureConnected').mockRejectedValue(new Error('refused by the host'));
    await expect(run()).rejects.toThrow('refused by the host');
    expect(ran).toEqual([]);
    expect(records).toMatchObject([{ commandClass: 'destructive', approver: 'elicitation', error: 'refused by the host' }]);
    expect(registry.liveConnections()).toEqual([]);
  });
});
