import { describe, it, expect, vi } from 'vitest';
import {
  CLIENT_CAPABILITIES_META_KEY,
  PROTOCOL_VERSION_META_KEY,
  type ServerContext,
} from '@modelcontextprotocol/server';
import { createPipeline, ApprovalPendingError } from '../../../src/tools/pipeline.js';
import { ApprovalState } from '../../../src/guard/approval-state.js';
import { CommandQuota } from '../../../src/policy/quota.js';
import { gatedTool } from '../../../src/tools/gated-tool.js';
import { makeProfile } from '../../fixtures/profile.js';

function modernContext(): ServerContext {
  return {
    mcpReq: {
      id: 'req-pending-1',
      method: 'tools/call',
      envelope: {
        [PROTOCOL_VERSION_META_KEY]: '2026-07-28',
        [CLIENT_CAPABILITIES_META_KEY]: { elicitation: {} },
      },
      requestState: () => undefined,
      inputResponses: undefined,
    },
  } as unknown as ServerContext;
}

function setup() {
  // A quota of one, so a slot spent on the pending round would show: with the
  // fixture's 0 (unlimited) `consume` records nothing and any count reads 0.
  const profile = makeProfile({ approvalPolicy: 'ask-destructive', name: 'dev', commandQuotaPerDay: 1 });
  const conn = { profile };
  const records: any[] = [];
  const registry = {
    getOrCreate: async () => conn,
    getProfile: () => profile,
    listAllProfiles: () => [profile],
    currentDefaults: () => ({ approvalGrantTtlMs: 0 }),
    generation: 0,
  };
  const policy = {
    evaluateWithOpa: async () => ({
      decision: 'require-approval',
      commandClass: 'destructive',
      binary: 'rm',
      ruleId: 'approval-policy',
    }),
  };
  const audit = { record: async (record: any) => { records.push(record); } };
  const approvalState = new ApprovalState();
  const quota = new CommandQuota();
  const pipeline = createPipeline({
    server: {} as any,
    registry: registry as any,
    policy: policy as any,
    audit: audit as any,
    approvalState,
    quota,
  });
  return { pipeline, records, approvalState, quota };
}

describe('pending approval in the pipeline', () => {
  it('audits the pending round and consumes no quota or command', async () => {
    const { pipeline, records, approvalState, quota } = setup();
    const run = vi.fn(async () => { throw new Error('the command must not run'); });

    const pending = pipeline.runAudited(
      'rm -rf /tmp/x',
      {
        toolName: 'run-command',
        failureClass: 'safe',
        profile: 'dev',
        mcpCtx: modernContext(),
        approvalExtra: { tty: false },
      },
      run as any,
    );

    await expect(pending).rejects.toBeInstanceOf(ApprovalPendingError);
    const error = await pending.catch((err) => err) as ApprovalPendingError;

    expect(error.result.resultType).toBe('input_required');
    expect(error.result.requestState).toEqual(expect.any(String));
    expect(run).not.toHaveBeenCalled();
    expect(approvalState.pendingCount).toBe(1);

    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      mcpRequestId: 'req-pending-1',
      profile: 'dev',
      command: 'rm -rf /tmp/x',
      commandClass: 'destructive',
      decision: 'require-approval',
      ruleId: 'approval-policy',
    });
    // Nothing ran and nobody has approved yet.
    expect(records[0].exitCode).toBeUndefined();
    expect(records[0].durationMs).toBeUndefined();
    expect(records[0].approver).toBeUndefined();

    // The quota is spent only once a command is about to run: a pending
    // question must not burn one of the profile's daily slots.
    expect(quota.used('dev')).toBe(0);
  });

  it('does not audit a pending round as a failure', async () => {
    const { pipeline, records } = setup();
    await pipeline.runAudited(
      'rm -rf /tmp/x',
      { toolName: 'run-command', failureClass: 'safe', profile: 'dev', mcpCtx: modernContext() },
      (async () => { throw new Error('must not run'); }) as any,
    ).catch(() => {});

    expect(records.filter((r) => r.decision === 'deny')).toHaveLength(0);
  });
});

describe('gatedTool', () => {
  it('returns the input_required result instead of throwing', async () => {
    let handler: any;
    const server = { registerTool: (_name: string, _config: any, cb: any) => { handler = cb; } };

    gatedTool(server as any, 'probe', {}, () => {
      throw new ApprovalPendingError({ resultType: 'input_required', requestState: 's' });
    });

    await expect(handler({}, {} as any)).resolves.toEqual({
      resultType: 'input_required', requestState: 's',
    });
  });

  it('rethrows any other error', async () => {
    let handler: any;
    const server = { registerTool: (_name: string, _config: any, cb: any) => { handler = cb; } };
    gatedTool(server as any, 'probe', {}, () => { throw new Error('boom'); });

    await expect(handler({}, {} as any)).rejects.toThrow('boom');
  });
});
