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
  const conn = { profile, hold: () => () => {}, isConnected: () => true };
  const records: any[] = [];
  const registry = {
    getOrCreate: async () => conn,
    getProfile: () => profile,
    listAllProfiles: () => [profile],
    liveConnections: () => [conn],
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
  return { pipeline, records, approvalState, quota, registry };
}

/** The retry as the SDK hands it over: the state it was given, verified, and the answer. */
async function retryContext(
  approvalState: ApprovalState,
  pending: ApprovalPendingError,
  answer: Record<string, unknown> = { action: 'accept', content: { confirm: true } },
): Promise<ServerContext> {
  const base = modernContext();
  const payload = await approvalState.verify(pending.result.requestState as string, base);
  return {
    mcpReq: { ...(base.mcpReq as any), requestState: () => payload, inputResponses: { approval: answer } },
  } as unknown as ServerContext;
}

function commandRun() {
  return vi.fn(async () => ({
    audited: { stdout: 'ok', stderr: '', exitCode: 0, durationMs: 1, profile: 'dev' },
    output: { content: [{ type: 'text' as const, text: 'ok' }] },
  }));
}

interface Call {
  command: string;
  toolName: string;
  session?: string;
  approvalExtra?: Record<string, unknown>;
}

const ASKED: Call = {
  command: 'rm -rf /tmp/x', toolName: 'run-command', session: 's1', approvalExtra: { tty: false },
};

function runCall(pipeline: ReturnType<typeof setup>['pipeline'], call: Call, mcpCtx: ServerContext, run: any) {
  return pipeline.runAudited(call.command, {
    toolName: call.toolName,
    failureClass: 'safe',
    profile: 'dev',
    session: call.session,
    approvalExtra: call.approvalExtra,
    mcpCtx,
  }, run);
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

describe('the answer on the retry', () => {
  it('runs the exact call it was asked about, once', async () => {
    const { pipeline, approvalState } = setup();
    const first = await runCall(pipeline, ASKED, modernContext(), commandRun()).catch((e) => e);
    expect(first).toBeInstanceOf(ApprovalPendingError);

    const run = commandRun();
    await runCall(pipeline, ASKED, await retryContext(approvalState, first), run);
    expect(run).toHaveBeenCalledTimes(1);
    expect(approvalState.pendingCount).toBe(0);
  });

  // Every field the prompt or the execution depends on is bound: a retry that
  // changes one is a different call and gets its own question.
  it.each([
    ['command', { command: 'rm -rf /tmp/y' }],
    ['tool', { toolName: 'open-session' }],
    ['SSH session', { session: 's2' }],
    ['execution flags', { approvalExtra: { tty: true } }],
  ])('asks again when the retry changes the %s', async (_label, change) => {
    const { pipeline, approvalState } = setup();
    const first = await runCall(pipeline, ASKED, modernContext(), commandRun()).catch((e) => e);
    expect(first).toBeInstanceOf(ApprovalPendingError);

    const run = commandRun();
    const second = await runCall(
      pipeline, { ...ASKED, ...change }, await retryContext(approvalState, first), run,
    ).catch((e) => e);

    expect(second).toBeInstanceOf(ApprovalPendingError);
    expect(run).not.toHaveBeenCalled();
    // The first answer still belongs to the call it was given for.
    expect(approvalState.pendingCount).toBe(2);
  });

  it('refuses when the configuration was reloaded between the question and the answer', async () => {
    const { pipeline, approvalState, registry, records } = setup();
    const first = await runCall(pipeline, ASKED, modernContext(), commandRun()).catch((e) => e);
    expect(first).toBeInstanceOf(ApprovalPendingError);

    registry.generation = 1;
    const run = commandRun();
    await expect(runCall(pipeline, ASKED, await retryContext(approvalState, first), run))
      .rejects.toThrow(/APPROVAL_UNAVAILABLE: the configuration was reloaded/);

    expect(run).not.toHaveBeenCalled();
    expect(records.at(-1).error).toMatch(/APPROVAL_UNAVAILABLE/);
    expect(approvalState.pendingCount).toBe(0);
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
