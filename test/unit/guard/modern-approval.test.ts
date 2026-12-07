import { describe, it, expect, vi, afterEach } from 'vitest';
import { randomBytes } from 'node:crypto';
import {
  CLIENT_CAPABILITIES_META_KEY,
  PROTOCOL_VERSION_META_KEY,
  type ServerContext,
} from '@modelcontextprotocol/server';
import {
  APPROVAL_STATE_TTL_SECONDS,
  ApprovalState,
  type ApprovalFingerprint,
} from '../../../src/guard/approval-state.js';
import {
  requestApproval,
  type ApprovalRequest,
  type ApprovalResult,
} from '../../../src/guard/elicitation.js';
import type { PolicyEvaluation } from '../../../src/types.js';

const evaluation: PolicyEvaluation = {
  decision: 'require-approval',
  commandClass: 'destructive',
  binary: 'rm',
  ruleId: 'approval-policy',
};

const fingerprint: ApprovalFingerprint = {
  tool: 'run-command',
  profile: 'dev',
  command: 'rm -rf /tmp/x',
  resource: {},
  session: undefined,
  extra: { tty: false },
};

function modernContext(opts: {
  capabilities?: Record<string, unknown>;
  token?: string;
} = {}): ServerContext {
  return {
    mcpReq: {
      id: 1,
      method: 'tools/call',
      envelope: {
        [PROTOCOL_VERSION_META_KEY]: '2026-07-28',
        [CLIENT_CAPABILITIES_META_KEY]: opts.capabilities ?? { elicitation: {} },
      },
      requestState: () => undefined,
      inputResponses: undefined,
    },
    http: opts.token
      ? { authInfo: { token: opts.token, clientId: 'test', scopes: [] } }
      : undefined,
  } as unknown as ServerContext;
}

async function retryContext(
  state: ApprovalState,
  wireState: string,
  base: ServerContext,
  responses: Record<string, unknown> | undefined,
  dropped: string[] = [],
): Promise<ServerContext> {
  const payload = await state.verify(wireState, base);
  return {
    ...base,
    mcpReq: {
      ...(base.mcpReq as any),
      requestState: () => payload,
      inputResponses: responses,
      // Leave the key absent when there is nothing dropped, as the SDK does; the
      // gate's `?? []` fallback is part of what this covers.
      ...(dropped.length ? { droppedInputResponseKeys: dropped } : {}),
    },
  } as unknown as ServerContext;
}

function approvalFor(state: ApprovalState, generation = 7): ApprovalRequest {
  return { state, fingerprint, generation };
}

function decided(result: ApprovalResult | { pending: unknown }): ApprovalResult {
  if ('pending' in result) throw new Error('unexpected pending approval');
  return result as ApprovalResult;
}

describe('modern approval gate (2026-07-28)', () => {
  afterEach(() => { vi.useRealTimers(); });

  it('refuses before prompting when the envelope does not declare elicitation', async () => {
    const state = new ApprovalState();
    const result = decided(await requestApproval(
      {} as any,
      modernContext({ capabilities: {} }),
      'rm -rf /tmp/x',
      'dev',
      evaluation,
      approvalFor(state),
    ));

    expect(result.approved).toBe(false);
    expect(result.unavailable).toMatch(/did not declare form elicitation/);
    expect(state.pendingCount).toBe(0);
  });

  it('returns input_required with a requestState on the first round', async () => {
    const state = new ApprovalState();
    const result = await requestApproval(
      {} as any,
      modernContext(),
      'rm -rf /tmp/x',
      'dev',
      evaluation,
      approvalFor(state),
    );

    expect('pending' in result).toBe(true);
    if (!('pending' in result)) throw new Error('expected pending');
    expect(result.pending.resultType).toBe('input_required');
    expect(result.pending.requestState).toEqual(expect.any(String));
    expect(result.pending.inputRequests?.approval).toBeDefined();
    expect(state.pendingCount).toBe(1);
  });

  it('approves the exact call once, then refuses a replay of the same state', async () => {
    const state = new ApprovalState();
    const base = modernContext({ token: 'bearer-a' });
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');
    const wire = first.pending.requestState;

    const accept = await retryContext(state, wire, base, {
      approval: { action: 'accept', content: { confirm: true } },
    });
    const approved = decided(await requestApproval(
      {} as any, accept, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    ));
    expect(approved).toEqual({ approved: true, approver: 'mcp-client' });
    expect(state.pendingCount).toBe(0);

    const replay = await retryContext(state, wire, base, {
      approval: { action: 'accept', content: { confirm: true } },
    });
    const replayed = decided(await requestApproval(
      {} as any, replay, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    ));
    expect(replayed.approved).toBe(false);
    expect(replayed.unavailable).toMatch(/expired or was already used/);
  });

  it('refuses when the client declines', async () => {
    const state = new ApprovalState();
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');
    const retry = await retryContext(state, first.pending.requestState, base, {
      approval: { action: 'decline' },
    });

    const result = decided(await requestApproval(
      {} as any, retry, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    ));
    expect(result.approved).toBe(false);
    expect(state.pendingCount).toBe(0);
  });

  it('refuses when the client cancels', async () => {
    const state = new ApprovalState();
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');
    const retry = await retryContext(state, first.pending.requestState, base, {
      approval: { action: 'cancel' },
    });

    const result = decided(await requestApproval(
      {} as any, retry, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    ));
    expect(result.approved).toBe(false);
    expect(state.pendingCount).toBe(0);
  });

  it('refuses when the state is valid but no answer came back', async () => {
    const state = new ApprovalState();
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');
    const retry = await retryContext(state, first.pending.requestState, base, undefined);

    const result = decided(await requestApproval(
      {} as any, retry, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    ));
    expect(result.approved).toBe(false);
    expect(state.pendingCount).toBe(0);
  });

  it('asks again, and does not consume the old approval, when the arguments differ', async () => {
    const state = new ApprovalState();
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');
    const retry = await retryContext(state, first.pending.requestState, base, {
      approval: { action: 'accept', content: { confirm: true } },
    });

    const differentCall = {
      ...approvalFor(state),
      fingerprint: { ...fingerprint, command: 'rm -rf /tmp/y' },
    };
    const result = await requestApproval(
      {} as any, retry, 'rm -rf /tmp/y', 'dev', evaluation, differentCall,
    );

    expect('pending' in result).toBe(true);
    if (!('pending' in result)) throw new Error('expected pending');
    expect(result.pending.requestState).not.toBe(first.pending.requestState);
    // The old approval still belongs to the call it was minted for.
    expect(state.pendingCount).toBe(2);
  });

  it('refuses when the configuration changed between prompt and answer', async () => {
    const state = new ApprovalState();
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state, 7),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');
    const retry = await retryContext(state, first.pending.requestState, base, {
      approval: { action: 'accept', content: { confirm: true } },
    });

    const result = decided(await requestApproval(
      {} as any, retry, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state, 8),
    ));
    expect(result.approved).toBe(false);
    expect(result.unavailable).toMatch(/configuration was reloaded/);
    expect(state.pendingCount).toBe(0);
  });

  it('rejects a state whose MAC was tampered with', async () => {
    const state = new ApprovalState();
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');
    // Tamper with the first MAC character: every bit there is significant,
    // unlike the last base64url character, whose low bits are padding and can
    // decode to the same MAC (~6% of random tail changes).
    const [version, body, mac] = first.pending.requestState.split('.');
    const tampered = `${version}.${body}.${mac[0] === 'A' ? 'B' : 'A'}${mac.slice(1)}`;

    await expect(state.verify(tampered, base)).rejects.toThrow();
  });

  it('sends only the nonce to the client, never the command or principal', async () => {
    const state = new ApprovalState();
    const base = modernContext({ token: 'bearer-a' });
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/secret-ish', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');

    const [, body] = first.pending.requestState.split('.');
    const decoded = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    expect(decoded.p).toEqual({ n: expect.any(String) });
    expect(JSON.stringify(decoded)).not.toContain('secret-ish');
    expect(JSON.stringify(decoded)).not.toContain('rm -rf');
    expect(JSON.stringify(decoded)).not.toContain('bearer');
  });

  it('binds the state to the request method', async () => {
    const state = new ApprovalState();
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');

    const otherMethod = {
      ...base,
      mcpReq: { ...(base.mcpReq as any), method: 'resources/read' },
    } as unknown as ServerContext;
    await expect(state.verify(first.pending.requestState, otherMethod)).rejects.toThrow();
  });

  it('treats an applyDefaults-only elicitation capability as form support', async () => {
    const state = new ApprovalState();
    const result = await requestApproval(
      {} as any,
      modernContext({ capabilities: { elicitation: { applyDefaults: true } } }),
      'rm -rf /tmp/x',
      'dev',
      evaluation,
      approvalFor(state),
    );

    expect('pending' in result).toBe(true);
  });

  it('refuses a URL-only elicitation capability', async () => {
    const state = new ApprovalState();
    const result = decided(await requestApproval(
      {} as any,
      modernContext({ capabilities: { elicitation: { url: {} } } }),
      'rm -rf /tmp/x',
      'dev',
      evaluation,
      approvalFor(state),
    ));
    expect(result.approved).toBe(false);
    expect(result.unavailable).toMatch(/did not declare form elicitation/);
  });

  it('consumes and denies when a response is missing and nothing was dropped', async () => {
    const state = new ApprovalState();
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');
    const retry = await retryContext(state, first.pending.requestState, base, undefined);

    const result = decided(await requestApproval(
      {} as any, retry, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    ));
    expect(result.approved).toBe(false);
    expect(state.pendingCount).toBe(0);
  });

  it('consumes and denies when another key was dropped but the answer key was not', async () => {
    const state = new ApprovalState();
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');
    const retry = await retryContext(state, first.pending.requestState, base, undefined, ['somethingElse']);

    const result = decided(await requestApproval(
      {} as any, retry, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    ));
    expect(result.approved).toBe(false);
    expect(state.pendingCount).toBe(0);
  });

  it('asks again, without consuming, when the SDK dropped a wrapped response', async () => {
    const state = new ApprovalState();
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');
    const retry = await retryContext(state, first.pending.requestState, base, undefined, ['approval']);

    const result = await requestApproval(
      {} as any, retry, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );

    expect('pending' in result).toBe(true);
    if (!('pending' in result)) throw new Error('expected pending');
    expect(result.pending.requestState).not.toBe(first.pending.requestState);
    // The old approval was not burned by an answer we could not read.
    expect(state.pendingCount).toBe(2);
  });

  it('binds the state to the authenticated principal', async () => {
    const state = new ApprovalState();
    const mintedFor = modernContext({ token: 'bearer-a' });
    const first = await requestApproval(
      {} as any, mintedFor, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');

    await expect(state.verify(first.pending.requestState, modernContext({ token: 'bearer-b' })))
      .rejects.toThrow();
    await expect(state.verify(first.pending.requestState, mintedFor)).resolves.toEqual(
      expect.objectContaining({ n: expect.any(String) }),
    );
  });

  it('refuses a state that did not decode into a nonce', async () => {
    const state = new ApprovalState();
    const base = modernContext();
    const raw = {
      ...base,
      mcpReq: { ...(base.mcpReq as any), requestState: () => 'not-a-payload' },
    } as unknown as ServerContext;

    const result = decided(await requestApproval(
      {} as any, raw, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    ));
    expect(result.approved).toBe(false);
    expect(result.unavailable).toMatch(/could not be verified/);
  });

  it('refuses a new prompt when the pending table is full', async () => {
    const state = new ApprovalState(randomBytes(32), 1);
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    expect('pending' in first).toBe(true);

    const second = decided(await requestApproval(
      {} as any, base, 'rm -rf /tmp/y', 'dev', evaluation,
      { ...approvalFor(state), fingerprint: { ...fingerprint, command: 'rm -rf /tmp/y' } },
    ));
    expect(second.approved).toBe(false);
    expect(second.unavailable).toMatch(/too many approvals/);
  });

  it('rejects a state past its TTL', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-07T10:00:00Z'));
    const state = new ApprovalState();
    const base = modernContext();
    const first = await requestApproval(
      {} as any, base, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );
    if (!('pending' in first) || !first.pending.requestState) throw new Error('expected pending');

    vi.setSystemTime(new Date(Date.now() + (APPROVAL_STATE_TTL_SECONDS + 1) * 1000));
    await expect(state.verify(first.pending.requestState, base)).rejects.toThrow();
  });

  it('does not turn a 2025-era request into a pending approval', async () => {
    const server = {
      server: { elicitInput: vi.fn().mockResolvedValue({ action: 'accept', content: { confirm: true } }) },
    };
    const state = new ApprovalState();
    const result = await requestApproval(
      server as any, {} as ServerContext, 'rm -rf /tmp/x', 'dev', evaluation, approvalFor(state),
    );

    expect('pending' in result).toBe(false);
    expect(decided(result).approved).toBe(true);
    expect(state.pendingCount).toBe(0);
  });
});
