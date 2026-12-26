import { describe, it, expect, vi, afterEach } from 'vitest';
import type { ServerContext } from '@modelcontextprotocol/server';
import {
  APPROVAL_STATE_TTL_SECONDS,
  ApprovalState,
  declaresFormElicitation,
  fingerprintOf,
  type ApprovalFingerprint,
} from '../../../src/guard/approval-state.js';

const fingerprint: ApprovalFingerprint = {
  tool: 'run-command',
  profile: 'dev',
  command: 'rm -rf /tmp/x',
  resource: {},
  session: undefined,
  extra: { tty: false },
};

function ctx(): ServerContext {
  return { mcpReq: { id: 1, method: 'tools/call' } } as unknown as ServerContext;
}

/** The nonce out of the signed wire value, the same way a test-only client would read it. */
function nonceOf(wire: string): string {
  const [, body] = wire.split('.');
  return JSON.parse(Buffer.from(body, 'base64url').toString('utf8')).p.n;
}

describe('ApprovalState', () => {
  afterEach(() => { vi.useRealTimers(); });

  it('reports an expired entry as missing and prunes it', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-07T10:00:00Z'));
    const state = new ApprovalState();
    const wire = await state.mint(fingerprint, 0, ctx());

    vi.setSystemTime(new Date(Date.now() + (APPROVAL_STATE_TTL_SECONDS + 1) * 1000));

    expect(state.consume(nonceOf(wire!), fingerprint, 0)).toEqual({ outcome: 'missing' });
    expect(state.pendingCount).toBe(0);
  });

  it('prunes expired entries when a new prompt is minted', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-07T10:00:00Z'));
    const state = new ApprovalState();
    await state.mint(fingerprint, 0, ctx());
    expect(state.pendingCount).toBe(1);

    vi.setSystemTime(new Date(Date.now() + (APPROVAL_STATE_TTL_SECONDS + 1) * 1000));
    await state.mint(fingerprint, 0, ctx());
    expect(state.pendingCount).toBe(1);
  });

  it('treats an array containing undefined the same as null in a fingerprint', () => {
    const withUndefined = fingerprintOf({ ...fingerprint, resource: [undefined] });
    const withNull = fingerprintOf({ ...fingerprint, resource: [null] });
    const withValue = fingerprintOf({ ...fingerprint, resource: ['x'] });

    expect(withUndefined).toBe(withNull);
    expect(withUndefined).not.toBe(withValue);
  });

  it('does not treat an explicit form: null as form support', () => {
    const context = {
      mcpReq: {
        envelope: {
          'io.modelcontextprotocol/clientCapabilities': { elicitation: { form: null } },
        },
      },
    } as unknown as ServerContext;

    expect(declaresFormElicitation(context)).toBe(false);
  });
});
