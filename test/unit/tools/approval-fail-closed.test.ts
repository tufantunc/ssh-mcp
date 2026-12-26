import { describe, it, expect, afterEach, vi } from 'vitest';
import { createHarness, textOf, type Harness } from './harness.js';

/**
 * The approval gate fails closed when the client cannot be asked — through a real
 * `McpServer`, not a stubbed `elicitInput`.
 *
 * test/unit/guard/elicitation.test.ts covers `requestApproval` against a mocked server,
 * which proves the catch block but not that the SDK raises into it: v2 changed what
 * `elicitInput` throws for a client without the capability, and a version that answered
 * with a result instead (or threw something the gate let through) would pass the mock and
 * run the command here. These drive the tool call end to end and look at what ran.
 */

let h: Harness | undefined;
afterEach(async () => {
  vi.restoreAllMocks();
  await h?.close();
  h = undefined;
});

async function call(name: string, args: Record<string, unknown>) {
  return h!.client.callTool({ name, arguments: args }) as Promise<any>;
}

/** The gate also logs the cause to stderr; keep the test output quiet. */
function quiet() {
  vi.spyOn(console, 'error').mockImplementation(() => {});
}

describe('approval gate, client without elicitation', () => {
  it.each([
    ['run-command', 'rm -rf /tmp/x'],
    ['privileged-command', 'id'],
  ])('refuses %s %s and runs nothing', async (tool, command) => {
    quiet();
    h = await createHarness({}, {}, undefined, { capabilities: {} });

    const res = await call(tool, { command });

    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/^APPROVAL_UNAVAILABLE: this MCP client could not be asked/);
    expect(h.execCalls).toHaveLength(0);
    expect(h.auditRecords).toHaveLength(1);
    // The record keeps the policy's decision; the refusal is its error, and nothing ran.
    // (privileged-command records the sudo wrapper around the command, hence toContain.)
    expect(h.auditRecords[0].decision).toBe('require-approval');
    expect(h.auditRecords[0].command).toContain(command);
    expect(h.auditRecords[0].error).toMatch(/^APPROVAL_UNAVAILABLE: /);
    expect(h.auditRecords[0].exitCode).toBeUndefined();
  });

  it('still runs a command that needs no approval', async () => {
    // So the refusals above are the gate's, not a harness that cannot run anything.
    h = await createHarness({}, {}, undefined, { capabilities: {} });

    const res = await call('run-command', { command: 'echo hi' });

    expect(res.isError).toBeFalsy();
    expect(h.execCalls.map((c) => c.command)).toEqual(['echo hi']);
  });
});

describe('approval gate, client whose elicitation fails', () => {
  it('refuses when the client declares elicitation but its handler errors', async () => {
    quiet();
    h = await createHarness();
    h.client.setRequestHandler('elicitation/create', async () => {
      throw new Error('prompt crashed');
    });

    const res = await call('run-command', { command: 'rm -rf /tmp/x' });

    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/^APPROVAL_UNAVAILABLE: /);
    expect(h.execCalls).toHaveLength(0);
  });
});
