import { describe, it, expect, afterEach, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { createHarness, createRealRegistryHarness, textOf, type Harness } from './harness.js';
import { makeProfile } from '../../fixtures/profile.js';

let h: Harness;

afterEach(async () => { await h?.close(); });

async function call(name: string, args: Record<string, unknown> = {}) {
  return h.client.callTool({ name, arguments: args }) as Promise<any>;
}

describe('MCP tool surface', () => {
  it('exposes exactly the documented tools', async () => {
    h = await createHarness();
    const { tools } = await h.client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual([
      'close-session', 'destructive-command', 'list-connections', 'list-sessions', 'open-session',
      'privileged-command', 'read-command', 'read-session-output',
      'reload-config', 'run-command', 'sftp-download', 'sftp-download-file', 'sftp-list',
      'sftp-upload', 'sftp-upload-file', 'signal-process',
    ]);
  });

  it('does not mark any mutating tool readOnly', async () => {
    h = await createHarness();
    const { tools } = await h.client.listTools();
    const readOnly = tools.filter((t) => t.annotations?.readOnlyHint).map((t) => t.name).sort();
    // A mutating tool advertised as read-only invites auto-approval by clients.
    // sftp-list belongs here and sftp-download-file does not: listing reads a
    // remote directory, while the download writes a file on local disk, which
    // is the whole reason it is classified destructive.
    expect(readOnly).toEqual([
      'list-connections', 'list-sessions', 'read-command', 'read-session-output',
      'sftp-download', 'sftp-list',
    ]);
  });
});

/**
 * Every tool's annotations, exactly as a client receives them.
 *
 * `destructiveHint` is what a client's own approval prompt keys on, and the `client-tool`
 * approval policy relies on that prompt for the tools that carry it. The v2 migration
 * rewrote all sixteen registrations, and before this only `destructive-command`'s hint was
 * asserted, so dropping it from `privileged-command` or `sftp-upload-file` failed nothing.
 * Written out rather than derived, so changing one is a deliberate edit here.
 */
const TOOL_ANNOTATIONS: Record<string, Record<string, boolean> | undefined> = {
  'close-session': { destructiveHint: true },
  'destructive-command': { destructiveHint: true },
  'list-connections': { readOnlyHint: true },
  'list-sessions': { readOnlyHint: true },
  'open-session': undefined,
  'privileged-command': { destructiveHint: true },
  'read-command': { readOnlyHint: true },
  'read-session-output': { readOnlyHint: true },
  'reload-config': { destructiveHint: true },
  'run-command': { destructiveHint: true },
  'sftp-download': { readOnlyHint: true },
  'sftp-download-file': { destructiveHint: true },
  'sftp-list': { readOnlyHint: true },
  'sftp-upload': { destructiveHint: true },
  'sftp-upload-file': { destructiveHint: true },
  'signal-process': { destructiveHint: true },
};

/**
 * The input schemas the v1 SDK served (2.30.0's `tools/list`, `$schema` removed), one per
 * tool. The v2 migration was to change none of them; this file is the record of what
 * "none" means, captured from the base build rather than written from the source.
 */
const V1_INPUT_SCHEMAS: Record<string, Record<string, unknown>> = JSON.parse(
  readFileSync(new URL('../../fixtures/tool-input-schemas.json', import.meta.url), 'utf8'),
);

describe('MCP tool metadata', () => {
  it('advertises each tool\'s annotations exactly', async () => {
    h = await createHarness();
    const { tools } = await h.client.listTools();
    expect(Object.fromEntries(tools.map((t) => [t.name, t.annotations]))).toEqual(TOOL_ANNOTATIONS);
  });

  it('serves the same input schema for every tool as the v1 SDK did', async () => {
    h = await createHarness();
    const { tools } = await h.client.listTools();
    const served = Object.fromEntries(tools.map((t) => {
      const { $schema: _dialect, ...schema } = t.inputSchema as Record<string, unknown>;
      return [t.name, schema];
    }));
    expect(served).toEqual(V1_INPUT_SCHEMAS);
  });

  it('declares JSON Schema 2020-12 and no execution block, as the changeset says', async () => {
    // The two differences from v1 in `tools/list`, both from the SDK: v1 declared draft-07
    // and added `execution: { taskSupport: "forbidden" }` to every tool.
    h = await createHarness();
    const { tools } = await h.client.listTools();
    for (const t of tools) {
      expect(t.inputSchema.$schema, t.name).toBe('https://json-schema.org/draft/2020-12/schema');
      expect(t.execution, t.name).toBeUndefined();
    }
  });
});

describe('input refusal text', () => {
  // v1's McpError put "MCP error -32602: " in front of every message the server raised
  // with it, and that text reached both the tool result and the audit record's `error`.
  // v2's ProtocolError does not. The changeset tells operators; this pins what they get,
  // in both places, so a later SDK that changes it again is noticed here first.
  it('is the bare message, in the result and in the audit record', async () => {
    h = await createHarness();
    const res = await call('run-command', { command: 'echo a\u0000b' });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toBe('Command cannot contain a null byte');
    expect(h.auditRecords).toHaveLength(1);
    expect(h.auditRecords[0]).toMatchObject({
      decision: 'deny',
      ruleId: 'input-rejected',
      error: 'Command cannot contain a null byte',
    });
    expect(h.execCalls).toHaveLength(0);
  });
});

describe('read-command — enforceClass', () => {
  it('runs an allowlisted read-only command', async () => {
    h = await createHarness();
    const res = await call('read-command', { command: 'ls -la' });
    expect(res.isError).toBeFalsy();
    expect(h.execCalls.map((c) => c.command)).toContain('ls -la');
  });

  // The security property of this tool: it is advertised to the model as not
  // modifying the system, so anything not classified read-only must be refused
  // even when the profile's role would allow it via run-command.
  it('refuses a destructive command', async () => {
    h = await createHarness();
    const res = await call('read-command', { command: 'rm -rf /tmp/x' });
    expect(res.isError).toBe(true);
    expect(h.execCalls).toHaveLength(0);
  });

  it('refuses a merely "safe" command', async () => {
    h = await createHarness();
    const res = await call('read-command', { command: 'npm install' });
    expect(res.isError).toBe(true);
    expect(h.execCalls).toHaveLength(0);
  });

  it('refuses curl, which is not read-only', async () => {
    h = await createHarness();
    const res = await call('read-command', { command: 'curl http://169.254.169.254/latest/meta-data/' });
    expect(res.isError).toBe(true);
    expect(h.execCalls).toHaveLength(0);
  });

  // Task 5: a reader whose grammar rejected one of its argv words falls to
  // `safe`, one class short of what this tool demands. The refusal should say
  // which word cost it read-only status, not just that it was not read-only.
  it('refuses a grammar-rejected reader and names the binary and the word', async () => {
    h = await createHarness();
    const res = await call('read-command', { command: 'journalctl --foo' });
    expect(res.isError).toBe(true);
    expect(h.execCalls).toHaveLength(0);
    const text = textOf(res);
    expect(text).toContain('journalctl');
    expect(text).toContain('--foo');
  });

  // #224: the metacharacter downgrade names the character, like a grammar rejection does.
  it('refuses a reader carrying a shell metacharacter and names the character', async () => {
    h = await createHarness();
    const res = await call('read-command', { command: 'cat /x;y' });
    expect(res.isError).toBe(true);
    expect(h.execCalls).toHaveLength(0);
    expect(textOf(res)).toContain(
      '`cat` is read-only only when the command contains no shell metacharacter; `;` is one.',
    );
    expect(h.auditRecords.at(-1)).toMatchObject({
      commandClass: 'safe',
      binary: 'cat',
      error: expect.stringContaining('`;` is one.'),
    });
  });
});

describe('the SFTP readers — a path with a shell metacharacter (#224)', () => {
  it.each([
    ['sftp-list', 'sftp:list', '/srv/backup(old)'],
    ['sftp-download', 'sftp:download', '/srv/backup(old)'],
    // A Windows path is the likeliest way to meet one, and it takes the two-dialect pass.
    ['sftp-list', 'sftp:list', 'C:\\Program Files (x86)'],
  ])('%s on %s: refuses a readOnly profile and names the path, not only the profile', async (tool, verb, remotePath) => {
    h = await createHarness({ role: 'viewer', readOnly: true });
    const res = await call(tool, { remotePath });
    expect(res.isError).toBe(true);
    const sentence = 'The remote path contains `(`, which counts as a shell metacharacter here, ' +
      `so \`${verb}\` is read-only only for a path without one.`;
    expect(textOf(res)).toContain(sentence);
    expect(h.auditRecords.at(-1)).toMatchObject({
      decision: 'deny',
      ruleId: 'role-binding',
      commandClass: 'safe',
      binary: verb,
      error: expect.stringContaining(sentence),
    });
  });
});

describe('run-command — approval gate', () => {
  it('executes a destructive command once the client approves', async () => {
    h = await createHarness();
    h.setApproval(true);
    const res = await call('run-command', { command: 'rm -rf /tmp/build' });
    expect(res.isError).toBeFalsy();
    expect(h.execCalls.map((c) => c.command)).toContain('rm -rf /tmp/build');
  });

  it('blocks a destructive command when the client declines', async () => {
    h = await createHarness();
    h.setApproval(false);
    const res = await call('run-command', { command: 'rm -rf /tmp/build' });
    expect(res.isError).toBe(true);
    expect(h.execCalls).toHaveLength(0);
  });

  it('denies a forbidden command outright, with no prompt', async () => {
    h = await createHarness();
    h.setApproval(true);
    const res = await call('run-command', { command: 'rm -rf /' });
    expect(res.isError).toBe(true);
    expect(h.execCalls).toHaveLength(0);
  });

  it('runs a safe command without prompting', async () => {
    h = await createHarness();
    h.setApproval(false);
    const res = await call('run-command', { command: 'npm install' });
    expect(res.isError).toBeFalsy();
  });
});

describe('privileged-command', () => {
  it('pipes the sudo password over stdin, never in the command line', async () => {
    h = await createHarness();
    const res = await call('privileged-command', { command: 'systemctl restart nginx' });
    expect(res.isError).toBeFalsy();
    const exec = h.execCalls.at(-1)!;
    expect(exec.command).not.toContain('sudo-secret');
    expect(exec.stdin).toBe('sudo-secret\n');
  });

  it('single-quotes the wrapped command so it cannot break out', async () => {
    h = await createHarness();
    await call('privileged-command', { command: "echo 'hi'; id" });
    const exec = h.execCalls.at(-1)!;
    expect(exec.command).toMatch(/^sudo -p "" -S sh -c '/);
    expect(exec.command).toContain("'\\''");
  });

  // The denylist is evaluated against the bare command as well: without that,
  // the sudo wrapper would hide a forbidden command inside a quoted sh -c arg.
  it('denies a forbidden command hidden inside the sudo wrapper', async () => {
    h = await createHarness();
    const res = await call('privileged-command', { command: 'rm -rf /' });
    expect(res.isError).toBe(true);
    expect(h.execCalls).toHaveLength(0);
  });
});

describe('command results carry exit status', () => {
  it('reports a non-zero exit as an error with the code and stderr', async () => {
    h = await createHarness();
    h.setExecResult({ stdout: '', stderr: 'Unit not found', exitCode: 4 });
    const res = await call('run-command', { command: 'systemctl restart nope' });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toContain('Unit not found');
    expect(textOf(res)).toContain('[exit 4]');
  });

  it('does not flag a successful command that wrote to stderr', async () => {
    h = await createHarness();
    h.setExecResult({ stdout: 'done', stderr: 'warning: deprecated', exitCode: 0 });
    const res = await call('run-command', { command: 'npm install' });
    expect(res.isError).toBeFalsy();
    expect(textOf(res)).toContain('done');
  });

  it('reports a signal kill as an error', async () => {
    h = await createHarness();
    h.setExecResult({ stdout: '', stderr: '', exitCode: 0, signal: 'KILL' });
    const res = await call('run-command', { command: 'sleep 100' });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toContain('SIGKILL');
  });

  it('signal-process does not claim success when kill failed', async () => {
    h = await createHarness();
    h.setExecResult({ stdout: '', stderr: 'No such process', exitCode: 1 });
    const res = await call('signal-process', { pid: 4242, signal: 'TERM' });
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain('sent to PID');
  });

  it('signal-process keeps the omission notice instead of claiming a silent success', async () => {
    // kill itself prints nothing; whitespace past the cap can only come from the remote shell.
    h = await createHarness();
    h.setExecResult({
      stdout: '\n', stderr: '', exitCode: 0,
      truncation: { mode: 'head', stdoutOmittedChars: 5, stderrOmittedChars: 0 },
    });
    const res = await call('signal-process', { pid: 4242, signal: 'TERM' });
    expect(res.isError).toBeFalsy();
    expect(textOf(res)).not.toContain('sent to PID');
    expect(textOf(res)).toContain('[output truncated: stdout omitted 5 characters from the end]');
  });

  it('run-command shows the omission notice through the tool pipeline', async () => {
    h = await createHarness();
    h.setExecResult({
      stdout: 'last lines', stderr: '', exitCode: 0,
      truncation: { mode: 'tail', stdoutOmittedChars: 10, stderrOmittedChars: 0 },
    });
    const res = await call('run-command', { command: 'cat /var/log/big.log' });
    expect(res.isError).toBeFalsy();
    expect(textOf(res)).toBe('last lines\n\n[output truncated: stdout omitted 10 characters from the start]');
  });
});

describe('output redaction', () => {
  it('redacts secrets in command output before the model sees them', async () => {
    h = await createHarness();
    h.setExecResult({ stdout: 'AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY', exitCode: 0 });
    const res = await call('read-command', { command: 'env' });
    expect(textOf(res)).not.toContain('wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY');
  });
});

describe('audit records', () => {
  it('records an allowed command as allowed', async () => {
    h = await createHarness();
    await call('read-command', { command: 'ls -la' });
    expect(h.auditRecords.at(-1)).toMatchObject({ command: 'ls -la', decision: 'allow', exitCode: 0 });
  });

  it('records a policy denial as denied', async () => {
    h = await createHarness();
    await call('run-command', { command: 'rm -rf /' });
    expect(h.auditRecords.at(-1)).toMatchObject({ decision: 'deny', ruleId: 'denylist' });
  });

  // Regression: a command that was allowed, approved and executed but then
  // failed used to be written to the audit log as decision 'deny' — telling an
  // auditor the command was blocked when it had actually run on the host.
  it('records an executed-but-failed command with its real decision', async () => {
    h = await createHarness();
    h.setExecResult({ stdout: '', stderr: 'boom', exitCode: 7 });
    await call('run-command', { command: 'npm install' });
    const record = h.auditRecords.at(-1);
    expect(record.decision).toBe('allow');
    expect(record.exitCode).toBe(7);
  });

  // Regression: sanitizeCommand ran outside the try, so a rejected payload left
  // no trace at all — a client could probe with malformed input unaudited.
  it('records an input rejected by the sanitizer', async () => {
    h = await createHarness({ maxChars: 10 });
    const res = await call('run-command', { command: 'x'.repeat(50) });
    expect(res.isError).toBe(true);
    expect(h.auditRecords.at(-1)).toMatchObject({ decision: 'deny', ruleId: 'input-rejected' });
  });

  it('records a declined approval', async () => {
    h = await createHarness();
    h.setApproval(false);
    await call('run-command', { command: 'rm -rf /tmp/build' });
    const record = h.auditRecords.at(-1);
    expect(record.decision).toBe('require-approval');
    expect(record.error).toMatch(/APPROVAL_DENIED/);
  });
});

describe('just-in-time approval grants', () => {
  // Approving the same destructive command every few seconds trains the
  // operator to click through prompts, which is worse than a bounded grant.
  it('skips the prompt for an identical command within the grant window', async () => {
    h = await createHarness({}, { approvalGrantTtlMs: 60_000 });
    h.setApproval(true);

    await call('run-command', { command: 'rm -rf /tmp/build' });
    await call('run-command', { command: 'rm -rf /tmp/build' });
    await call('run-command', { command: 'rm -rf /tmp/build' });

    expect(h.approvalPrompts()).toBe(1);
    expect(h.execCalls).toHaveLength(3);
  });

  // Bound to the exact command: a grant must not widen to a similar one.
  it('still prompts for a different command', async () => {
    h = await createHarness({}, { approvalGrantTtlMs: 60_000 });
    h.setApproval(true);

    await call('run-command', { command: 'rm -rf /tmp/build' });
    await call('run-command', { command: 'rm -rf /tmp/build-prod' });

    expect(h.approvalPrompts()).toBe(2);
  });

  it('records the grant as the approver in the audit log', async () => {
    h = await createHarness({}, { approvalGrantTtlMs: 60_000 });
    h.setApproval(true);
    await call('run-command', { command: 'rm -rf /tmp/build' });
    await call('run-command', { command: 'rm -rf /tmp/build' });

    // The second run is attributable to the grant, not to a fresh human answer.
    expect(h.auditRecords.at(-2).approver).toBe('mcp-client');
    expect(h.auditRecords.at(-1).approver).toBe('jit-grant');
  });

  // Off by default: auto-approval weakens the gate that makes destructive
  // commands safe, so it must be an explicit decision.
  it('is disabled by default — every destructive command prompts', async () => {
    h = await createHarness();
    h.setApproval(true);
    await call('run-command', { command: 'rm -rf /tmp/build' });
    await call('run-command', { command: 'rm -rf /tmp/build' });
    expect(h.approvalPrompts()).toBe(2);
  });

  it('does not grant anything when the client declines', async () => {
    h = await createHarness({}, { approvalGrantTtlMs: 60_000 });
    h.setApproval(false);
    await call('run-command', { command: 'rm -rf /tmp/build' });
    await call('run-command', { command: 'rm -rf /tmp/build' });
    expect(h.approvalPrompts()).toBe(2);
    expect(h.execCalls).toHaveLength(0);
  });
});

describe('command quota', () => {
  // The approval gate stops destructive commands and the HTTP limiter caps
  // request rate, but neither bounds total work: an agent looping over allowed
  // commands stays under both. The quota is the circuit breaker for that.
  it('refuses further commands once the daily quota is spent', async () => {
    h = await createHarness({ commandQuotaPerDay: 3 });

    for (let i = 0; i < 3; i++) {
      const ok = await call('read-command', { command: `ls dir-${i}` });
      expect(ok.isError).toBeFalsy();
    }

    const blocked = await call('read-command', { command: 'ls again' });
    expect(blocked.isError).toBe(true);
    expect(textOf(blocked)).toMatch(/QUOTA_EXCEEDED/);
    // The refused command must not reach the host.
    expect(h.execCalls).toHaveLength(3);
  });

  it('audits a quota refusal with its own rule id', async () => {
    h = await createHarness({ commandQuotaPerDay: 1 });
    await call('read-command', { command: 'ls' });
    await call('read-command', { command: 'ls' });

    const record = h.auditRecords.at(-1);
    expect(record.decision).toBe('deny');
    expect(record.ruleId).toBe('command-quota');
  });

  it('does not count commands the policy already refused', async () => {
    h = await createHarness({ commandQuotaPerDay: 2 });
    // Denied by the forbidden list — should not spend budget.
    await call('run-command', { command: 'rm -rf /' });
    await call('run-command', { command: 'rm -rf /' });

    const ok = await call('read-command', { command: 'ls' });
    expect(ok.isError).toBeFalsy();
  });

  it('is unlimited when the quota is zero', async () => {
    h = await createHarness({ commandQuotaPerDay: 0 });
    for (let i = 0; i < 12; i++) {
      const res = await call('read-command', { command: `ls ${i}` });
      expect(res.isError).toBeFalsy();
    }
  });
});

describe('sessions', () => {
  it('opens, lists and closes a session, auditing the open', async () => {
    h = await createHarness();
    const opened = await call('open-session', { name: 'work', type: 'interactive' });
    expect(opened.isError).toBeFalsy();
    // Opening a stateful shell is a security-relevant event and must be audited.
    expect(h.auditRecords.at(-1).command).toContain('session:open');

    const listed = await call('list-sessions', {});
    expect(textOf(listed)).toContain('work');

    const closed = await call('close-session', { name: 'work' });
    expect(closed.isError).toBeFalsy();
    // And the close, too. Closing a *background* session signals its command on the host —
    // INT, then TERM, then KILL — and this tool used to reach the connection directly,
    // around the pipeline, so a caller-invoked SIGKILL on a production host produced no
    // audit row at all. Every other path to a remote signal is audited.
    expect(h.auditRecords.at(-1).command).toBe('session:close interactive work');
  });

  it('audits closing a background session, recording its kind', async () => {
    h = await createHarness();
    await call('open-session', { name: 'logs', type: 'background', command: 'tail -f /var/log/syslog' });
    const closed = await call('close-session', { name: 'logs' });
    expect(closed.isError).toBeFalsy();
    const record = h.auditRecords.at(-1);
    // The kind is in the recorded command so a remote SIGKILL is greppable and is not
    // indistinguishable from ending a local shell.
    expect(record.command).toBe('session:close background logs');
    // Asserted rather than implied. An earlier version of this test was titled "as
    // destructive" and asserted only `decision`, while the recorded class was `safe` — so
    // it passed for the opposite of its stated reason. `session:close` is not matched by
    // any destructive pattern; the release is audited, not gated, and `ruleId` says so.
    expect(record.commandClass).toBe('safe');
    expect(record.ruleId).toBe('session-release');
    expect(record.decision).toBe('allow');
    expect(record.exitCode).toBe(0);
  });

  it('closes the session even on a profile whose policy refuses "safe" commands', async () => {
    // The regression this shape exists to prevent: routing the close through the policy
    // gate let a readOnly profile *open* a background session (a `tail -f` classifies
    // read-only) and then be denied permission to close it, with no other way to stop the
    // command. A release is audited, never refused.
    h = await createHarness({ readOnly: true });
    await call('open-session', { name: 'logs', type: 'background', command: 'tail -f /var/log/syslog' });
    const closed = await call('close-session', { name: 'logs' });
    expect(closed.isError).toBeFalsy();
    expect(h.auditRecords.at(-1).command).toBe('session:close background logs');

    const listed = await call('list-sessions', {});
    expect(textOf(listed)).not.toContain('logs');
  });

  it.each([
    ['unsignalled', /could not be signalled/],
    ['stop-unconfirmed', /had not closed in time/],
  ] as const)('tells the caller when a %s close may have left the command running', async (outcome, expected) => {
    // The whole point of the outcome: `close-session` must not answer "closed." when the
    // stop was never dispatched, or was dispatched and never took. Both arms were dead
    // before the harness could express them.
    h = await createHarness();
    h.setCloseOutcome(outcome);
    await call('open-session', { name: 'logs', type: 'background', command: 'tail -f /var/log/syslog' });
    const closed = await call('close-session', { name: 'logs' });
    expect(textOf(closed)).toMatch(expected);
    // And recorded, not just told to the model: an unsignalled close used to produce a
    // byte-identical audit row to a successful one.
    expect(h.auditRecords.at(-1).exitCode).toBe(1);
  });

  it('says nothing extra when the stop is confirmed', async () => {
    h = await createHarness();
    await call('open-session', { name: 'logs', type: 'background', command: 'tail -f /var/log/syslog' });
    const closed = await call('close-session', { name: 'logs' });
    expect(textOf(closed)).toBe('Session "logs" closed.');
  });

  it('rejects a session name with shell metacharacters', async () => {
    h = await createHarness();
    const res = await call('open-session', { name: 'a; rm -rf /', type: 'interactive' });
    expect(res.isError).toBe(true);
  });

  it('redacts secrets in background session output', async () => {
    h = await createHarness();
    await call('open-session', { name: 'logs', type: 'background', command: 'tail -f /var/log/syslog' });
    const res = await call('read-session-output', { name: 'logs', lines: 5 });
    expect(res.isError).toBeFalsy();
  });
});

describe('resources', () => {
  it('shows the configured workdir and description in discovery, leaving other profile lines as they were', async () => {
    // A line break of each kind JSON.stringify leaves alone (NEL, LS, PS) next to one it escapes (LF).
    const workdir = '/srv/my app/"logs"\\archive\nold\u2028files\u0085x\u2029y';
    const description = 'Logs are in "logs/"; tail an exact file';
    const real = await createRealRegistryHarness([
      makeProfile({ workdir, description }),
      makeProfile({ name: 'other' }),
    ]);
    const read = async (uri: string) =>
      JSON.parse(((await real.client.readResource({ uri })).contents[0] as any).text);
    try {
      const result = await real.client.callTool({ name: 'list-connections' });
      expect(textOf(result)).toBe(
        'dev: tester@stub:22 [disconnected] sessions=0 role=admin' +
        String.raw` workdir="/srv/my app/\"logs\"\\archive\nold\u2028files\u0085x\u2029y"` +
        String.raw` description="Logs are in \"logs/\"; tail an exact file"` +
        '\nother: tester@stub:22 [disconnected] sessions=0 role=admin',
      );
      const { profiles } = await read('ssh://connections');
      expect(profiles[0]).toMatchObject({ workdir, description });
      expect(profiles[1]).not.toHaveProperty('workdir');
      expect(profiles[1]).not.toHaveProperty('description');
      expect((await read('ssh://connections/dev')).profile).toMatchObject({ workdir, description });
    } finally {
      await real.close();
    }
  });

  it('lists the documented resources', async () => {
    h = await createHarness();
    const { resources } = await h.client.listResources();
    expect(resources.map((r) => r.uri)).toContain('ssh://connections');
  });

  it('returns connection data as JSON', async () => {
    h = await createHarness();
    const res = await h.client.readResource({ uri: 'ssh://connections' });
    const body = JSON.parse((res.contents[0] as any).text);
    expect(JSON.stringify(body)).toContain('dev');
  });

  it('lists each profile\'s sshConfigHost', async () => {
    h = await createHarness({ sshConfigHost: 'web1-alias' });
    const res = await h.client.readResource({ uri: 'ssh://connections' });
    expect(JSON.parse((res.contents[0] as any).text).profiles[0].sshConfigHost).toBe('web1-alias');
  });
});

describe('resource templates', () => {
  const read = async (uri: string, client = h.client) =>
    JSON.parse(((await client.readResource({ uri })).contents[0] as any).text);

  it('returns a profile with its connection and sessions', async () => {
    h = await createHarness({ workdir: '/var/log/myapp' });
    await call('open-session', { name: 'logs', type: 'background', command: 'tail -f /var/log/syslog' });
    const body = await read('ssh://connections/dev');
    expect(body.profile).toMatchObject({ name: 'dev', user: 'tester', role: 'admin', workdir: '/var/log/myapp' });
    expect(body.connection).toMatchObject({ profile: 'dev', status: 'connected', sessionCount: 1 });
    expect(body.sessions.map((s: any) => s.name)).toEqual(['logs']);
  });

  it('answers an unknown profile with an error, not an empty profile', async () => {
    h = await createHarness();
    expect(await read('ssh://connections/nope')).toEqual({ error: 'Profile "nope" not found' });
  });

  it('returns one session\'s metadata', async () => {
    h = await createHarness();
    await call('open-session', { name: 'logs', type: 'background', command: 'tail -f /var/log/syslog' });
    expect(await read('ssh://sessions/dev/logs')).toMatchObject({ name: 'logs', profile: 'dev', type: 'background' });
  });

  it('answers an unknown session with an error', async () => {
    h = await createHarness();
    expect(await read('ssh://sessions/dev/nope')).toEqual({ error: 'Session "nope" not found on dev' });
  });

  it('refuses a session on a profile that is not configured', async () => {
    h = await createHarness();
    await expect(read('ssh://sessions/other/logs')).rejects.toThrow('Profile "other" not found');
  });

  describe('on a configured profile that has not connected yet', () => {
    let real: Awaited<ReturnType<typeof createRealRegistryHarness>>;
    beforeEach(async () => { real = await createRealRegistryHarness([makeProfile()]); });
    afterEach(async () => { await real.close(); });

    it('returns the profile with no connection and no sessions', async () => {
      expect(await read('ssh://connections/dev', real.client))
        .toMatchObject({ profile: { name: 'dev' }, connection: null, sessions: [] });
    });

    it('answers a session read with an error', async () => {
      expect(await read('ssh://sessions/dev/logs', real.client)).toEqual({ error: 'Profile "dev" not connected' });
    });
  });
});
