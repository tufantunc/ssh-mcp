import { McpServer } from '@modelcontextprotocol/server';
import { Client, InMemoryTransport, type ClientCapabilities } from '@modelcontextprotocol/client';
import { registerTools, registerResources } from '../../../src/tools/registry.js';
import { ApprovalState } from '../../../src/guard/approval-state.js';
import { PolicyEngine, DEFAULT_RULES, type PolicyRules } from '../../../src/policy/engine.js';
import { AuditStore } from '../../../src/audit/store.js';
import type { CommandResult, Profile } from '../../../src/types.js';
import type { CloseOutcome } from '../../../src/ssh/session.js';
import { ConnectionRegistry } from '../../../src/ssh/connection-registry.js';
import { OperatorError } from '../../../src/errors.js';
import { defaultsFromArgv } from '../../../src/cli.js';
import type { ToolDeps } from '../../../src/tools/pipeline.js';
import { makeProfile } from '../../fixtures/profile.js';

/**
 * `approvalGrantTtlMs` is a config default, read live from the registry; it is accepted
 * here and served from the stub registry's `currentDefaults()`.
 */
type ToolOpts = Omit<ToolDeps, 'server' | 'registry' | 'policy' | 'audit'> & { approvalGrantTtlMs?: number };

/**
 * In-process MCP client + server over InMemoryTransport, with the SSH layer
 * stubbed. The point is the handler layer — enforceClass, the approval gate,
 * output redaction, exit-status reporting and audit records — which is where
 * every per-request security decision lives and which had no tests at all.
 */

export const testProfile: Profile = makeProfile();

export interface ExecCall {
  command: string;
  stdin?: string;
  /** What the exec path was asked to scrub from its progress notifications. */
  literalSecrets?: string[];
  /** The signal the handler layer passed down, so cancellation can be asserted. */
  abortSignal?: AbortSignal;
}

export interface Harness {
  client: Client;
  execCalls: ExecCall[];
  auditRecords: any[];
  /** What the stubbed exec returns; override per test. */
  setExecResult(result: Partial<CommandResult>): void;
  /** Make the stubbed exec throw this error, as a dropped connection does; `undefined` clears it. */
  setExecError(error: Error | undefined): void;
  /** Whether the client approves elicitation prompts. */
  setApproval(approve: boolean): void;
  /**
   * Hold the next exec inside the stub until the returned function is called,
   * so a test can abort the caller's request while the command is "running".
   */
  holdNextExec(): () => void;
  /** How many times the client was actually prompted. */
  approvalPrompts(): number;
  /**
   * What `closeSession` reports; override per test.
   *
   * Configurable because the stub used to return `void`, so `outcome === 'unsignalled'` was
   * never true and the branch that warns the caller a stop was not dispatched was dead in
   * every unit test — including the ones written to cover it.
   */
  setCloseOutcome(outcome: CloseOutcome): void;
  /** Every `openSession` call the tool layer made, options included. */
  openSessionCalls: any[];
  /**
   * The JSON-RPC id of every `tools/call` the server received, as it came off the wire,
   * in order. What the audit record's `mcpRequestId` has to equal: read here rather
   * than predicted, so a test of that field cannot just restate the code's own path.
   */
  toolCallIds: Array<string | number>;
  close(): Promise<void>;
}

export interface ClientOpts {
  /**
   * What the client declares. Defaults to elicitation support, the case most tests want;
   * pass `{}` for a client that cannot be asked, which is what makes the approval gate's
   * fail-closed path reachable through a real server rather than a mock.
   */
  capabilities?: ClientCapabilities;
}

export async function createHarness(
  overrides: Partial<Profile> = {},
  { approvalGrantTtlMs = 0, ...toolOpts }: ToolOpts = {},
  rules: PolicyRules = DEFAULT_RULES,
  { capabilities = { elicitation: {} } }: ClientOpts = {},
): Promise<Harness> {
  const profile: Profile = { ...testProfile, ...overrides };
  const execCalls: ExecCall[] = [];
  const openSessionCalls: any[] = [];
  const auditRecords: any[] = [];
  let approve = true;
  let closeOutcome: CloseOutcome = 'closed';
  let approvalPrompts = 0;
  let execResult: Partial<CommandResult> = {};
  let execError: Error | undefined;
  let heldExec: Promise<void> | undefined;
  let releaseHeldExec: (() => void) | undefined;

  const makeResult = (command: string): CommandResult => ({
    stdout: `stdout for ${command}`,
    stderr: '',
    exitCode: 0,
    durationMs: 1,
    profile: profile.name,
    ...execResult,
  });

  const sessions = new Map<string, any>();

  const conn: any = {
    profile,
    async exec(command: string, opts: any = {}) {
      execCalls.push({
        command, stdin: opts.stdin, literalSecrets: opts.literalSecrets, abortSignal: opts.abortSignal,
      });
      if (heldExec) await heldExec;
      if (execError) throw execError;
      // Mirrors the real exec path's progress callback, so a test can prove the
      // handler layer still routes the caller's progress token to the client.
      opts.onProgress?.(5, 'partial output');
      return makeResult(command);
    },
    getSudoPassword: () => 'sudo-secret',
    getSession: (name: string) => sessions.get(name),
    // Matches SSHConnection.listSessions(): Session objects, not SessionInfo —
    // the handler calls toInfo() itself.
    listSessions: () => [...sessions.values()],
    async openSession(opts: any) {
      const { name, type } = opts;
      // Recorded whole: the tool layer is the only place that decides whether a
      // per-call ttlMs reaches SessionManager, and a stub that destructured
      // `{ name, type }` could not tell the two apart.
      openSessionCalls.push(opts);
      const session = {
        toInfo: () => ({ id: name, name, profile: profile.name, type, status: 'active', createdAt: new Date(), lastActivity: new Date(), ttlMs: 1000 }),
        run: async (command: string) => { execCalls.push({ command }); return makeResult(command); },
        readOutput: () => 'session output line',
      };
      sessions.set(name, session);
      return session;
    },
    async closeSession(name: string): Promise<CloseOutcome> {
      sessions.delete(name);
      return closeOutcome;
    },
    toInfo: () => ({
      profile: profile.name, host: profile.host, port: profile.port, user: profile.user,
      status: 'connected', sessionCount: sessions.size, activeChannels: 0,
    }),
  };

  const registry: any = {
    getOrCreate: async () => conn,
    // As the real registry does: a name that is not configured is refused, not answered
    // with "no connection", which only a configured profile can have.
    get: (name?: string) => {
      if (name !== undefined && name !== profile.name) throw new OperatorError(`Profile "${name}" not found`);
      return conn;
    },
    getProfile: () => profile,
    listConnections: () => [conn.toInfo()],
    listAllProfiles: () => [profile],
    currentDefaults: () => ({ ...defaultsFromArgv({}), approvalGrantTtlMs }),
    generation: 0,
  };

  // Capture audit records instead of writing to disk.
  const audit = { record: async (r: any) => { auditRecords.push(r); } } as unknown as AuditStore;

  const approvalState = new ApprovalState();
  const server = new McpServer(
    { name: 'test', version: '0.0.0' },
    {
      capabilities: { tools: {}, resources: {} },
      inputRequired: { legacyShim: false },
      requestState: { verify: approvalState.verify },
    },
  );
  registerTools(server, registry, new PolicyEngine(rules), audit, { ...toolOpts, approvalState });
  registerResources(server, registry);

  const client = new Client({ name: 'test-client', version: '0.0.0' }, { capabilities });
  // Stand in for the human at the approval prompt — for a client that says it has one.
  if (capabilities.elicitation) {
    client.setRequestHandler('elicitation/create', async () => {
      approvalPrompts++;
      return approve ? { action: 'accept', content: { confirm: true } } : { action: 'decline' };
    });
  }

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  // Set before connect, which chains it ahead of the server's own handler.
  const toolCallIds: Array<string | number> = [];
  serverTransport.onmessage = (m: any) => {
    if (m?.method === 'tools/call' && m.id !== undefined) toolCallIds.push(m.id);
  };
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

  return {
    client,
    execCalls,
    openSessionCalls,
    auditRecords,
    toolCallIds,
    setExecResult(result) { execResult = result; },
    setExecError(error) { execError = error; },
    setApproval(value) { approve = value; },
    setCloseOutcome(outcome) { closeOutcome = outcome; },
    holdNextExec() {
      heldExec = new Promise<void>((resolve) => {
        releaseHeldExec = () => { heldExec = undefined; releaseHeldExec = undefined; resolve(); };
      });
      return () => releaseHeldExec?.();
    },
    approvalPrompts: () => approvalPrompts,
    async close() { await client.close(); await server.close(); },
  };
}

/**
 * The same handler layer, wired to a real `ConnectionRegistry` that has no profiles.
 *
 * A real registry rather than a stub, because the thing under test is the guard inside it
 * and a stub would only re-state the expectation. What this adds over the e2e probe is the
 * audit store: a refused tool call has to leave a record, and for eight of the eleven tools
 * it did not — the profile was resolved above `runAudited`'s try, so the `OperatorError`
 * escaped before `auditFailure` could see it, and an operator watching an unconfigured
 * server get probed saw an empty log rather than the probing.
 */
export async function createUnconfiguredHarness(): Promise<RealRegistryHarness> {
  return createRealRegistryHarness([]);
}

type RealRegistryHarness = Pick<Harness, 'client' | 'auditRecords' | 'close'>;

/**
 * The handler layer over a real `ConnectionRegistry` holding `profiles`, none of them
 * connected: the state every profile is in before its first use, which the stubbed
 * registry above cannot be in.
 */
export async function createRealRegistryHarness(profiles: Profile[]): Promise<RealRegistryHarness> {
  const auditRecords: any[] = [];
  const registry = new ConnectionRegistry({ defaults: defaultsFromArgv({}), profiles });
  const audit = { record: async (r: any) => { auditRecords.push(r); } } as unknown as AuditStore;

  const server = new McpServer(
    { name: 'test', version: '0.0.0' },
    { capabilities: { tools: {}, resources: {} } },
  );
  registerTools(server, registry, new PolicyEngine(DEFAULT_RULES), audit, {});
  registerResources(server, registry);

  const client = new Client({ name: 'test-client', version: '0.0.0' }, { capabilities: {} });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

  return {
    client,
    auditRecords,
    async close() { await client.close(); await server.close(); },
  };
}

/** Flatten a CallToolResult's text content. */
export function textOf(result: any): string {
  return (result.content ?? []).map((c: any) => c.text ?? '').join('\n');
}
