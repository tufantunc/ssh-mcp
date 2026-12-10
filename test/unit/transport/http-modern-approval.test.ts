import { describe, it, expect, afterEach, vi } from 'vitest';
import type { Server } from 'node:http';
import * as httpModule from 'node:http';
import { McpServer } from '@modelcontextprotocol/server';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { startHttpServer } from '../../../src/transport/http.js';
import { registerTools } from '../../../src/tools/registry.js';
import { PolicyEngine, DEFAULT_RULES } from '../../../src/policy/engine.js';
import { ApprovalState } from '../../../src/guard/approval-state.js';
import { ApprovalGrants } from '../../../src/guard/approval-grants.js';
import { CommandQuota } from '../../../src/policy/quota.js';
import { makeProfile } from '../../fixtures/profile.js';

/**
 * The whole 2026-07-28 HTTP path in process: classification, per-request
 * server, signed requestState, auto-fulfilled `input_required`, audit and the
 * actual (stubbed) command. The Docker e2e repeats this against a real host;
 * this is the version that runs everywhere, including on a laptop without
 * containers.
 */
const BEARER = 'modern-http-bearer';

interface World {
  httpServer: Server;
  prompts: string[];
  execCalls: string[];
  records: any[];
  quota: CommandQuota;
  /** The abort signal each exec was handed, in call order. */
  signals: AbortSignal[];
  /** When set, exec waits for its abort signal instead of answering. */
  holdExec: boolean;
  readonly accept: boolean;
  setAccept(value: boolean): void;
}

async function startWorld(
  port: number,
  opts: { modernFactory?: () => McpServer } = {},
): Promise<World> {
  // A real quota, so a slot spent on the pending round would show in `used`.
  const profile = makeProfile({ name: 'admin', approvalPolicy: 'ask-destructive', commandQuotaPerDay: 10 });
  const prompts: string[] = [];
  const execCalls: string[] = [];
  const records: any[] = [];
  const signals: AbortSignal[] = [];
  const control = { holdExec: false };
  let accept = true;

  const conn = {
    profile,
    async exec(command: string, opts: { abortSignal?: AbortSignal } = {}) {
      execCalls.push(command);
      if (opts.abortSignal) signals.push(opts.abortSignal);
      if (control.holdExec) {
        await new Promise<void>((resolve) => opts.abortSignal?.addEventListener('abort', () => resolve()));
      }
      return { stdout: `ran ${command}`, stderr: '', exitCode: 0, durationMs: 1, profile: profile.name };
    },
    getSudoPassword: () => undefined,
    getSession: () => undefined,
    listSessions: () => [],
    toInfo: () => ({
      profile: profile.name, host: profile.host, port: profile.port, user: profile.user,
      status: 'connected', sessionCount: 0, activeChannels: 0,
    }),
  };
  const registry: any = {
    getOrCreate: async () => conn,
    get: () => conn,
    getProfile: () => profile,
    listAllProfiles: () => [profile],
    listConnections: () => [conn.toInfo()],
    currentDefaults: () => ({ approvalGrantTtlMs: 0 }),
    generation: 0,
    liveConnections: () => [conn],
  };
  const audit: any = { record: async (record: any) => { records.push(record); } };
  const approvalState = new ApprovalState();
  const grants = new ApprovalGrants(() => 60_000, () => 0);
  const quota = new CommandQuota();

  const makeServer = () => {
    const server = new McpServer(
      { name: 'modern-http-test', version: '0.0.0' },
      {
        capabilities: { tools: {}, resources: {} },
        inputRequired: { legacyShim: false },
        requestState: { verify: approvalState.verify },
      },
    );
    registerTools(server, registry, new PolicyEngine(DEFAULT_RULES), audit, {
      approvalState, grants, quota,
    });
    return server;
  };

  const httpServer = await startHttpServer(makeServer, {
    port,
    host: '127.0.0.1',
    bearerToken: BEARER,
    authFailureLimit: 0,
    registry,
    createModernMcpServer: opts.modernFactory ?? makeServer,
  });

  return {
    httpServer,
    prompts,
    execCalls,
    records,
    quota,
    signals,
    get holdExec() { return control.holdExec; },
    set holdExec(value: boolean) { control.holdExec = value; },
    get accept() { return accept; },
    setAccept(value: boolean) { accept = value; },
  };
}

const MODERN_META = {
  'io.modelcontextprotocol/protocolVersion': '2026-07-28',
  'io.modelcontextprotocol/clientInfo': { name: 'gateway-shape', version: '0' },
  'io.modelcontextprotocol/clientCapabilities': { elicitation: {} },
};

/** A raw modern POST, the shape a stateless gateway sends (no session, no SDK). */
function modernPost(
  port: number,
  id: number,
  method: string,
  params: Record<string, unknown>,
  opts: { omitName?: boolean } = {},
): Promise<{ status: number; headers: httpModule.IncomingHttpHeaders; body: string }> {
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id,
    method,
    params: { ...params, _meta: MODERN_META },
  });
  return new Promise((resolve, reject) => {
    const req = httpModule.request({
      hostname: '127.0.0.1',
      port,
      path: '/',
      method: 'POST',
      agent: false,
      headers: {
        authorization: `Bearer ${BEARER}`,
        accept: 'application/json, text/event-stream',
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body),
        'mcp-protocol-version': '2026-07-28',
        'mcp-method': method,
        ...(method === 'tools/call' && !opts.omitName ? { 'mcp-name': String(params.name) } : {}),
      },
    }, (res) => {
      let data = '';
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => resolve({ status: res.statusCode || 0, headers: res.headers, body: data }));
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end(body);
  });
}

function frameOf(body: string): any {
  if (!body.includes('data:')) return JSON.parse(body);
  const data = body.split('\n').filter((line) => line.startsWith('data:')).pop();
  return JSON.parse(data!.slice(5));
}

function connect(world: World, mode: 'legacy' | 'auto', port: number): Promise<Client> {
  const client = new Client(
    { name: `http-${mode}`, version: '0.0.0' },
    { capabilities: { elicitation: {} }, versionNegotiation: { mode } },
  );
  client.setRequestHandler('elicitation/create', async (req: any) => {
    world.prompts.push(req.params.message);
    return world.accept
      ? { action: 'accept', content: { confirm: true } }
      : { action: 'decline' };
  });
  const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/`), {
    requestInit: { headers: { authorization: `Bearer ${BEARER}` } },
  });
  return client.connect(transport).then(() => client);
}

describe('HTTP 2026-07-28 approvals', () => {
  let world: World | undefined;
  afterEach(async () => {
    if (!world) return;
    const server = world.httpServer;
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      (server as any).closeAllConnections?.();
    });
    world = undefined;
  });

  it('runs a destructive command after the client fulfils input_required', async () => {
    world = await startWorld(18434);
    world.setAccept(true);
    const client = await connect(world, 'auto', 18434);

    try {
      expect(client.getNegotiatedProtocolVersion()).toBe('2026-07-28');
      const res: any = await client.callTool({
        name: 'run-command', arguments: { command: 'rm -rf /tmp/modern-http' },
      });

      expect(res.isError).toBeFalsy();
      expect(JSON.stringify(res.content)).toContain('ran rm -rf /tmp/modern-http');
      expect(world.execCalls).toEqual(['rm -rf /tmp/modern-http']);
      expect(world.prompts).toHaveLength(1);
      expect(world.prompts[0]).toContain('rm -rf /tmp/modern-http');

      expect(world.records).toHaveLength(2);
      expect(world.records[0]).toMatchObject({ decision: 'require-approval' });
      expect(world.records[0].approver).toBeUndefined();
      expect(world.records[1]).toMatchObject({ decision: 'require-approval', approver: 'mcp-client' });
      // Two rounds, one command: the input_required round spent no quota slot.
      expect(world.quota.used('admin')).toBe(1);

      // The second identical call reuses the grant: it was recorded on the
      // per-request server the retry landed on, and the next request built a
      // fresh one, so this only passes because the grant store is process-wide.
      await client.callTool({
        name: 'run-command', arguments: { command: 'rm -rf /tmp/modern-http' },
      });
      expect(world.prompts).toHaveLength(1);
      expect(world.execCalls).toEqual(['rm -rf /tmp/modern-http', 'rm -rf /tmp/modern-http']);
    } finally {
      await client.close();
    }
  }, 30000);

  it('refuses on decline and never runs the command', async () => {
    world = await startWorld(18435);
    world.setAccept(false);
    const client = await connect(world, 'auto', 18435);

    try {
      const res: any = await client.callTool({
        name: 'run-command', arguments: { command: 'rm -rf /tmp/modern-http-declined' },
      });

      expect(res.isError).toBe(true);
      expect(JSON.stringify(res.content)).toContain('APPROVAL_DENIED');
      expect(world.execCalls).toEqual([]);
    } finally {
      await client.close();
    }
  }, 30000);

  it('refuses a modern client that did not declare elicitation, with an audit record', async () => {
    world = await startWorld(18437);
    const client = new Client(
      { name: 'http-no-elicitation', version: '0.0.0' },
      { capabilities: {}, versionNegotiation: { mode: 'auto' } },
    );
    const transport = new StreamableHTTPClientTransport(new URL('http://127.0.0.1:18437/'), {
      requestInit: { headers: { authorization: `Bearer ${BEARER}` } },
    });

    try {
      await client.connect(transport);
      const res: any = await client.callTool({
        name: 'run-command', arguments: { command: 'rm -rf /tmp/modern-http-no-elicitation' },
      });

      expect(res.isError).toBe(true);
      expect(JSON.stringify(res.content)).toContain('APPROVAL_UNAVAILABLE');
      expect(world.execCalls).toEqual([]);
      expect(world.prompts).toEqual([]);
      expect(world.records).toHaveLength(1);
      // The audit keeps the policy decision that led here (`require-approval`)
      // and records the gate's refusal in `error`, exactly as the 2025 path does.
      expect(world.records[0]).toMatchObject({ decision: 'require-approval', ruleId: 'approval-policy' });
      expect(world.records[0].error).toContain('APPROVAL_UNAVAILABLE');
    } finally {
      await client.close();
    }
  }, 30000);

  it('answers a sessionless gateway-shaped tools/call with input_required and runs on the retry', async () => {
    world = await startWorld(18438);
    world.setAccept(true);
    const params = {
      name: 'run-command',
      arguments: { command: 'rm -rf /tmp/gateway-modern' },
    };

    const first = await modernPost(18438, 1, 'tools/call', params);
    expect(first.status).toBe(200);
    // The gateway's defining property: nothing session-shaped comes back.
    expect(first.headers['mcp-session-id']).toBeUndefined();
    const firstFrame = frameOf(first.body);
    expect(firstFrame.result?.resultType).toBe('input_required');
    expect(firstFrame.result?.inputRequests?.approval?.params?.message)
      .toContain('rm -rf /tmp/gateway-modern');
    const state = firstFrame.result?.requestState;
    expect(typeof state).toBe('string');

    const retry = await modernPost(18438, 2, 'tools/call', {
      ...params,
      requestState: state,
      inputResponses: {
        approval: { action: 'accept', content: { confirm: true } },
      },
    });
    const retryFrame = frameOf(retry.body);
    expect(retryFrame.result?.resultType).not.toBe('input_required');
    expect(JSON.stringify(retryFrame.result?.content)).toContain('ran rm -rf /tmp/gateway-modern');
    expect(world.execCalls).toEqual(['rm -rf /tmp/gateway-modern']);

    const records = world.records;
    expect(records[0]).toMatchObject({ decision: 'require-approval' });
    expect(records[0].approver).toBeUndefined();
    expect(records.at(-1)).toMatchObject({ decision: 'require-approval', approver: 'mcp-client' });
  }, 30000);

  it('enforces the standard headers on the modern path', async () => {
    world = await startWorld(18439);
    const res = await modernPost(18439, 1, 'tools/call', {
      name: 'run-command', arguments: { command: 'rm -rf /tmp/no-name' },
    }, { omitName: true });

    expect(res.status).toBe(400);
    expect(world.execCalls).toEqual([]);
  }, 30000);

  it('answers 500 when the modern server factory throws', async () => {
    world = await startWorld(18440, {
      modernFactory: () => { throw new Error('factory boom'); },
    } as any);
    const res = await modernPost(18440, 1, 'server/discover', {});
    expect(res.status).toBe(500);
  }, 30000);

  it('aborts an in-flight modern request when the HTTP server shuts down', async () => {
    world = await startWorld(18441);
    world.holdExec = true;
    const inFlight = modernPost(18441, 1, 'tools/call', {
      name: 'run-command', arguments: { command: 'ls /tmp' },
    }).catch(() => undefined);
    await vi.waitFor(() => expect(world!.signals).toHaveLength(1));

    const server = world.httpServer;
    const closed = new Promise<void>((resolve) => server.close(() => resolve()));
    server.closeAllConnections();
    await vi.waitFor(() => expect(world!.signals[0].aborted).toBe(true));
    await closed;
    await inFlight;
    world = undefined;
  }, 30000);

  it('keeps the 2025-era path on elicitInput next to it', async () => {
    world = await startWorld(18436);
    const client = await connect(world, 'legacy', 18436);

    try {
      expect(client.getNegotiatedProtocolVersion()).toBe('2025-11-25');
      const res: any = await client.callTool({
        name: 'run-command', arguments: { command: 'rm -rf /tmp/legacy-http' },
      });

      expect(res.isError).toBeFalsy();
      // A 2025-era connection must never see an input_required result. The SDK
      // would reject one with "no input_required vocabulary" (legacyShim is
      // off), so reaching this assertion with a normal CallToolResult is the
      // wire-shape guarantee the maintainer asked for.
      expect((res as any).resultType).toBeUndefined();
      expect(world.execCalls).toEqual(['rm -rf /tmp/legacy-http']);
      expect(world.prompts).toEqual([expect.stringContaining('rm -rf /tmp/legacy-http')]);
    } finally {
      await client.close();
    }
  }, 30000);
});
