import { describe, it, expect, afterEach } from 'vitest';
import type { Server } from 'node:http';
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
  readonly accept: boolean;
  setAccept(value: boolean): void;
}

async function startWorld(port: number): Promise<World> {
  const profile = makeProfile({ name: 'admin', approvalPolicy: 'ask-destructive' });
  const prompts: string[] = [];
  const execCalls: string[] = [];
  const records: any[] = [];
  let accept = true;

  const conn = {
    profile,
    async exec(command: string) {
      execCalls.push(command);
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
    createModernMcpServer: makeServer,
  });

  return {
    httpServer,
    prompts,
    execCalls,
    records,
    get accept() { return accept; },
    setAccept(value: boolean) { accept = value; },
  };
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

  it('keeps the 2025-era path on elicitInput next to it', async () => {
    world = await startWorld(18436);
    const client = await connect(world, 'legacy', 18436);

    try {
      expect(client.getNegotiatedProtocolVersion()).toBe('2025-11-25');
      const res: any = await client.callTool({
        name: 'run-command', arguments: { command: 'rm -rf /tmp/legacy-http' },
      });

      expect(res.isError).toBeFalsy();
      expect(world.execCalls).toEqual(['rm -rf /tmp/legacy-http']);
      expect(world.prompts).toEqual([expect.stringContaining('rm -rf /tmp/legacy-http')]);
    } finally {
      await client.close();
    }
  }, 30000);
});
