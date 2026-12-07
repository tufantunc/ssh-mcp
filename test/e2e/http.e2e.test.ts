import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/client';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { spawn, type ChildProcess } from 'child_process';
import { mkdtemp, writeFile, chmod, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { request } from 'http';
import { SERVER_ENTRY, e2eAvailable } from './harness.js';
import { PORTS } from '../integration/fixtures.js';
import { SSH_HOST } from '../integration/helpers.js';

// The HTTP transport served exactly one MCP session and stayed dead after that
// client left. This exercises the multi-session behaviour against the real
// server with real clients, which is the only way that failure is visible.
const PORT = 18422;
const BEARER = 'e2e-bearer-token';

let child: ChildProcess;
let dir: string;
const available = await e2eAvailable();

function httpGet(path: string, headers: Record<string, string> = {}): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = request(
      { hostname: '127.0.0.1', port: PORT, path, method: 'GET', headers, agent: false },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: data }));
      },
    );
    req.on('error', reject);
    req.end();
  });
}

function httpPost(path: string, body: string, headers: Record<string, string>): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        hostname: '127.0.0.1', port: PORT, path, method: 'POST', agent: false,
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'content-length': Buffer.byteLength(body),
          ...headers,
        },
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: data }));
      },
    );
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

async function connectClient(mode: 'legacy' | 'auto' = 'legacy'): Promise<Client> {
  const client = new Client(
    { name: 'e2e-http', version: '0.0.0' },
    { capabilities: {}, versionNegotiation: { mode } },
  );
  const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${PORT}/`), {
    requestInit: { headers: { authorization: `Bearer ${BEARER}` } },
  });
  await client.connect(transport);
  return client;
}

beforeAll(async () => {
  if (!available) return;
  dir = await mkdtemp(join(tmpdir(), 'ssh-mcp-e2e-http-'));
  await chmod(dir, 0o700);
  const configPath = join(dir, 'config.toml');
  await writeFile(configPath, `[defaults]
defaultProfile = "admin"

[[profiles]]
name = "admin"
host = "${SSH_HOST}"
port = ${PORTS.admin}
user = "admin"
auth = "password"
role = "admin"
group = "dev"

[[profiles]]
name = "quota-one"
host = "${SSH_HOST}"
port = ${PORTS.admin}
user = "admin"
auth = "password"
role = "admin"
group = "dev"
commandQuotaPerDay = 1
`, 'utf8');
  await chmod(configPath, 0o600);

  const { SSH_MCP_DISABLE_MAIN: _omit, ...env } = process.env;
  child = spawn('node', [
    SERVER_ENTRY, `--config=${configPath}`, '--insecureHostKey',
    '--transport=http', `--httpPort=${PORT}`, `--bearerToken=${BEARER}`,
  ], { env: { ...env, SSH_MCP_ADMIN_PASSWORD: 'secret', SSH_MCP_QUOTA_ONE_PASSWORD: 'secret' } as Record<string, string>, stdio: 'pipe' });

  // Wait for the listener rather than sleeping a fixed amount.
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('HTTP server did not start')), 15000);
    child.stderr?.on('data', (d) => {
      if (d.toString().includes('listening on')) { clearTimeout(timer); resolve(); }
    });
    child.on('exit', (code) => { clearTimeout(timer); reject(new Error(`server exited: ${code}`)); });
  });
}, 30000);

afterAll(async () => {
  child?.kill('SIGTERM');
  if (dir) await rm(dir, { recursive: true, force: true });
});

describe.skipIf(!available)('E2E — HTTP transport', () => {
  it('serves /health without a token but requires one elsewhere', async () => {
    const health = await httpGet('/health');
    expect(health.status).toBe(200);
    expect(JSON.parse(health.body).healthy).toBe(true);

    const unauthorised = await httpGet('/status');
    expect(unauthorised.status).toBe(401);

    const authorised = await httpGet('/status', { authorization: `Bearer ${BEARER}` });
    expect(authorised.status).toBe(200);
  });

  // A page the user visits can make their browser POST to a localhost server;
  // the bearer token does not help if the browser is tricked into attaching it.
  // Validating the Host header is what stops it (GHSA-w48q-cv73-mx4w).
  it('rejects a request whose Host header is not an allowed host', async () => {
    const init = JSON.stringify({
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'c', version: '1' } },
    });

    const attacker = await httpPost('/', init, {
      host: 'evil.example.com',
      authorization: `Bearer ${BEARER}`,
    });
    expect(attacker.status).toBeGreaterThanOrEqual(400);

    // The same request with a legitimate Host is accepted.
    const legitimate = await httpPost('/', init, {
      host: `127.0.0.1:${PORT}`,
      authorization: `Bearer ${BEARER}`,
    });
    expect(legitimate.status).toBe(200);
  });

  // Regression: one shared transport meant the SDK rejected the second client
  // with "Server already initialized", and closing the first left the endpoint
  // permanently unusable.
  it('serves two concurrent clients and survives one leaving', async () => {
    const first = await connectClient();
    const second = await connectClient();

    expect((await first.listTools()).tools.length).toBe(16);
    expect((await second.listTools()).tools.length).toBe(16);

    // First client goes away; the endpoint must stay usable.
    await first.close();

    const third = await connectClient();
    const res = await third.callTool({ name: 'read-command', arguments: { command: 'whoami' } }) as any;
    expect(res.isError).toBeFalsy();
    expect((res.content ?? []).map((c: any) => c.text).join('')).toContain('admin');

    await second.close();
    await third.close();
  }, 40000);

  // The quota is per profile over a rolling 24h. Each HTTP session gets its own McpServer,
  // so a quota built inside the tool layer started from zero in every new session.
  it('counts the command quota across sessions, not per session', async () => {
    const first = await connectClient();
    const spent = await first.callTool({
      name: 'read-command', arguments: { command: 'echo one', profile: 'quota-one' },
    }) as any;
    expect(spent.isError, JSON.stringify(spent.content)).toBeFalsy();
    await first.close();

    const second = await connectClient();
    const refused = await second.callTool({
      name: 'read-command', arguments: { command: 'echo two', profile: 'quota-one' },
    }) as any;
    expect(refused.isError).toBe(true);
    expect((refused.content ?? []).map((c: any) => c.text).join('')).toMatch(/^QUOTA_EXCEEDED: profile "quota-one"/);
    await second.close();
  }, 40000);

  it('serves a sessionless 2026-07-28 client and its approval prompt', async () => {
    const client = new Client(
      { name: 'e2e-http-modern', version: '0.0.0' },
      {
        capabilities: { elicitation: {} },
        versionNegotiation: { mode: 'auto' },
      },
    );
    const prompts: string[] = [];
    client.setRequestHandler('elicitation/create', async (req: any) => {
      prompts.push(req.params.message);
      return { action: 'accept', content: { confirm: true } };
    });
    const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${PORT}/`), {
      requestInit: { headers: { authorization: `Bearer ${BEARER}` } },
    });

    try {
      await client.connect(transport);
      expect(client.getNegotiatedProtocolVersion()).toBe('2026-07-28');
      expect((transport as any).sessionId).toBeUndefined();

      const marker = '/tmp/e2e-http-modern.txt';
      await client.callTool({ name: 'run-command', arguments: { command: `touch ${marker}` } });
      const res = await client.callTool({
        name: 'run-command', arguments: { command: `rm -rf ${marker}` },
      });

      expect(res.isError).toBeFalsy();
      expect(prompts.at(-1)).toContain(`rm -rf ${marker}`);
      await client.callTool({ name: 'run-command', arguments: { command: `rm -f ${marker}` } });
    } finally {
      await client.close();
    }
  }, 40000);
});
