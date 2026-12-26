import { describe, it, expect, beforeAll, afterEach, afterAll } from 'vitest';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { ConnectionRegistry } from '../../src/ssh/connection-registry.js';
import { reapOnce } from '../../src/ssh/reaper.js';
import { createServerFactory } from '../../src/server-factory.js';
import { PolicyEngine, DEFAULT_RULES } from '../../src/policy/engine.js';
import type { AuditStore } from '../../src/audit/store.js';
import type { AppConfig, Profile } from '../../src/types.js';
import { checkAllServers, allServersUp, setupEnv, createAppConfig } from './fixtures.js';
import { isSshServerUp, assertAvailable, SSH_HOST } from './helpers.js';

/**
 * The idle reaper against calls that are still using the connection: one waiting for a
 * human, one whose command is running. Against a real sshd, because what a reaped link does
 * to a command is the point.
 */
const BASTION_PORT = 2225;
const up = allServersUp(await checkAllServers());
const bastionUp = await isSshServerUp(SSH_HOST, BASTION_PORT);
assertAvailable(bastionUp, `bastion (${SSH_HOST}:${BASTION_PORT})`);

let env: ReturnType<typeof setupEnv>;
const cleanups: Array<() => Promise<unknown>> = [];

beforeAll(() => {
  env = setupEnv();
  process.env.SSH_MCP_BASTION_PASSWORD = 'bastionpass';
  process.env.SSH_MCP_BEHIND_PASSWORD = 'oppass';
});
afterEach(async () => { for (const c of cleanups.splice(0)) await c(); });
afterAll(() => env.restore());

/** Every connection counts as idle one millisecond after it was last used. */
function config(): AppConfig {
  const base = createAppConfig();
  const operator = base.profiles.find((p) => p.name === 'operator')!;
  const bastion: Profile = { ...operator, name: 'bastion', port: BASTION_PORT, user: 'bastion', role: 'admin' };
  const behind: Profile = { ...operator, name: 'behind', host: 'ssh-operator', port: 2222, via: 'bastion' };
  return { defaults: { ...base.defaults, connectionIdleReapMs: 1 }, profiles: [...base.profiles, bastion, behind] };
}

const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function start(whileAsked: (registry: ConnectionRegistry) => Promise<void> = async () => {}) {
  const registry = new ConnectionRegistry(config(), 'insecure');
  const server = createServerFactory({
    registry,
    policy: new PolicyEngine(DEFAULT_RULES),
    audit: { record: async () => {} } as unknown as AuditStore,
    tools: {},
  }).perSession();
  const client = new Client({ name: 't', version: '0' }, { capabilities: { elicitation: {} } });
  client.setRequestHandler('elicitation/create', async () => {
    await whileAsked(registry);
    return { action: 'accept', content: { confirm: true } };
  });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(b), client.connect(a)]);
  cleanups.push(() => client.close(), () => registry.closeAll());
  const run = async (command: string, profile = 'operator') => {
    const r: any = await client.callTool({ name: 'run-command', arguments: { command, profile } });
    return { isError: Boolean(r.isError), text: r.content.map((c: any) => c.text).join('\n') };
  };
  return { registry, run };
}

const reap = async (registry: ConnectionRegistry) => { await pause(20); await reapOnce(registry); };

describe.skipIf(!up)('the idle reaper and a connection in use', () => {
  it('leaves a connection alone while its command waits for approval', async () => {
    const { registry, run } = await start(reap);
    const res = await run('rm -rf /tmp/idle-reap-a && echo gone');
    expect(res).toMatchObject({ isError: false, text: expect.stringContaining('gone') });
    // Still the registry's, so the reaper, a reload and shutdown can all reach it.
    expect(registry.liveConnections().map((c) => c.isConnected())).toEqual([true]);
    await reap(registry);
    expect(registry.liveConnections()).toEqual([]);
  }, 30_000);

  it('leaves a connection alone while a command runs on it', async () => {
    const { registry, run } = await start();
    const running = run('sleep 2 && echo finished');
    await pause(1000);
    await reap(registry);
    expect(await running).toMatchObject({ isError: false, text: expect.stringContaining('finished') });
  }, 30_000);

  it.skipIf(!bastionUp)('runs an approved command behind a bastion though the link dropped meanwhile', async () => {
    const { registry, run } = await start(async (r) => {
      r.get('behind')!.getClient().end();
      await pause(200);
    });
    const res = await run('rm -rf /tmp/idle-reap-b && echo gone', 'behind');
    expect(res).toMatchObject({ isError: false, text: expect.stringContaining('gone') });
    expect(registry.get('behind')?.isConnected()).toBe(true);
  }, 30_000);

  it('keeps hold of the link when another call failed to reconnect during the approval', async () => {
    const { registry, run } = await start(async (r) => {
      const conn = r.get('operator')!;
      conn.getClient().end();
      await pause(200);
      // What getOrCreate does once a reconnect has failed.
      (r as any).connections.delete('operator');
      expect(conn.isConnected()).toBe(false);
    });
    expect(await run('rm -rf /tmp/idle-reap-c && echo gone')).toMatchObject({ isError: false });
    expect(registry.liveConnections().map((c) => c.isConnected())).toEqual([true]);
  }, 30_000);
});
