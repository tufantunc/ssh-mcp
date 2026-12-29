import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { ConnectionRegistry } from '../../src/ssh/connection-registry.js';
import { checkAllServers, allServersUp, setupEnv, createAppConfig, createConnection } from './fixtures.js';
import { AGENT, fakeAgent, type FakeAgent } from '../helpers/fake-agent.js';
import type { Profile } from '../../src/types.js';

/**
 * `forwardAgent` against a real sshd: the host can use the agent during a privileged command
 * and at no other time, and can only list keys and ask for signatures.
 *
 * That the stored connection never offers it is the point. OpenSSH sets the agent up once per
 * connection and then exports SSH_AUTH_SOCK to every later command on it, asked for or not.
 */
let env: ReturnType<typeof setupEnv>;
let local: FakeAgent;
let registry: ConnectionRegistry;
let savedSock: string | undefined;
let publicKey: string;

const SOCK = 'echo "sock=${SSH_AUTH_SOCK:-none}"';

beforeAll(async () => {
  if (!allServersUp(await checkAllServers())) return;
  env = setupEnv();
  savedSock = process.env.SSH_AUTH_SOCK;
  local = await fakeAgent();
  publicKey = `ssh-ed25519 ${local.key.getPublicSSH().toString('base64')} forward-agent-test`;

  const setup = await createConnection('operator');
  const added = await setup.exec(
    `mkdir -p /config/.ssh && echo '${publicKey}' >> /config/.ssh/authorized_keys ` +
    '&& chmod 700 /config/.ssh && chmod 600 /config/.ssh/authorized_keys',
  );
  await setup.close();
  if (added.exitCode !== 0) throw new Error(`could not authorize the test key: ${added.stderr}`);

  process.env.SSH_AUTH_SOCK = local.socketPath;
  const base = createAppConfig();
  const operator = base.profiles.find((p) => p.name === 'operator')!;
  const profile: Profile = { ...operator, name: 'agent-host', auth: 'agent', forwardAgent: true };
  registry = new ConnectionRegistry({ ...base, profiles: [profile] });
});

afterAll(async () => {
  if (!registry) return;
  const conn = await registry.getOrCreate('agent-host');
  await conn.exec("sed -i '/forward-agent-test$/d' /config/.ssh/authorized_keys").catch(() => {});
  await registry.closeAll();
  await local.close();
  if (savedSock === undefined) delete process.env.SSH_AUTH_SOCK; else process.env.SSH_AUTH_SOCK = savedSock;
  env?.restore();
});

describe.skipIf(!allServersUp(await checkAllServers()))('forwardAgent against OpenSSH', () => {
  it('offers the agent on the connection for one command, and on no other, before or after', async () => {
    const stored = await registry.getOrCreate('agent-host');
    expect((await stored.exec(SOCK)).stdout.trim()).toBe('sock=none');

    const own = await registry.openWithAgent('agent-host');
    try {
      expect((await own.exec(SOCK)).stdout.trim()).toMatch(/^sock=\/.+/);
      // The stored connection still does not, while the other one is up.
      expect((await stored.exec(SOCK)).stdout.trim()).toBe('sock=none');
    } finally {
      await registry.closeWithAgent(own);
    }
    expect((await stored.exec(SOCK)).stdout.trim()).toBe('sock=none');
  }, 30_000);

  it('serves the next command on the same connection, and nothing the first one left running', async () => {
    const out = '/tmp/forward-agent-left-running';
    // Before the requests are counted: its login asks for a signature too.
    const stored = await registry.getOrCreate('agent-host');
    const first = await registry.openWithAgent('agent-host');
    // Asks once a second for as long as it lives, over the socket it was given.
    const left = await first.exec(
      `rm -f ${out}; ssh-add -L >/dev/null && echo during; ` +
      `(for i in 1 2 3; do sleep 1; ssh-add -L >/dev/null 2>&1 && echo yes || echo no; done > ${out}) >/dev/null 2>&1 &`,
    );
    expect(left.stdout.trim()).toBe('during');
    registry.keepWithAgent(first);
    local.requests.length = 0;

    await vi.waitFor(async () => {
      expect((await stored.exec(`cat ${out}`)).stdout.trim().split('\n')).toEqual(['no', 'no', 'no']);
    }, { timeout: 10_000, interval: 300 });
    expect(local.requests).toEqual([]);

    const second = await registry.openWithAgent('agent-host');
    try {
      expect(second).toBe(first);
      expect((await second.exec('ssh-add -L')).stdout).toContain(publicKey.split(' ')[1]);
      // Another login would have asked for a signature.
      expect(local.requests).toEqual([AGENT.IDENTITIES]);
    } finally {
      await registry.closeWithAgent(second);
      await stored.exec(`rm -f ${out}`);
    }
  }, 30_000);

  it('lets the host list the keys and get a signature', async () => {
    const own = await registry.openWithAgent('agent-host');
    try {
      const listed = await own.exec('ssh-add -L');
      expect(listed.stdout).toContain(publicKey.split(' ')[1]);
      // Logging in asked for a signature of its own.
      local.requests.length = 0;
      // `ssh-add -T` signs with the key and verifies the result.
      const signed = await own.exec("f=$(mktemp) && ssh-add -L > $f && ssh-add -T $f; code=$?; rm -f $f; exit $code");
      expect(signed.exitCode, signed.stderr).toBe(0);
      expect(local.requests).toContain(AGENT.SIGN);
    } finally {
      await registry.closeWithAgent(own);
    }
  }, 30_000);

  it('does not let the host change the agent', async () => {
    const own = await registry.openWithAgent('agent-host');
    try {
      local.requests.length = 0;
      expect((await own.exec('ssh-add -D')).exitCode).not.toBe(0);
      const added = await own.exec('f=$(mktemp -u) && ssh-keygen -q -t ed25519 -N "" -f $f && ssh-add $f; code=$?; rm -f $f $f.pub; exit $code');
      expect(added.exitCode).not.toBe(0);
      expect((await own.exec('ssh-add -L')).stdout).toContain(publicKey.split(' ')[1]);
      expect(new Set(local.requests)).toEqual(new Set([AGENT.IDENTITIES]));
    } finally {
      await registry.closeWithAgent(own);
    }
  }, 30_000);
});
