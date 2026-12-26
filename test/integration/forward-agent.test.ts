import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { ConnectionRegistry } from '../../src/ssh/connection-registry.js';
import { checkAllServers, allServersUp, setupEnv, createAppConfig, createConnection } from './fixtures.js';
import { AGENT, fakeAgent, type FakeAgent } from '../helpers/fake-agent.js';
import type { Profile } from '../../src/types.js';

/**
 * `forwardAgent` against a real sshd: the host sees the agent during a privileged command and
 * at no other time, and can only list keys and ask for signatures.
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
  registry = new ConnectionRegistry({ ...base, profiles: [profile] }, 'insecure');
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
