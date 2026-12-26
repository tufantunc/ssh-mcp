import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ConnectionRegistry } from '../../src/ssh/connection-registry.js';
import { loadConfigWithDigest } from '../../src/config/loader.js';
import { checkAllServers, allServersUp, setupEnv, PORTS } from './fixtures.js';
import { isSshServerUp, assertAvailable, SSH_HOST } from './helpers.js';

// Profiles that take host, port, user and jump host from an ssh config file. `behind`
// reaches the compose service name through `jump`, so the test fails if the ProxyJump
// does not become a `via`.
const BASTION_PORT = 2225;

let env: ReturnType<typeof setupEnv>;
let home: string;
let registry: ConnectionRegistry;

const bastionUp = isSshServerUp(SSH_HOST, BASTION_PORT)
  .then((up) => assertAvailable(up, `bastion (${SSH_HOST}:${BASTION_PORT})`));

const up = allServersUp(await checkAllServers()) && (await bastionUp);

beforeAll(async () => {
  if (!up) return;
  env = setupEnv();
  process.env.SSH_MCP_OP_PASSWORD = 'oppass';
  process.env.SSH_MCP_JUMP_PASSWORD = 'bastionpass';
  process.env.SSH_MCP_BEHIND_PASSWORD = 'oppass';

  home = await mkdtemp(join(tmpdir(), 'ssh-mcp-sshconfig-'));
  await mkdir(join(home, '.ssh'), { mode: 0o700 });
  await writeFile(join(home, '.ssh', 'config'), [
    'Host op',
    `  HostName ${SSH_HOST}`,
    `  Port ${PORTS.operator}`,
    '  User operator',
    '',
    'Host jump',
    `  HostName ${SSH_HOST}`,
    `  Port ${BASTION_PORT}`,
    '  User bastion',
    '',
    'Host behind',
    '  HostName ssh-operator',
    '  Port 2222',
    '  User operator',
    '  ProxyJump jump',
    '',
  ].join('\n'), { mode: 0o600 });

  const cfgPath = join(home, 'config.toml');
  const profile = (name: string, role: string) =>
    `[[profiles]]\nname = "${name}"\nsshConfigHost = "${name}"\nauth = "password"\ngroup = "dev"\nrole = "${role}"\n`;
  await writeFile(cfgPath, [
    profile('op', 'operator'), profile('jump', 'admin'), profile('behind', 'operator'),
  ].join('\n'), { mode: 0o600 });

  const { config } = await loadConfigWithDigest(cfgPath, {}, { home });
  registry = new ConnectionRegistry(config, 'insecure');
});

afterAll(async () => {
  await registry?.closeAll();
  env?.restore();
  if (home) await rm(home, { recursive: true, force: true });
});

describe.skipIf(!up)('profiles resolved from an ssh config file', () => {
  it('connects with the host, port and user from the file', async () => {
    const result = await (await registry.getOrCreate('op')).exec('id -un');
    expect(result.exitCode).toBe(0);
    expect(result.stdout.trim()).toBe('operator');
  }, 30000);

  it('reaches the target through the ProxyJump hop', async () => {
    const result = await (await registry.getOrCreate('behind')).exec('id -un');
    expect(result.exitCode).toBe(0);
    expect(result.stdout.trim()).toBe('operator');
    expect(registry.get('jump')?.isConnected()).toBe(true);
  }, 30000);
});
