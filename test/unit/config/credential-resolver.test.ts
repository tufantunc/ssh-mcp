import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import ssh2 from 'ssh2';
import { generateKeyPairSync } from 'crypto';
import { writeFile } from 'fs/promises';
import { join } from 'path';
import { useConfigDir } from './helpers.js';
import { certFilePath, keyFilePath, resolveCredentials } from '../../../src/config/credential-resolver.js';
import type { Profile } from '../../../src/types.js';

const cfg = useConfigDir('ssh-mcp-cred-');
let savedEnv: NodeJS.ProcessEnv;

function makeProfile(overrides: Partial<Profile> = {}): Profile {
  return {
    name: 'test',
    host: 'localhost',
    port: 22,
    user: 'test',
    auth: 'password',
    tty: false,
    timeout: 60000,
    maxChars: 5000,
    maxOutputBytes: 1048576,
    outputTruncation: 'head',
    role: 'operator',
    readOnly: false,
    announceAgent: true,
    approvalPolicy: 'ask-destructive',
    cert: false,
    sessionMaxPerConnection: 5,
    sessionIdleTimeoutMs: 600000,
    sessionBackgroundMaxMs: 3600000,
    commandQuotaPerDay: 0,
    transferMaxBytes: 268_435_456, transferTimeoutMs: 300_000,
    ...overrides,
  };
}

beforeEach(async () => {
  savedEnv = { ...process.env };
});

afterEach(async () => {
  process.env = savedEnv;
});

describe('resolveCredentials', () => {
  it('resolves password from profile-specific env var', async () => {
    process.env.SSH_MCP_TEST_PASSWORD = 'secret123';
    const creds = await resolveCredentials(makeProfile());
    expect(creds.password).toBe('secret123');
  });

  it('resolves password from generic env var', async () => {
    process.env.SSH_MCP_PASSWORD = 'generic';
    const creds = await resolveCredentials(makeProfile());
    expect(creds.password).toBe('generic');
  });

  it('profile-specific env var takes priority over generic', async () => {
    process.env.SSH_MCP_PASSWORD = 'generic';
    process.env.SSH_MCP_TEST_PASSWORD = 'specific';
    const creds = await resolveCredentials(makeProfile());
    expect(creds.password).toBe('specific');
  });

  it('resolves sudo password from env', async () => {
    process.env.SSH_MCP_PASSWORD = 'main-pw';
    process.env.SSH_MCP_SUDO_PASSWORD = 'sudo-pw';
    const creds = await resolveCredentials(makeProfile());
    expect(creds.password).toBe('main-pw');
    expect(creds.sudoPassword).toBe('sudo-pw');
  });

  it('resolves agent socket when auth=agent', async () => {
    process.env.SSH_AUTH_SOCK = '/tmp/agent.sock';
    const creds = await resolveCredentials(makeProfile({ auth: 'agent' }));
    expect(creds.agentSocket).toBe('/tmp/agent.sock');
  });

  it('resolves private key from keyRef path', async () => {
    const keyPath = join(cfg.dir, 'id_ed25519');
    await writeFile(keyPath, '-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n');
    const creds = await resolveCredentials(makeProfile({ auth: 'key', keyRef: keyPath }));
    expect(creds.privateKey).toContain('BEGIN PRIVATE KEY');
  });

  it('resolves private key from env var path', async () => {
    const keyPath = join(cfg.dir, 'env_key');
    await writeFile(keyPath, 'key-content');
    process.env.SSH_MCP_TEST_KEY = keyPath;
    const creds = await resolveCredentials(makeProfile());
    expect(creds.privateKey).toBe('key-content');
  });

  it('throws when no credentials found', async () => {
    delete process.env.SSH_MCP_PASSWORD;
    delete process.env.SSH_MCP_TEST_PASSWORD;
    delete process.env.SSH_MCP_KEY;
    delete process.env.SSH_MCP_TEST_KEY;
    delete process.env.SSH_AUTH_SOCK;
    await expect(resolveCredentials(makeProfile())).rejects.toThrow(/No credentials/);
  });
});

describe('resolveCredentials: an encrypted key beside an agent', () => {
  const encrypted = ssh2.utils.generateKeyPairSync('ed25519', { passphrase: 'pw', cipher: 'aes256-ctr', rounds: 4 }).private;
  const plain = ssh2.utils.generateKeyPairSync('ed25519').private;
  let errSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    for (const k of ['SSH_MCP_PASSPHRASE', 'SSH_MCP_TEST_PASSPHRASE', 'SSH_MCP_KEY', 'SSH_MCP_TEST_KEY', 'SSH_MCP_TEST_CERT', 'SSH_MCP_PASSWORD', 'SSH_MCP_TEST_PASSWORD']) {
      vi.stubEnv(k, '');
    }
    vi.stubEnv('SSH_AUTH_SOCK', '/tmp/agent.sock');
    errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    errSpy.mockRestore();
  });

  const keyFile = async (name: string, data: string): Promise<string> => {
    const p = join(cfg.dir, name);
    await writeFile(p, data, { mode: 0o600 });
    return p;
  };

  it('leaves an encrypted key with no passphrase out and uses only the agent', async () => {
    const k = await keyFile('enc', encrypted);
    await writeFile(`${k}-cert.pub`, 'cert');
    const creds = await resolveCredentials(makeProfile({ auth: 'agent', keyRef: k, cert: true }));
    expect(creds.agentSocket).toBe('/tmp/agent.sock');
    expect(creds.privateKey).toBeUndefined();
    expect(creds.certificate).toBeUndefined();
    expect(errSpy).toHaveBeenCalledTimes(1);
    const line = String(errSpy.mock.calls[0]![0]);
    expect(line).toContain('Profile "test"');
    expect(line).toContain('encrypted');
    expect(line).not.toContain('OPENSSH PRIVATE KEY');
  });

  // ssh2 reports an encrypted PEM key in its own words; this covers that message.
  it('leaves an encrypted PEM key with no passphrase out too', async () => {
    const pem = generateKeyPairSync('rsa', {
      modulusLength: 1024,
      publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs1', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'pw' },
    }).privateKey;
    expect(pem).toContain('Proc-Type: 4,ENCRYPTED');
    const k = await keyFile('pem', pem);
    const creds = await resolveCredentials(makeProfile({ auth: 'agent', keyRef: k }));
    expect(creds.privateKey).toBeUndefined();
    expect(creds.agentSocket).toBe('/tmp/agent.sock');
    expect(errSpy).toHaveBeenCalledTimes(1);
  });

  it('keeps an encrypted key when a passphrase is set', async () => {
    vi.stubEnv('SSH_MCP_PASSPHRASE', 'pw');
    const k = await keyFile('enc', encrypted);
    const creds = await resolveCredentials(makeProfile({ auth: 'agent', keyRef: k }));
    expect(creds.privateKey).toBe(encrypted);
    expect(creds.agentSocket).toBe('/tmp/agent.sock');
    expect(errSpy).not.toHaveBeenCalled();
  });

  it('keeps an unencrypted key beside the agent', async () => {
    const k = await keyFile('plain', plain);
    const creds = await resolveCredentials(makeProfile({ auth: 'agent', keyRef: k }));
    expect(creds.privateKey).toBe(plain);
    expect(creds.agentSocket).toBe('/tmp/agent.sock');
    expect(errSpy).not.toHaveBeenCalled();
  });

  it('keeps an encrypted key under auth = "key", as before', async () => {
    const k = await keyFile('enc', encrypted);
    const creds = await resolveCredentials(makeProfile({ auth: 'key', keyRef: k }));
    expect(creds.privateKey).toBe(encrypted);
    expect(creds.agentSocket).toBeUndefined();
  });

  it('keeps an encrypted key when no agent socket is set, as before', async () => {
    vi.stubEnv('SSH_AUTH_SOCK', '');
    const k = await keyFile('enc', encrypted);
    const creds = await resolveCredentials(makeProfile({ auth: 'agent', keyRef: k }));
    expect(creds.privateKey).toBe(encrypted);
    expect(creds.agentSocket).toBeUndefined();
  });

  it('keeps a key that fails to parse for another reason', async () => {
    const k = await keyFile('junk', 'not a key');
    const creds = await resolveCredentials(makeProfile({ auth: 'agent', keyRef: k }));
    expect(creds.privateKey).toBe('not a key');
  });
});

describe('resolveCredentials: key and certificate paths', () => {
  afterEach(() => { vi.unstubAllEnvs(); });

  it('expands a leading ~ to $HOME and pairs the key with <key>-cert.pub', async () => {
    vi.stubEnv('HOME', cfg.dir);
    vi.stubEnv('SSH_MCP_TEST_CERT', '');
    await writeFile(join(cfg.dir, 'k'), 'key-bytes');
    await writeFile(join(cfg.dir, 'k-cert.pub'), 'cert-bytes');
    const creds = await resolveCredentials(makeProfile({ auth: 'key', keyRef: '~/k', cert: true }));
    expect(creds).toMatchObject({ privateKey: 'key-bytes', certificate: 'cert-bytes' });
    expect(keyFilePath('~/k')).toBe(join(cfg.dir, 'k'));
    expect(certFilePath('~/k')).toBe(join(cfg.dir, 'k-cert.pub'));
    expect(certFilePath('~/k.pub')).toBe(join(cfg.dir, 'k-cert.pub'));
  });

  it('still lets SSH_MCP_<NAME>_CERT name the certificate, ~ expanded', async () => {
    vi.stubEnv('HOME', cfg.dir);
    vi.stubEnv('SSH_MCP_TEST_CERT', '~/other-cert');
    await writeFile(join(cfg.dir, 'k'), 'key-bytes');
    await writeFile(join(cfg.dir, 'k-cert.pub'), 'paired');
    await writeFile(join(cfg.dir, 'other-cert'), 'override');
    const creds = await resolveCredentials(makeProfile({ auth: 'key', keyRef: '~/k', cert: true }));
    expect(creds.certificate).toBe('override');
  });
});
