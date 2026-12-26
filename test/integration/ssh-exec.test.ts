import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { Socket } from 'node:net';
import { SSHConnection } from '../../src/ssh/connection.js';
import { resolveCredentials } from '../../src/config/credential-resolver.js';
import type { Profile } from '../../src/types.js';
import type { HostKeyMode } from '../../src/ssh/host-key.js';
import { sshAvailable, SSH_HOST, SSH_PORT } from './helpers.js';

const knownHosts = new Map<string, string>();

const testProfile: Profile = {
  name: 'admin',
  host: SSH_HOST,
  port: SSH_PORT,
  user: 'admin',
  auth: 'password',
  tty: false,
  timeout: 10000,
  maxChars: 5000,
  maxOutputBytes: 1048576,
  outputTruncation: 'head',
  role: 'admin',
  readOnly: false,
  announceAgent: true, forwardAgent: false,
  approvalPolicy: 'auto',
  cert: false,
  sessionMaxPerConnection: 5,
  sessionIdleTimeoutMs: 60000,
  sessionBackgroundMaxMs: 3600000,
  commandQuotaPerDay: 0,
  transferMaxBytes: 268_435_456, transferTimeoutMs: 300_000,
};

let conn: SSHConnection;
let savedEnv: NodeJS.ProcessEnv;
const SSH_AVAILABLE = sshAvailable();

beforeAll(async () => {
  if (!(await SSH_AVAILABLE)) return;
  savedEnv = { ...process.env };
  process.env.SSH_MCP_ADMIN_PASSWORD = 'secret';
  const creds = await resolveCredentials(testProfile);
  conn = new SSHConnection(testProfile, creds, knownHosts, 'insecure' as HostKeyMode);
  await conn.ensureConnected();
});

afterAll(async () => {
  await conn?.close();
  if (savedEnv) process.env = savedEnv;
});

describe.skipIf(await SSH_AVAILABLE === false)('SSHConnection exec', () => {
  it('executes a simple command', async () => {
    const result = await conn.exec('echo hello');
    expect(result.exitCode).toBe(0);
    expect(result.stdout.trim()).toBe('hello');
  });

  it('captures stderr', async () => {
    const result = await conn.exec('echo error >&2');
    expect(result.exitCode).toBe(0);
    expect(result.stderr.trim()).toBe('error');
  });

  it('returns non-zero exit code', async () => {
    const result = await conn.exec('exit 42');
    expect(result.exitCode).toBe(42);
  });

  it('handles commands with special characters', async () => {
    const result = await conn.exec("echo 'hello world!@#$%'");
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('hello world');
  });

  it('handles piped commands', async () => {
    const result = await conn.exec("printf 'a\\nb\\nc\\n' | grep b");
    expect(result.exitCode).toBe(0);
    expect(result.stdout.trim()).toBe('b');
  });

  it('records duration', async () => {
    const result = await conn.exec('sleep 0.5');
    expect(result.durationMs).toBeGreaterThanOrEqual(400);
    expect(result.durationMs).toBeLessThan(5000);
  });

  it('includes profile name in result', async () => {
    const result = await conn.exec('whoami');
    expect(result.profile).toBe('admin');
  });
});

describe.skipIf(await SSH_AVAILABLE === false)('SSHConnection connection lifecycle', () => {
  it('reports connected status', () => {
    expect(conn.isConnected()).toBe(true);
  });

  it('reports connection info', () => {
    const info = conn.toInfo();
    expect(info.profile).toBe('admin');
    expect(info.host).toBe(SSH_HOST);
    expect(info.port).toBe(SSH_PORT);
    expect(info.status).toBe('connected');
  });

  it('sets TCP_NODELAY on the real TCP socket, and again after reconnecting', async () => {
    // The socket, not ssh2's wrapper: the wrapper does nothing until it has a socket.
    const setNoDelay = vi.spyOn(Socket.prototype, 'setNoDelay');
    const connection = new SSHConnection(
      testProfile, await resolveCredentials(testProfile), knownHosts, 'insecure' as HostKeyMode,
    );
    try {
      await connection.ensureConnected();
      expect(setNoDelay).toHaveBeenCalledWith(true);
      expect((await connection.exec('printf socket-ready')).stdout).toBe('socket-ready');
      await connection.close();
      setNoDelay.mockClear();
      await connection.ensureConnected();
      expect(setNoDelay).toHaveBeenCalledWith(true);
      expect((await connection.exec('printf socket-reconnected')).stdout).toBe('socket-reconnected');
    } finally {
      await connection.close();
      setNoDelay.mockRestore();
    }
  }, 40000);

  it('reconnects after disconnection', async () => {
    const conn2 = new SSHConnection(
      testProfile,
      await resolveCredentials(testProfile),
      knownHosts,
      'insecure' as HostKeyMode,
    );
    await conn2.ensureConnected();
    expect(conn2.isConnected()).toBe(true);

    await conn2.close();
    expect(conn2.isConnected()).toBe(false);

    await new Promise((r) => setTimeout(r, 500));
    await conn2.ensureConnected();
    expect(conn2.isConnected()).toBe(true);
    await conn2.close();
  });
});
