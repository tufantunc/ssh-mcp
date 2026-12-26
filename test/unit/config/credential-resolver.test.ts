import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { generateKeyPairSync } from 'crypto';
import { writeFile } from 'fs/promises';
import { join } from 'path';
import { useConfigDir } from './helpers.js';
import { ed25519KeyPair } from '../../helpers/ed25519.js';
import {
  certFilePath, initKeychain, keyFilePath, KeychainLookupCancelledError,
  KEYCHAIN_LOOKUP_TIMEOUT_MS, resolveCredentials, resolveSudoKeychainPassword,
} from '../../../src/config/credential-resolver.js';
import type { Profile } from '../../../src/types.js';

const keyring = vi.hoisted(() => {
  const entry = vi.fn();
  const getPassword = vi.fn();
  const setPassword = vi.fn();
  class Entry {
    constructor(service: string, account: string) { entry(service, account); }
    // Record the arguments the resolver actually passes, including unexpected ones.
    getPassword = getPassword;
    setPassword = setPassword;
  }
  class AsyncEntry extends Entry {}
  return {
    entry, getPassword, setPassword,
    entryOnlyModule: () => ({ Entry }),
    standardModule: () => ({ Entry, AsyncEntry }),
  };
});
vi.mock('@napi-rs/keyring', () => keyring.standardModule());

async function withMockKeyring(
  factory: () => object,
  run: (fresh: typeof import('../../../src/config/credential-resolver.js')) => Promise<void>,
): Promise<void> {
  vi.resetModules();
  vi.doMock('@napi-rs/keyring', factory);
  try {
    await run(await import('../../../src/config/credential-resolver.js'));
  } finally {
    vi.doUnmock('@napi-rs/keyring');
    vi.doMock('@napi-rs/keyring', keyring.standardModule);
    vi.resetModules();
  }
}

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
    announceAgent: true, forwardAgent: false,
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
  const encrypted = ed25519KeyPair({ passphrase: 'pw', cipher: 'aes256-ctr', rounds: 4 }).private;
  const plain = ed25519KeyPair().private;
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

/**
 * The legacy SSH-auth keychain parsing, pinned against the baseline 25436a0
 * behaviour: split on '/', take the first two components, default a missing
 * service to 'ssh-mcp', default a missing account to the profile name, and
 * ignore any further components. The shared legacy-tolerant parser must keep
 * exactly these semantics.
 */
describe('resolveCredentials: legacy SSH-auth keychain parsing', () => {
  beforeEach(async () => {
    keyring.entry.mockClear();
    keyring.getPassword.mockReset();
    expect(await initKeychain()).toBe(true);
  });
  afterEach(() => { vi.unstubAllEnvs(); });

  it.each([
    ['svc/acct', 'svc', 'acct'],
    ['/acct', 'ssh-mcp', 'acct'],      // missing service -> 'ssh-mcp'
    ['svc/', 'svc', 'test'],           // missing account -> the profile name
    ['svc', 'svc', 'test'],            // no slash: the component is the service, account defaults
    ['svc/acct/extra', 'svc', 'acct'], // further components ignored
  ])('parses the legacy entry %j as service %j, account %j', async (entry, service, account) => {
    keyring.getPassword.mockResolvedValue('legacy-secret');
    const creds = await resolveCredentials(makeProfile({ auth: 'keychain', keychainEntry: entry }));
    expect(keyring.entry).toHaveBeenNthCalledWith(1, service, account);
    expect(creds.password).toBe('legacy-secret');
  });

  it('routes the secret to the private key when the profile has a keyRef', async () => {
    keyring.getPassword.mockResolvedValue('legacy-key');
    const creds = await resolveCredentials(
      makeProfile({ auth: 'keychain', keychainEntry: 'svc/acct', keyRef: 'nonexistent-key' }),
    );
    expect(creds.privateKey).toBe('legacy-key');
  });

  it('falls through to the remaining sources when the keychain returns nothing', async () => {
    keyring.getPassword.mockResolvedValue(null);
    vi.stubEnv('SSH_MCP_TEST_PASSWORD', 'env-fallback');
    const creds = await resolveCredentials(makeProfile({ auth: 'keychain', keychainEntry: 'svc/acct' }));
    expect(creds.password).toBe('env-fallback');
  });

  it('does not consult the keychain when auth is not keychain, even with an entry set', async () => {
    vi.stubEnv('SSH_MCP_TEST_PASSWORD', 'env-pw');
    const creds = await resolveCredentials(makeProfile({ auth: 'password', keychainEntry: 'svc/acct' }));
    expect(keyring.entry).not.toHaveBeenCalled();
    expect(creds.password).toBe('env-pw');
  });
});

describe('keyring module compatibility: Entry-only modules', () => {
  beforeEach(() => {
    keyring.entry.mockClear();
    keyring.getPassword.mockReset();
  });
  afterEach(() => { vi.unstubAllEnvs(); });

  it('legacy SSH auth still retrieves its credential via Entry.getPassword, without a signal', async () => {
    await withMockKeyring(keyring.entryOnlyModule, async (fresh) => {
      expect(await fresh.initKeychain()).toBe(true);
      keyring.getPassword.mockResolvedValue('legacy-secret');
      const creds = await fresh.resolveCredentials(makeProfile({ auth: 'keychain', keychainEntry: 'svc/acct' }));
      // The Entry constructor was the keyring call, and its getPassword ran with
      // no arguments at all — the historical shape, no AbortSignal.
      expect(keyring.entry).toHaveBeenCalledWith('svc', 'acct');
      expect(keyring.getPassword).toHaveBeenCalledTimes(1);
      expect(keyring.getPassword.mock.calls[0]).toEqual([]);
      expect(creds.password).toBe('legacy-secret');
    });
  });

  it('routes the legacy secret to the private key when the profile has a keyRef', async () => {
    await withMockKeyring(keyring.entryOnlyModule, async (fresh) => {
      expect(await fresh.initKeychain()).toBe(true);
      keyring.getPassword.mockResolvedValue('legacy-key');
      const creds = await fresh.resolveCredentials(
        makeProfile({ auth: 'keychain', keychainEntry: 'svc/acct', keyRef: 'nonexistent-key' }),
      );
      expect(keyring.entry).toHaveBeenCalledWith('svc', 'acct');
      expect(creds.privateKey).toBe('legacy-key');
    });
  });

  it.each([
    { exportState: 'missing', factory: keyring.entryOnlyModule },
    { exportState: 'undefined', factory: () => ({ ...keyring.entryOnlyModule(), AsyncEntry: undefined }) },
  ])('fails a configured sudo lookup closed when the async export is $exportState', async ({ factory }) => {
    // Both sudo env fallbacks are present: the lookup must still refuse rather
    // than fall back to env or reach execution.
    vi.stubEnv('SSH_MCP_TEST_SUDO_PASSWORD', 'profile-fallback');
    vi.stubEnv('SSH_MCP_SUDO_PASSWORD', 'global-fallback');
    await withMockKeyring(factory, async (fresh) => {
      expect(await fresh.initKeychain()).toBe(true);
      const profile = makeProfile({ sudoKeychainEntry: 'ssh-mcp/test-sudo' });
      await expect(fresh.resolveSudoKeychainPassword(profile)).rejects.toThrow(
        'Sudo keychain module unavailable for profile "test", entry "ssh-mcp/test-sudo"',
      );
      // The refusal names the module before any keyring call: nothing was retrieved.
      expect(keyring.entry).not.toHaveBeenCalled();
      expect(keyring.getPassword).not.toHaveBeenCalled();
    });
  });
});

describe('resolveSudoKeychainPassword', () => {
  const profile = makeProfile({ auth: 'password', sudoKeychainEntry: 'ssh-mcp/test-sudo' });

  beforeEach(async () => {
    keyring.entry.mockClear();
    keyring.getPassword.mockReset();
    expect(await initKeychain()).toBe(true);
    process.env.SSH_MCP_TEST_PASSWORD = 'ssh-password';
    process.env.SSH_MCP_TEST_SUDO_PASSWORD = 'profile-fallback';
    process.env.SSH_MCP_SUDO_PASSWORD = 'global-fallback';
  });

  it('does not retrieve or cache sudo credentials during SSH authentication', async () => {
    const creds = await resolveCredentials(profile);
    expect(creds.password).toBe('ssh-password');
    expect(creds.sudoPassword).toBeUndefined();
    expect(keyring.getPassword).not.toHaveBeenCalled();
  });

  it('retrieves the configured service/account on every lookup without caching', async () => {
    keyring.getPassword.mockResolvedValueOnce('first-test-secret').mockResolvedValueOnce('second-test-secret');
    expect(await resolveSudoKeychainPassword(profile)).toBe('first-test-secret');
    expect(await resolveSudoKeychainPassword(profile)).toBe('second-test-secret');
    expect(keyring.entry).toHaveBeenNthCalledWith(1, 'ssh-mcp', 'test-sudo');
    expect(keyring.entry).toHaveBeenNthCalledWith(2, 'ssh-mcp', 'test-sudo');
    expect(keyring.getPassword).toHaveBeenCalledTimes(2);
  });

  it('names a missing entry as missing, without falling back', async () => {
    keyring.getPassword.mockResolvedValue(null);
    await expect(resolveSudoKeychainPassword(profile)).rejects.toThrow(
      /^No sudo keychain entry "ssh-mcp\/test-sudo" was found for profile "test": create it/,
    );
  });

  it.each(['', 'first\nsecond', 'first\rsecond', 'first\0second'])(
    'names a stored value %j as unusable, not missing, without falling back', async (password) => {
      keyring.getPassword.mockResolvedValue(password);
      await expect(resolveSudoKeychainPassword(profile)).rejects.toThrow(
        /^The sudo keychain entry "ssh-mcp\/test-sudo" for profile "test" is empty or contains a line break or NUL byte/,
      );
    },
  );

  it('does not expose backend exception details or use an environment fallback', async () => {
    keyring.getPassword.mockRejectedValue(new Error('fictional-secret-in-backend-error'));
    await expect(resolveSudoKeychainPassword(profile)).rejects.toThrow(
      /^Sudo keychain lookup failed for profile "test", entry "ssh-mcp\/test-sudo"\.$/,
    );
  });

  it('bounds a lookup that never settles and discards the late result', async () => {
    let resolveLate: ((p: string) => void) | undefined;
    let lateApplied = false;
    keyring.getPassword.mockImplementation((_signal?: AbortSignal) => new Promise<string>((resolve) => {
      resolveLate = (p: string) => { lateApplied = true; resolve(p); };
    }));
    vi.useFakeTimers();
    try {
      const pending = resolveSudoKeychainPassword(profile);
      const rejection = expect(pending).rejects.toThrow(
        `Sudo keychain lookup timed out after ${KEYCHAIN_LOOKUP_TIMEOUT_MS}ms ` +
        'for profile "test", entry "ssh-mcp/test-sudo".',
      );
      await vi.advanceTimersByTimeAsync(KEYCHAIN_LOOKUP_TIMEOUT_MS);
      await rejection;
      // Cancellation was requested on the underlying lookup even though it never answered.
      const signal = keyring.getPassword.mock.calls[0]?.[0];
      expect(signal).toBeInstanceOf(AbortSignal);
      expect(signal.aborted).toBe(true);
      // A late answer lands after the caller already failed: it must not resurface.
      resolveLate!('late-secret');
      await Promise.resolve();
      expect(lateApplied).toBe(true);
      expect(await pending.then(() => 'resolved', () => 'rejected')).toBe('rejected');
    } finally {
      vi.useRealTimers();
    }
  });

  it('stops waiting promptly on request cancellation and aborts the native lookup signal', async () => {
    let resolveLate: ((p: string) => void) | undefined;
    keyring.getPassword.mockImplementation((_signal?: AbortSignal) => new Promise<string>((resolve) => {
      resolveLate = resolve;
    }));
    const request = new AbortController();
    const pending = resolveSudoKeychainPassword(profile, request.signal);
    const rejection = expect(pending).rejects.toThrow(KeychainLookupCancelledError);
    // The lookup began with one combined signal covering the request and the deadline.
    const signal = keyring.getPassword.mock.calls[0]?.[0];
    expect(signal).toBeInstanceOf(AbortSignal);
    expect(signal.aborted).toBe(false);
    // Cancel the request while the platform call is pending: the wait must end
    // without reaching the 10s bound, even though the call never settles.
    request.abort();
    await rejection;
    expect(signal.aborted).toBe(true);
    // A late answer lands after the caller already failed: it must not resurface.
    resolveLate!('late-secret');
    await Promise.resolve();
    expect(await pending.then(() => 'resolved', () => 'rejected')).toBe('rejected');
  });

  it('names the module as unavailable when @napi-rs/keyring cannot load', async () => {
    await withMockKeyring(() => { throw new Error("Cannot find module '@napi-rs/keyring'"); }, async (fresh) => {
      expect(await fresh.initKeychain()).toBe(false);
      await expect(fresh.resolveSudoKeychainPassword(profile)).rejects.toThrow(
        'Sudo keychain module unavailable for profile "test", entry "ssh-mcp/test-sudo"',
      );
    });
  });

  // The strict side of the shared parser, pinned at the lookup site: the same
  // format the config schema enforces, refused with the established message.
  it.each(['svc', 'svc/', '/acct', 'svc/a/b', 'svc/account ', ' svc/account', 'svc/ac count'])(
    'refuses the malformed entry %j with the established message', async (entry) => {
      await expect(resolveSudoKeychainPassword(makeProfile({ sudoKeychainEntry: entry })))
        .rejects.toThrow(
          `Invalid sudoKeychainEntry "${entry}" for profile "test": ` +
          'must be a service/account pair without whitespace.',
        );
      expect(keyring.entry).not.toHaveBeenCalled();
    },
  );

  it('leaves environment credentials unchanged for profiles without a keychain entry', async () => {
    const legacy = makeProfile();
    expect(await resolveSudoKeychainPassword(legacy)).toBeUndefined();
    expect((await resolveCredentials(legacy)).sudoPassword).toBe('profile-fallback');
    expect(keyring.getPassword).not.toHaveBeenCalled();
  });
});
