import { describe, it, expect, vi } from 'vitest';
import { resolve } from 'path';
import { useConfigDir, makeHome, MINIMAL_CONFIG } from './helpers.js';
import { loadConfigWithDigest } from '../../../src/config/loader.js';
import { OperatorError } from '../../../src/errors.js';

/**
 * os.homedir() throws on a system with no resolvable home, which an ssh-config-free config must
 * survive; os.userInfo() throws under a Windows virtual account or a container with no passwd entry.
 */
const { homedirThrows, userInfoThrows, mockOs } = vi.hoisted(() => {
  const homedirThrows = { on: false };
  const userInfoThrows = { on: false };
  const mockOs = async (importOriginal: () => Promise<typeof import('node:os')>) => {
    const real = await importOriginal();
    const homedir = (): string => {
      if (homedirThrows.on) throw new Error('homedir unavailable');
      return real.homedir();
    };
    const userInfo = ((...a: Parameters<typeof real.userInfo>) => {
      if (userInfoThrows.on) throw Object.assign(new Error('userInfo unavailable'), { code: 'ENOENT' });
      return real.userInfo(...a);
    }) as typeof real.userInfo;
    return { ...real, default: { ...real, homedir, userInfo }, homedir, userInfo };
  };
  return { homedirThrows, userInfoThrows, mockOs };
});
vi.mock('os', mockOs);
vi.mock('node:os', mockOs);

const cfg = useConfigDir();

describe('loadConfigWithDigest home lookup', () => {
  it('does not ask for the home directory when no profile sets sshConfigHost', async () => {
    const path = await cfg.write(MINIMAL_CONFIG);
    homedirThrows.on = true;
    try {
      const { config, sshConfigSources, sshConfigExclusions } = await loadConfigWithDigest(path);
      expect(config.profiles[0]!.name).toBe('dev');
      expect(sshConfigSources).toEqual([]);
      expect(sshConfigExclusions).toEqual([]);
    } finally {
      homedirThrows.on = false;
    }
  });

  // The transfer-root gate still learns what [defaults] names, without the home directory:
  // a ~ entry is left out, and the load does not fail over it.
  it('reports the configured ssh config paths it can without the home directory', async () => {
    const path = await cfg.write(
      '[defaults]\nsshConfigPath = "/srv/cfg/ssh_config"\nsshConfigIncludeRoots = ["~/orb", "/srv/orb"]\n' + MINIMAL_CONFIG,
    );
    homedirThrows.on = true;
    try {
      const { sshConfigExclusions } = await loadConfigWithDigest(path);
      expect(sshConfigExclusions).toEqual([
        { path: resolve('/srv/cfg/ssh_config'), reason: 'an ssh config file' },
        { path: resolve('/srv/orb'), reason: 'an sshConfigIncludeRoots directory' },
      ]);
    } finally {
      homedirThrows.on = false;
    }
  });

  it('asks for it once a profile sets sshConfigHost', async () => {
    const path = await cfg.write('[[profiles]]\nname = "web"\nsshConfigHost = "web1"\n');
    homedirThrows.on = true;
    try {
      const err = await loadConfigWithDigest(path).then(() => null, (e: unknown) => e);
      expect(err).toBeInstanceOf(OperatorError);
      expect((err as Error).message).toBe('home directory unavailable; profiles that set sshConfigHost need it to find ~/.ssh');
    } finally {
      homedirThrows.on = false;
    }
  });
});

describe('loadConfigWithDigest local user lookup', () => {
  it('loads a config with no sshConfigHost while userInfo() throws', async () => {
    const path = await cfg.write(MINIMAL_CONFIG);
    userInfoThrows.on = true;
    try {
      const { config } = await loadConfigWithDigest(path);
      expect(config.profiles[0]!.name).toBe('dev');
    } finally {
      userInfoThrows.on = false;
    }
  });

  // The environment is not the account: where userInfo() throws, USER is unset or names
  // something else (windows-acl.ts records the same lesson), so it is not a fallback.
  it('refuses an sshConfigHost profile with no User anywhere when userInfo() throws, even with USER set', async () => {
    const home = await makeHome('Host web1\nHostName h\n');
    const path = await cfg.write('[[profiles]]\nname = "web"\nsshConfigHost = "web1"\n');
    vi.stubEnv('USER', 'env-user');
    vi.stubEnv('USERNAME', 'env-user');
    userInfoThrows.on = true;
    try {
      const err = await loadConfigWithDigest(path, {}, { home }).then(() => null, (e: unknown) => e);
      expect(err).toBeInstanceOf(OperatorError);
      expect((err as Error).message).toContain('local user name unavailable');
    } finally {
      userInfoThrows.on = false;
      vi.unstubAllEnvs();
    }
  });
});
