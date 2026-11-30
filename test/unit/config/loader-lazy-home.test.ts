import { describe, it, expect, vi } from 'vitest';
import { useConfigDir, MINIMAL_CONFIG } from './helpers.js';
import { loadConfigWithDigest } from '../../../src/config/loader.js';
import { OperatorError } from '../../../src/errors.js';

/** os.homedir() throws on a system with no resolvable home, which an ssh-config-free config must survive. */
const { homedirThrows, mockOs } = vi.hoisted(() => {
  const homedirThrows = { on: false };
  const mockOs = async (importOriginal: () => Promise<typeof import('node:os')>) => {
    const real = await importOriginal();
    const homedir = (): string => {
      if (homedirThrows.on) throw new Error('homedir unavailable');
      return real.homedir();
    };
    return { ...real, default: { ...real, homedir }, homedir };
  };
  return { homedirThrows, mockOs };
});
vi.mock('os', mockOs);
vi.mock('node:os', mockOs);

const cfg = useConfigDir();

describe('loadConfigWithDigest home lookup', () => {
  it('does not ask for the home directory when no profile sets sshConfigHost', async () => {
    const path = await cfg.write(MINIMAL_CONFIG);
    homedirThrows.on = true;
    try {
      const { config, sshConfigSources } = await loadConfigWithDigest(path);
      expect(config.profiles[0]!.name).toBe('dev');
      expect(sshConfigSources).toEqual([]);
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
