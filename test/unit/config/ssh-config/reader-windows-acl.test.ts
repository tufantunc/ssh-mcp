import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { realpath as realpathCb } from 'node:fs';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { OperatorError } from '../../../../src/errors.js';
import type { AclOptions } from '../../../../src/config/windows-acl.js';

/**
 * On Windows every ssh config file read goes through the config-file ACL check, with the
 * ACL options startup was given, in place of the POSIX mode check. The check itself is
 * windows-acl.ts's and is tested there; this is the wiring.
 */
const acl = vi.hoisted(() => ({ assert: vi.fn<(path: string, opts?: AclOptions) => Promise<void>>() }));
vi.mock('../../../../src/config/windows-acl.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/config/windows-acl.js')>()),
  assertPrivateOnWindows: acl.assert,
}));

const { readSshConfig } = await import('../../../../src/config/ssh-config/reader.js');
const { loadConfigWithDigest } = await import('../../../../src/config/loader.js');

/** The native one, as the reader uses: only it expands a Windows 8.3 short name in tmpdir(). */
const realpath = promisify(realpathCb.native);
const realPlatform = Object.getOwnPropertyDescriptor(process, 'platform')!;
let home = '';

beforeEach(async () => {
  home = await realpath(await mkdtemp(join(tmpdir(), 'sshcfg-winacl-')));
  await mkdir(join(home, '.ssh'));
  await writeFile(join(home, '.ssh', 'config'), 'Include inc\nHost web1\nHostName h\nUser u\n', { mode: 0o600 });
  await writeFile(join(home, '.ssh', 'inc'), 'Host other\n', { mode: 0o600 });
  acl.assert.mockReset();
  acl.assert.mockResolvedValue(undefined);
});

afterEach(async () => {
  Object.defineProperty(process, 'platform', realPlatform);
  await rm(home, { recursive: true, force: true });
});

const asWindows = () => Object.defineProperty(process, 'platform', { ...realPlatform, value: 'win32' });

describe('readSshConfig on Windows', () => {
  it('checks the top-level and every included file with the ACL options it was given', async () => {
    const aclOptions: AclOptions = { enforce: true };
    asWindows();
    await readSshConfig(join(home, '.ssh', 'config'), { home, aclOptions });
    expect(acl.assert.mock.calls).toEqual([
      [join(home, '.ssh', 'config'), aclOptions],
      [join(home, '.ssh', 'inc'), aclOptions],
    ]);
    expect(acl.assert.mock.calls[0]![1]).toBe(aclOptions);
  });

  it('lets an ACL refusal propagate', async () => {
    acl.assert.mockRejectedValueOnce(new OperatorError('acl says no'));
    asWindows();
    await expect(readSshConfig(join(home, '.ssh', 'config'), { home })).rejects.toThrow('acl says no');
    acl.assert.mockResolvedValueOnce(undefined).mockRejectedValueOnce(new OperatorError('included file refused'));
    await expect(readSshConfig(join(home, '.ssh', 'config'), { home })).rejects.toThrow('included file refused');
  });

  it('reaches the check with the loader\'s own ACL options object', async () => {
    const cfgDir = await mkdtemp(join(tmpdir(), 'sshcfg-winacl-cfg-'));
    try {
      const path = join(cfgDir, 'config.toml');
      await writeFile(path, '[[profiles]]\nname = "web"\nsshConfigHost = "web1"\n', { mode: 0o600 });
      const opts: AclOptions = { enforce: true };
      // The loader's own config.toml check follows os.platform(), which this leaves alone.
      asWindows();
      await loadConfigWithDigest(path, opts, { home });
      expect(acl.assert).toHaveBeenCalledWith(join(home, '.ssh', 'config'), opts);
      for (const call of acl.assert.mock.calls) expect(call[1]).toBe(opts);
    } finally {
      await rm(cfgDir, { recursive: true, force: true });
    }
  });
});
