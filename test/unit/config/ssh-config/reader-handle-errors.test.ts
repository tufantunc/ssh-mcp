import { describe, it, expect, afterEach, vi } from 'vitest';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { OperatorError } from '../../../../src/errors.js';
import { SshConfigError } from '../../../../src/config/ssh-config/parse.js';
import { readSshConfig } from '../../../../src/config/ssh-config/reader.js';

/** Which file's handle fails (by basename, so Windows paths match too), and in which call. Reset after every test. */
const fault = vi.hoisted(() => ({ file: '' as '' | 'config' | 'inc', call: '' as '' | 'stat' | 'close' }));

vi.mock('node:fs/promises', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:fs/promises')>();
  const eio = () => Object.assign(new Error('injected'), { code: 'EIO' });
  return {
    ...real,
    open: async (...a: Parameters<typeof real.open>) => {
      const fh = await real.open(...a);
      if (fault.file !== '' && basename(String(a[0])) === fault.file) {
        if (fault.call === 'stat') fh.stat = async () => { throw eio(); };
        if (fault.call === 'close') {
          const close = fh.close.bind(fh);
          fh.close = async () => { await close(); throw eio(); };
        }
      }
      return fh;
    },
  };
});

let home = '';
afterEach(async () => {
  fault.file = '';
  fault.call = '';
  await rm(home, { recursive: true, force: true });
});

async function setup(): Promise<string> {
  home = await mkdtemp(join(tmpdir(), 'sshcfg-fh-'));
  await mkdir(join(home, '.ssh'));
  await writeFile(join(home, '.ssh', 'config'), 'Include inc\n', { mode: 0o600 });
  await writeFile(join(home, '.ssh', 'inc'), 'User u\n', { mode: 0o600 });
  return join(home, '.ssh', 'config');
}

describe('readSshConfig file handle failures', () => {
  it.each(['stat', 'close'] as const)('reports a failed %s of the top-level file as an operator error', async (call) => {
    const path = await setup();
    Object.assign(fault, { file: 'config', call });
    const err = await readSshConfig(path, { home }).then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(OperatorError);
    expect((err as Error).message).toMatch(/^ssh config .*config cannot be read \(EIO\)$/);
  });

  it.each(['stat', 'close'] as const)('reports a failed %s of an included file at the Include line', async (call) => {
    const path = await setup();
    Object.assign(fault, { file: 'inc', call });
    const err = await readSshConfig(path, { home }).then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(SshConfigError);
    expect((err as Error).message).toMatch(/^Include target cannot be read \(EIO\) at .*config:1$/);
  });
});
