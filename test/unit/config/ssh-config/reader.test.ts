import { describe, it, expect, afterEach } from 'vitest';
import { mkdtemp, mkdir, writeFile, symlink, chmod, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readSshConfig, type Entry } from '../../../../src/config/ssh-config/reader.js';

const posixOnly = it.skipIf(process.platform === 'win32');
const homes: string[] = [];

async function makeHome(files: Record<string, string> = {}): Promise<{ home: string; ssh: string }> {
  const home = await mkdtemp(join(tmpdir(), 'sshcfg-'));
  homes.push(home);
  const ssh = join(home, '.ssh');
  await mkdir(ssh, { recursive: true });
  for (const [name, body] of Object.entries(files)) {
    await mkdir(join(ssh, name, '..'), { recursive: true });
    await writeFile(join(ssh, name), body, { mode: 0o600 });
  }
  return { home, ssh };
}

afterEach(async () => {
  while (homes.length) await rm(homes.pop()!, { recursive: true, force: true });
});

const dirs = (es: Entry[]) => es.filter((e): e is Extract<Entry, { type: 'dir' }> => e.type === 'dir');

describe('readSshConfig', () => {
  it('flattens Host blocks into cond and dir entries', async () => {
    const { home, ssh } = await makeHome({ config: 'Host a\nUser u\nHost b\nPort 2\n' });
    const { entries } = await readSshConfig(join(ssh, 'config'), { home });
    expect(entries).toHaveLength(4);
    const [ca, du, cb, dp] = entries as any[];
    expect(ca.type).toBe('cond');
    expect(ca.cond.kind).toBe('host');
    expect(ca.cond.patterns).toEqual(['a']);
    expect(du).toMatchObject({ type: 'dir', keyword: 'user', block: ca.cond.id, outer: [] });
    expect(cb.cond.id).not.toBe(ca.cond.id);
    expect(dp).toMatchObject({ type: 'dir', keyword: 'port', block: cb.cond.id });
  });

  it('reads Include globs in sorted order and lists sources in read order', async () => {
    const { home, ssh } = await makeHome({
      config: 'Include config.d/*\n',
      'config.d/20-x': 'User x\n',
      'config.d/10-y': 'User y\n',
    });
    const { entries, sources } = await readSshConfig(join(ssh, 'config'), { home });
    expect(dirs(entries).map((d) => d.args[0])).toEqual(['y', 'x']);
    expect(sources).toHaveLength(3);
    expect(sources.map((s) => s.path.split(/[\\/]/).pop())).toEqual(['config', '10-y', '20-x']);
    expect(sources[0]!.sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it('gives an Include inside a Host block outer=[id] and block=null', async () => {
    const { home, ssh } = await makeHome({ config: 'Host a\nInclude inc\n', inc: 'User q\n' });
    const { entries } = await readSshConfig(join(ssh, 'config'), { home });
    const a = entries[0] as any;
    const [d] = dirs(entries);
    expect(d).toMatchObject({ keyword: 'user', outer: [a.cond.id], block: null });
  });

  posixOnly('refuses an Include symlink that escapes ~/.ssh', async () => {
    const { home, ssh } = await makeHome({ config: 'Include config.d/*\n' });
    const outside = join(home, 'outside');
    await writeFile(outside, 'User evil\n', { mode: 0o600 });
    await mkdir(join(ssh, 'config.d'));
    await symlink(outside, join(ssh, 'config.d', 'evil'));
    await expect(readSshConfig(join(ssh, 'config'), { home })).rejects.toThrow(/Include outside ~\/\.ssh/);
  });

  posixOnly('refuses Include ../x', async () => {
    const { home, ssh } = await makeHome({ config: 'Include ../x\n' });
    await writeFile(join(home, 'x'), 'User evil\n', { mode: 0o600 });
    await expect(readSshConfig(join(ssh, 'config'), { home })).rejects.toThrow(/Include outside ~\/\.ssh/);
  });

  it('refuses a config that includes itself', async () => {
    const { home, ssh } = await makeHome({ config: 'Include config\n' });
    await expect(readSshConfig(join(ssh, 'config'), { home })).rejects.toThrow(/deeper than 16/);
  });

  posixOnly('refuses group-writable files and accepts 0644', async () => {
    const { home, ssh } = await makeHome({ config: 'User u\n' });
    await chmod(join(ssh, 'config'), 0o664);
    await expect(readSshConfig(join(ssh, 'config'), { home })).rejects.toThrow(/writable by group or others/);
    await chmod(join(ssh, 'config'), 0o644);
    await expect(readSshConfig(join(ssh, 'config'), { home })).resolves.toBeDefined();
  });

  it('refuses a file larger than 1 MiB', async () => {
    const { home, ssh } = await makeHome({ config: '#' + 'a'.repeat(1_048_576) });
    await expect(readSshConfig(join(ssh, 'config'), { home })).rejects.toThrow(/larger than 1 MiB/);
  });

  it('refuses a wildcard in a directory segment', async () => {
    const { home, ssh } = await makeHome({ config: 'Include sub*/config\n' });
    await expect(readSshConfig(join(ssh, 'config'), { home })).rejects.toThrow(/wildcard.*directory/);
  });

  it('treats an Include with no matches as empty', async () => {
    const { home, ssh } = await makeHome({ config: 'Include nomatch-*\nUser u\n' });
    const { entries } = await readSshConfig(join(ssh, 'config'), { home });
    expect(entries).toHaveLength(1);
  });

  it('reports a missing top-level file', async () => {
    const { home, ssh } = await makeHome();
    await expect(readSshConfig(join(ssh, 'config'), { home })).rejects.toThrow(/not found/);
  });
});
