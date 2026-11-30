import { describe, it, expect, afterEach, vi } from 'vitest';
import { execFileSync } from 'node:child_process';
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
  vi.restoreAllMocks();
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

describe('readSshConfig, fix round 1', () => {
  const ssh0 = async (files: Record<string, string>) => makeHome(files);
  const run = (h: { home: string; ssh: string }, name = 'config') => readSshConfig(join(h.ssh, name), { home: h.home });

  it('treats a missing literal Include target as no match', async () => {
    const h = await ssh0({ config: 'Include missing\nInclude /nonexistent/x\nUser u\n' });
    const { entries } = await run(h);
    expect(dirs(entries).map((d) => d.keyword)).toEqual(['user']);
  });

  posixOnly('refuses a FIFO Include target', async () => {
    const h = await ssh0({ config: 'Include pipe\n' });
    execFileSync('mkfifo', [join(h.ssh, 'pipe')]);
    await expect(run(h)).rejects.toThrow(/not a regular file/);
  });

  it('refuses a literal directory Include without a raw error', async () => {
    const h = await ssh0({ config: 'Include config.d\n', 'config.d/a': 'User a\n' });
    await expect(run(h)).rejects.toThrow(/not a regular file/);
    await expect(run(h)).rejects.toThrow(/config:1/);
  });

  posixOnly('names the error code for an unreadable Include directory', async () => {
    if (process.getuid!() === 0) return;
    const h = await ssh0({ config: 'Include config.d/*\n' });
    await mkdir(join(h.ssh, 'config.d'));
    await chmod(join(h.ssh, 'config.d'), 0o000);
    try {
      await expect(run(h)).rejects.toThrow(/Include directory cannot be read \(EACCES\)/);
    } finally {
      await chmod(join(h.ssh, 'config.d'), 0o700);
    }
  });

  posixOnly('names the error code for an unreadable Include file', async () => {
    if (process.getuid!() === 0) return;
    const h = await ssh0({ config: 'Include inc\n', inc: 'User u\n' });
    await chmod(join(h.ssh, 'inc'), 0o000);
    await expect(run(h)).rejects.toThrow(/Include target cannot be read \(EACCES\)/);
  });

  // Windows reports ENOENT for a path through a regular file, which takes the "not found" branch.
  posixOnly('names the error code for an unreadable top-level path', async () => {
    const h = await ssh0({ config: 'User u\n' });
    await expect(run(h, 'config/x')).rejects.toThrow(/cannot be read \(ENOTDIR\)/);
  });

  it('refuses a sibling directory that shares the .ssh prefix', async () => {
    const h = await ssh0({ config: 'Include ../.ssh-evil/x\n' });
    await mkdir(join(h.home, '.ssh-evil'));
    await writeFile(join(h.home, '.ssh-evil', 'x'), 'User evil\n', { mode: 0o600 });
    await expect(run(h)).rejects.toThrow(/Include outside ~\/\.ssh/);
  });

  posixOnly('refuses a file owned by someone else', async () => {
    const h = await ssh0({ config: 'User u\n' });
    vi.spyOn(process, 'getuid').mockReturnValue(424242);
    await expect(run(h)).rejects.toThrow(/not owned by you or root/);
  });

  it('tracks outer ids through nested includes', async () => {
    const h = await ssh0({ config: 'Host a\nInclude inc\nUser z\n', inc: 'Host b\nInclude inc2\n', inc2: 'User y\n' });
    const { entries } = await run(h);
    const conds = entries.filter((e) => e.type === 'cond') as any[];
    const [aId, bId] = conds.map((c) => c.cond.id);
    const y = dirs(entries).find((d) => d.args[0] === 'y')!;
    const z = dirs(entries).find((d) => d.args[0] === 'z')!;
    expect(y.outer).toEqual([aId, bId]);
    expect(y.block).toBeNull();
    expect(z.block).toBe(aId);
  });

  it('loads a top-level file outside .ssh', async () => {
    const h = await ssh0({});
    await writeFile(join(h.home, 'elsewhere'), 'User u\n', { mode: 0o600 });
    const { entries } = await readSshConfig(join(h.home, 'elsewhere'), { home: h.home });
    expect(entries).toHaveLength(1);
  });

  posixOnly('refuses an others-writable file', async () => {
    const h = await ssh0({ config: 'User u\n' });
    await chmod(join(h.ssh, 'config'), 0o602);
    await expect(run(h)).rejects.toThrow(/writable by group or others/);
  });

  it('sorts glob matches, skips subdirectories', async () => {
    const files: Record<string, string> = { config: 'Include config.d/*\n' };
    for (const n of ['50', '40', '30', '20', '10']) files[`config.d/${n}`] = `User n${n}\n`;
    files['config.d/sub/ignored'] = 'User no\n';
    const h = await ssh0(files);
    const { entries } = await run(h);
    expect(dirs(entries).map((d) => d.args[0])).toEqual(['n10', 'n20', 'n30', 'n40', 'n50']);
  });

  it('accepts an Include with a ~/.ssh path', async () => {
    const h = await ssh0({ config: 'Include ~/.ssh/inc\n', inc: 'User u\n' });
    expect(dirs((await run(h)).entries)).toHaveLength(1);
  });

  it('refuses an Include of another user\'s home', async () => {
    const h = await ssh0({ config: 'Include ~root/.ssh/inc\n', inc: 'User u\n' });
    await expect(run(h)).rejects.toThrow(/Include path not supported at .*config:1/);
  });

  it('treats a glob in a missing directory as no match', async () => {
    const h = await ssh0({ config: 'Include nodir/*\nUser u\n' });
    expect(dirs((await run(h)).entries)).toHaveLength(1);
  });

  it('does not let a wildcard match a leading dot, as OpenSSH glob does not', async () => {
    const h = await ssh0({ config: 'Include config.d/*\nInclude config.d/?old-web1\n', 'config.d/web1': 'User web\n', 'config.d/.old-web1': 'User old\n' });
    const { entries, sources } = await run(h);
    expect(dirs(entries).map((d) => d.args[0])).toEqual(['web']);
    expect(sources.map((s) => s.path.split(/[\\/]/).pop())).toEqual(['config', 'web1']);
  });

  it('reads hidden files when the pattern itself starts with a dot', async () => {
    const h = await ssh0({ config: 'Include config.d/.*\n', 'config.d/web1': 'User web\n', 'config.d/.old-web1': 'User old\n' });
    expect(dirs((await run(h)).entries).map((d) => d.args[0])).toEqual(['old']);
  });

  it('refuses a bracket class in an Include pattern', async () => {
    const h = await ssh0({ config: 'Include config.d/[w]*\n', 'config.d/web1': 'User web\n' });
    await expect(run(h)).rejects.toThrow(/Include pattern not supported at .*config:1/);
  });

  it('refuses a bracket in a directory segment of an Include', async () => {
    const h = await ssh0({ config: 'Include [c]onfig.d/web1\n', 'config.d/web1': 'User web\n', '[c]onfig.d/web1': 'User lit\n' });
    await expect(run(h)).rejects.toThrow(/Include pattern not supported at .*config:1/);
  });

  it('caps the number of files read', async () => {
    const files: Record<string, string> = { config: 'Include config.d/*\n' };
    for (let i = 0; i < 300; i++) files[`config.d/f${String(i).padStart(3, '0')}`] = '\n';
    const h = await ssh0(files);
    await expect(run(h)).rejects.toThrow(/too many Include files/);
  });
});
