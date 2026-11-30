import { describe, it, expect, afterEach, vi } from 'vitest';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, writeFile, symlink, chmod, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, parse } from 'node:path';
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

  it('reports the sha256 of each file\'s own bytes, top-level and included', async () => {
    const { home, ssh } = await makeHome({ config: 'Include inc\nHost a\n', inc: 'User q\n' });
    const { sources } = await readSshConfig(join(ssh, 'config'), { home });
    const digest = async (p: string) => createHash('sha256').update(await readFile(p)).digest('hex');
    expect(sources.map((s) => s.sha256)).toEqual([await digest(join(ssh, 'config')), await digest(join(ssh, 'inc'))]);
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

  posixOnly('refuses a glob match that is a symlink loop, as OpenSSH does', async () => {
    const h = await ssh0({ config: 'Include config.d/*\n', 'config.d/ok': 'User u\n' });
    await symlink('loop2', join(h.ssh, 'config.d', 'loop1'));
    await symlink('loop1', join(h.ssh, 'config.d', 'loop2'));
    await expect(run(h)).rejects.toThrow(/Include target cannot be read \(ELOOP\) at .*config:1/);
  });

  posixOnly('skips a dangling symlink a glob matches, as OpenSSH does', async () => {
    const h = await ssh0({ config: 'Include config.d/*\nUser u\n', 'config.d/a': 'User a\n' });
    await symlink('gone', join(h.ssh, 'config.d', 'b'));
    expect(dirs((await run(h)).entries).map((d) => d.args[0])).toEqual(['a', 'u']);
  });

  // OpenSSH's glob lstat()s the match, which succeeds, and then opening it fails ENOTDIR.
  posixOnly('refuses a glob match that is a symlink through a regular file, as OpenSSH does', async () => {
    const h = await ssh0({ config: 'Include config.d/*\n', 'config.d/a': 'User a\n', plain: 'User p\n' });
    await symlink('../plain/x', join(h.ssh, 'config.d', 'b'));
    await expect(run(h)).rejects.toThrow(/Include target cannot be read \(ENOTDIR\) at .*config:1/);
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'refuses a glob match that is a symlink into a directory it cannot search, as OpenSSH does',
    async () => {
      const h = await ssh0({ config: 'Include config.d/*\n', 'config.d/a': 'User a\n', 'locked/f': 'User l\n' });
      await symlink('../locked/f', join(h.ssh, 'config.d', 'b'));
      await chmod(join(h.ssh, 'locked'), 0o444);
      try {
        await expect(run(h)).rejects.toThrow(/Include target cannot be read \(EACCES\) at .*config:1/);
      } finally {
        await chmod(join(h.ssh, 'locked'), 0o700);
      }
    },
  );

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'skips the matches of a glob directory that is listable but not searchable, as OpenSSH does',
    async () => {
      const h = await ssh0({ config: 'Include config.d/*\nUser u\n', 'config.d/a': 'User a\n' });
      await chmod(join(h.ssh, 'config.d'), 0o444);
      try {
        expect(dirs((await run(h)).entries).map((d) => d.args[0])).toEqual(['u']);
      } finally {
        await chmod(join(h.ssh, 'config.d'), 0o700);
      }
    },
  );

  // A literal Include, as OpenSSH's glob treats it: a path it cannot lstat is no match, and
  // one it can lstat but not open stops the load. Each case checked with `ssh -G`.
  posixOnly('skips a literal Include that runs through a regular file', async () => {
    const h = await ssh0({ config: 'Include plain/x\nUser u\n', plain: 'User p\n' });
    expect(dirs((await run(h)).entries).map((d) => d.args[0])).toEqual(['u']);
  });

  posixOnly('refuses a literal Include of a symlink that runs through a regular file', async () => {
    const h = await ssh0({ config: 'Include link\n', plain: 'User p\n' });
    await symlink('plain/x', join(h.ssh, 'link'));
    await expect(run(h)).rejects.toThrow(/Include target cannot be read \(ENOTDIR\) at .*config:1/);
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'skips a literal Include in a directory it cannot search, and refuses a symlink into one',
    async () => {
      const h = await ssh0({ config: 'Include locked/f\nUser u\n', 'locked/f': 'User l\n' });
      await chmod(join(h.ssh, 'locked'), 0o444);
      try {
        expect(dirs((await run(h)).entries).map((d) => d.args[0])).toEqual(['u']);
        await writeFile(join(h.ssh, 'config'), 'Include link\n', { mode: 0o600 });
        await symlink('locked/f', join(h.ssh, 'link'));
        await expect(run(h)).rejects.toThrow(/Include target cannot be read \(EACCES\) at .*config:1/);
      } finally {
        await chmod(join(h.ssh, 'locked'), 0o700);
      }
    },
  );

  // On Windows each file read runs icacls for the ACL check, so 256 of them take seconds.
  it('caps the number of files read', async () => {
    const files: Record<string, string> = { config: 'Include config.d/*\n' };
    for (let i = 0; i < 300; i++) files[`config.d/f${String(i).padStart(3, '0')}`] = '\n';
    const h = await ssh0(files);
    await expect(run(h)).rejects.toThrow(/too many Include files/);
  }, 60_000);
});

describe('readSshConfig, includeRoots', () => {
  const orb = async (h: { home: string }, body = 'Host orb\nUser o\n') => {
    const dir = join(h.home, '.orbstack', 'ssh');
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, 'config'), body, { mode: 0o600 });
    return dir;
  };
  const run = (h: { home: string; ssh: string }, includeRoots?: string[]) =>
    readSshConfig(join(h.ssh, 'config'), { home: h.home, includeRoots });

  it('reads an Include under an extra root', async () => {
    const h = await makeHome({ config: 'Include ~/.orbstack/ssh/config\nUser me\n' });
    const dir = await orb(h);
    const { entries, sources } = await run(h, [dir]);
    expect(dirs(entries).map((d) => d.args[0])).toEqual(['o', 'me']);
    expect(sources).toHaveLength(2);
  });

  it('still refuses an Include outside ~/.ssh and every extra root', async () => {
    const h = await makeHome({ config: 'Include ~/.colima/ssh_config\n' });
    const dir = await orb(h);
    await mkdir(join(h.home, '.colima'));
    await writeFile(join(h.home, '.colima', 'ssh_config'), 'User c\n', { mode: 0o600 });
    await expect(run(h, [dir])).rejects.toThrow(/Include outside ~\/\.ssh and sshConfigIncludeRoots at .*config:1/);
  });

  it('does not accept a sibling that shares a root prefix', async () => {
    const h = await makeHome({ config: 'Include ~/.orbstack/ssh2/config\n' });
    const dir = await orb(h);
    await mkdir(join(h.home, '.orbstack', 'ssh2'));
    await writeFile(join(h.home, '.orbstack', 'ssh2', 'config'), 'User x\n', { mode: 0o600 });
    await expect(run(h, [dir])).rejects.toThrow(/Include outside/);
  });

  posixOnly('checks the real path, so a symlink under a root cannot lead out of it', async () => {
    const h = await makeHome({ config: 'Include ~/.orbstack/ssh/link\n' });
    const dir = await orb(h);
    await writeFile(join(h.home, 'elsewhere'), 'User e\n', { mode: 0o600 });
    await symlink(join(h.home, 'elsewhere'), join(dir, 'link'));
    await expect(run(h, [dir])).rejects.toThrow(/Include outside/);
  });

  it('ignores a root that does not exist', async () => {
    const h = await makeHome({ config: 'Include inc\n', inc: 'User u\n' });
    const { entries } = await run(h, [join(h.home, 'no-such-dir')]);
    expect(dirs(entries).map((d) => d.args[0])).toEqual(['u']);
  });

  it('refuses a filesystem root as an extra root', async () => {
    const h = await makeHome({ config: 'Include ~/.orbstack/ssh/config\n' });
    await orb(h);
    const fsRoot = parse(h.home).root;
    await expect(run(h, [fsRoot])).rejects.toThrow(/sshConfigIncludeRoots entry .* is a filesystem root/);
  });

  it('refuses a filesystem root even when nothing is included', async () => {
    const h = await makeHome({ config: 'User u\n' });
    const fsRoot = parse(h.home).root;
    await expect(run(h, [fsRoot])).rejects.toThrow(/is a filesystem root/);
  });

  posixOnly('applies the permission check under an extra root', async () => {
    const h = await makeHome({ config: 'Include ~/.orbstack/ssh/config\n' });
    const dir = await orb(h);
    await chmod(join(dir, 'config'), 0o666);
    await expect(run(h, [dir])).rejects.toThrow(/writable by group or others/);
  });
});
