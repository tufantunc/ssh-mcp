import { createHash } from 'node:crypto';
import { constants, realpath as realpathCb, type Stats } from 'node:fs';
import { lstat, open, readdir, stat, type FileHandle } from 'node:fs/promises';
import { dirname, basename, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { OperatorError } from '../../errors.js';
import { isWithinRoot } from '../path-containment.js';
import { assertPrivateOnWindows, type AclOptions } from '../windows-acl.js';
import { parseSshConfig, SshConfigError } from './parse.js';
import { expandHome, patternToRegExp } from './pattern.js';

export type Cond =
  | { id: number; kind: 'host'; patterns: string[]; file: string; line: number }
  | { id: number; kind: 'match'; args: string[]; file: string; line: number };
export type Entry =
  | { type: 'cond'; cond: Cond; outer: number[] }
  | { type: 'dir'; keyword: string; args: string[]; rest: string; file: string; line: number; outer: number[]; block: number | null };
export interface ReadResult { entries: Entry[]; sources: { path: string; sha256: string }[] }
/**
 * `includeRoots`: absolute directories an `Include` may read from besides `~/.ssh`
 * (`[defaults] sshConfigIncludeRoots`). The top-level file is never checked against them.
 */
export interface ReaderOptions { home: string; aclOptions?: AclOptions; includeRoots?: string[] }

const MAX_DEPTH = 16;
const MAX_BYTES = 1_048_576;
const MAX_FILES = 256;

const hasWild = (s: string): boolean => /[*?]/.test(s);

/** The native binding, as tools/local-path.ts uses: it expands Windows 8.3 short names, so one path has one spelling. */
const realpath = promisify(realpathCb.native);

export async function readSshConfig(path: string, opts: ReaderOptions): Promise<ReadResult> {
  const sshDir = join(opts.home, '.ssh');
  const isWindows = process.platform === 'win32';
  const entries: Entry[] = [];
  const sources: { path: string; sha256: string }[] = [];
  let nextId = 0;
  let fileCount = 0;
  const codeOf = (e: unknown): string => (e as NodeJS.ErrnoException).code ?? 'UNKNOWN';
  let roots: string[] | undefined;

  /** Real paths of `~/.ssh` and every extra root; one that does not exist is left out. */
  async function containmentRoots(): Promise<string[]> {
    if (roots === undefined) {
      const out: string[] = [];
      try { out.push(await realpath(sshDir)); } catch { /* no ~/.ssh: nothing is under it */ }
      for (const extra of opts.includeRoots ?? []) {
        let r: string;
        try { r = await realpath(extra); } catch (e) {
          const code = codeOf(e);
          if (code === 'ENOENT' || code === 'ENOTDIR') continue;
          throw new OperatorError(`sshConfigIncludeRoots entry ${extra} cannot be read (${code})`);
        }
        // A filesystem root would put every file on the machine in reach of an Include.
        if (dirname(r) === r) throw new OperatorError(`sshConfigIncludeRoots entry ${extra} is a filesystem root`);
        out.push(r);
      }
      roots = out;
    }
    return roots;
  }

  function checkPermissions(s: Stats, real: string): void {
    if (s.mode & 0o022) throw new OperatorError(`ssh config ${real} is writable by group or others`);
    if (s.uid !== process.getuid!() && s.uid !== 0) throw new OperatorError(`ssh config ${real} is not owned by you or root`);
  }

  async function expand(pattern: string, file: string, line: number): Promise<string[]> {
    // OpenSSH's glob also knows bracket classes, in any segment; matching `[` literally would
    // silently diverge. Checked on the argument as written, so a `[` in the home path is fine.
    if (pattern.includes('[')) throw new SshConfigError(file, line, 'Include pattern not supported');
    const tilded = expandHome(pattern, opts.home);
    if (tilded.startsWith('~')) throw new SshConfigError(file, line, 'Include path not supported');
    const p = resolve(sshDir, tilded);
    const dir = dirname(p);
    const base = basename(p);
    if (hasWild(dir)) throw new SshConfigError(file, line, 'Include has a wildcard in a directory segment; only the last path segment may have one');
    if (!hasWild(base)) return [p];
    let names: string[];
    try { names = await readdir(dir); } catch (e) {
      const code = codeOf(e);
      if (code === 'ENOENT' || code === 'ENOTDIR') return [];
      throw new SshConfigError(file, line, `Include directory cannot be read (${code})`);
    }
    const re = patternToRegExp(base, { starMatchesSlash: false, wildLeadingDot: false });
    const out: string[] = [];
    for (const n of names.filter((x) => re.test(x)).sort()) {
      try {
        const s = await stat(join(dir, n));
        if (s.isFile()) out.push(join(dir, n));
      } catch (e) {
        // As OpenSSH: its glob drops a match it cannot lstat (a directory it may list but not
        // search), and of the matches it then fails to open it skips only a missing one (a
        // dangling symlink). Anything else, a symlink loop included, stops the load.
        const code = codeOf(e);
        if (code === 'ENOENT') continue;
        if (code === 'EACCES' && !(await lstat(join(dir, n)).then(() => true, () => false))) continue;
        throw new SshConfigError(file, line, `Include target cannot be read (${code})`);
      }
    }
    return out;
  }

  async function readBounded(fh: FileHandle): Promise<Buffer> {
    const buf = Buffer.alloc(MAX_BYTES + 1);
    let n = 0;
    while (n < buf.length) {
      const { bytesRead } = await fh.read(buf, n, buf.length - n, null);
      if (bytesRead === 0) break;
      n += bytesRead;
    }
    return buf.subarray(0, n);
  }

  async function load(file: string, depth: number, outer: number[], included: boolean, site?: { file: string; line: number }): Promise<void> {
    const refuse = (siteReason: string, topReason: string): never => {
      throw site ? new SshConfigError(site.file, site.line, siteReason) : new OperatorError(`ssh config ${file} ${topReason}`);
    };
    if (depth > MAX_DEPTH) refuse('Include nested deeper than 16', 'is nested too deep');
    if (++fileCount > MAX_FILES) refuse('too many Include files', 'is one file too many');
    let real: string;
    try { real = await realpath(file); } catch (e) {
      const code = codeOf(e);
      // As the glob path and OpenSSH: a missing target is no match, and so is one that cannot
      // even be lstat'd (a path through a regular file, or in a directory it cannot search);
      // a symlink that leads through one of those stops the load.
      if (included && (code === 'ENOENT'
        || ((code === 'ENOTDIR' || code === 'EACCES') && !(await lstat(file).then(() => true, () => false))))) {
        fileCount--;
        return;
      }
      if (!included && code === 'ENOENT') {
        throw new OperatorError(`ssh config ${file} not found; it is needed by profiles that set sshConfigHost`);
      }
      return refuse(`Include target cannot be read (${code})`, `cannot be read (${code})`);
    }
    if (included && !(await containmentRoots()).some((r) => isWithinRoot(r, real))) {
      const where = opts.includeRoots?.length ? '~/.ssh and sshConfigIncludeRoots' : '~/.ssh';
      refuse(`Include outside ${where}`, `is outside ${where}`);
    }
    const unreadable = (e: unknown): never => refuse(`Include target cannot be read (${codeOf(e)})`, `cannot be read (${codeOf(e)})`);
    let fh: FileHandle;
    try {
      fh = await open(real, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    } catch (e) {
      return unreadable(e);
    }
    let bytes: Buffer;
    try {
      let s: Stats;
      try { s = await fh.stat(); } catch (e) { return unreadable(e); }
      if (!s.isFile()) refuse('Include target is not a regular file', 'is not a regular file');
      if (isWindows) await assertPrivateOnWindows(real, opts.aclOptions);
      else checkPermissions(s, real);
      if (s.size > MAX_BYTES) throw new OperatorError(`ssh config ${real} is larger than 1 MiB`);
      try { bytes = await readBounded(fh); } catch (e) { return unreadable(e); }
      if (bytes.length > MAX_BYTES) throw new OperatorError(`ssh config ${real} is larger than 1 MiB`);
    } catch (e) {
      // The refusal above is the error worth reporting; a close failing on top of it is not.
      await fh.close().catch(() => undefined);
      throw e;
    }
    try { await fh.close(); } catch (e) { unreadable(e); }
    sources.push({ path: real, sha256: createHash('sha256').update(bytes).digest('hex') });

    let block: number | null = null;
    for (const l of parseSshConfig(bytes.toString('utf8'), real)) {
      if (l.keyword === 'host' || l.keyword === 'match') {
        const id = nextId++;
        const cond: Cond = l.keyword === 'host'
          ? { id, kind: 'host', patterns: l.args, file: l.file, line: l.line }
          : { id, kind: 'match', args: l.args, file: l.file, line: l.line };
        entries.push({ type: 'cond', cond, outer });
        block = id;
      } else if (l.keyword === 'include') {
        const inner = block !== null ? [...outer, block] : outer;
        for (const pat of l.args) {
          for (const f of await expand(pat, l.file, l.line)) {
            await load(f, depth + 1, inner, true, { file: l.file, line: l.line });
          }
        }
      } else {
        entries.push({ type: 'dir', keyword: l.keyword, args: l.args, rest: l.rest, file: l.file, line: l.line, outer, block });
      }
    }
  }

  // Checked up front, so a bad entry is reported whether or not anything is included.
  await containmentRoots();
  await load(path, 0, [], false);
  return { entries, sources };
}
