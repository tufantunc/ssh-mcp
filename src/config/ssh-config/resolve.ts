import { stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { isAbsolute, resolve } from 'node:path';
import { OperatorError } from '../../errors.js';
import { certFilePath } from '../credential-resolver.js';
import type { AclOptions } from '../windows-acl.js';
import { evaluate, type Evaluated, type Value } from './evaluate.js';
import { SshConfigError } from './parse.js';
import { expandHome } from './pattern.js';
import { readSshConfig } from './reader.js';

/** `home` defaults to `os.homedir()`, asked only once a profile sets `sshConfigHost`. */
export interface ApplyOptions { home?: string; localUser: string; aclOptions?: AclOptions }

type Raw = Record<string, unknown>;

/** A profile failure that has no line to point at; the message ends `in <path>`. */
export class SshConfigProfileError extends OperatorError {
  constructor(message: string) {
    super(message);
    this.name = 'SshConfigProfileError';
  }
}

function homeDir(): string {
  try {
    return homedir();
  } catch (e) {
    throw Object.assign(
      new OperatorError('home directory unavailable; profiles that set sshConfigHost need it to find ~/.ssh'),
      { cause: e },
    );
  }
}

const isObj = (v: unknown): v is Raw => typeof v === 'object' && v !== null && !Array.isArray(v);

/** `%%` and the tokens named in `vars` expand; any other `%x` or any `${` returns null. */
function expandTokens(value: string, vars: Record<string, () => string>): string | null {
  if (value.includes('${')) return null;
  let bad = false;
  const out = value.replace(/%(.?)/gs, (_m, c: string) => {
    if (c === '%') return '%';
    const f = Object.hasOwn(vars, c) ? vars[c] : undefined;
    if (f === undefined) { bad = true; return ''; }
    return f();
  });
  return bad ? null : out;
}

const isYes = (a: string[]): boolean => ['yes', 'true'].includes((a[0] ?? '').toLowerCase());
const isNo = (a: string[]): boolean => ['no', 'false'].includes((a[0] ?? '').toLowerCase());

const REFUSED: Record<string, { name: string; refuse: (a: string[]) => boolean }> = {
  proxycommand: { name: 'ProxyCommand', refuse: (a) => !(a.length === 1 && a[0]!.toLowerCase() === 'none') },
  proxyusefdpass: { name: 'ProxyUseFdpass', refuse: isYes },
  localcommand: { name: 'LocalCommand', refuse: () => true },
  permitlocalcommand: { name: 'PermitLocalCommand', refuse: isYes },
  remotecommand: { name: 'RemoteCommand', refuse: () => true },
  knownhostscommand: { name: 'KnownHostsCommand', refuse: () => true },
  canonicalizehostname: { name: 'CanonicalizeHostname', refuse: (a) => !isNo(a) },
};

/** The profile's ssh config alias, trimmed; '' when absent, blank or not a string. */
const aliasOf = (p: Raw): string => (typeof p.sshConfigHost === 'string' ? p.sshConfigHost.trim() : '');

/**
 * `[defaults] sshConfigIncludeRoots`, checked here because resolution runs before the schema:
 * each entry must be absolute or start with `~/` once `~` is expanded.
 */
function includeRootsOf(value: unknown, home: string): string[] {
  if (value === undefined) return [];
  const bad = (): never => { throw new OperatorError('sshConfigIncludeRoots must be a list of absolute or ~/ directory paths'); };
  if (!Array.isArray(value)) return bad();
  return value.map((v) => {
    if (typeof v !== 'string' || v.trim() === '') return bad();
    const p = expandHome(v.trim(), home);
    return isAbsolute(p) ? resolve(p) : bad();
  });
}

interface Hop { profile: Raw; host: string; user?: string; port?: string; at: Value }

/**
 * The files read, in read order; the expanded `sshConfigIncludeRoots`; and the file
 * `sshConfigPath` names, when config.toml sets it. Roots and path are reported even when no
 * profile sets sshConfigHost, for the transfer-root gate (`sshConfigTransferExclusions`).
 */
export interface Applied { sources: { path: string; sha256: string }[]; includeRoots: string[]; configuredPath?: string }

const rawPathOf = (defaults: Raw): string => (typeof defaults.sshConfigPath === 'string' ? defaults.sshConfigPath.trim() : '');

/**
 * What `[defaults]` names when no profile is resolved, best effort and never throwing: a
 * file planted there now would be read once a profile sets sshConfigHost. The home directory
 * is asked for only when an entry needs it, and an entry that cannot be expanded to an
 * absolute path is left out; resolution refuses a malformed root once a profile needs it.
 */
function configuredOnly(defaults: Raw, knownHome: string | undefined): Applied {
  const rawPath = rawPathOf(defaults);
  const rawRoots: unknown[] = Array.isArray(defaults.sshConfigIncludeRoots) ? defaults.sshConfigIncludeRoots : [];
  if (rawPath === '' && rawRoots.length === 0) return { sources: [], includeRoots: [] };
  let home = knownHome;
  const expand = (v: string): string | undefined => {
    if (!v.startsWith('~')) return v;
    if (home === undefined) {
      try { home = homedir(); } catch { return undefined; }
    }
    // As the read does: a `~user/…` path stays as written, relative to the working directory.
    return expandHome(v, home);
  };
  const includeRoots = rawRoots
    .map((v) => (typeof v === 'string' && v.trim() !== '' ? expand(v.trim()) : undefined))
    .filter((v): v is string => v !== undefined && isAbsolute(v))
    .map((v) => resolve(v));
  const path = rawPath === '' ? undefined : expand(rawPath);
  return path === undefined ? { sources: [], includeRoots } : { sources: [], includeRoots, configuredPath: resolve(path) };
}

export async function applySshConfig(parsed: unknown, opts: ApplyOptions): Promise<Applied> {
  if (!isObj(parsed)) return { sources: [], includeRoots: [] };
  const defaults = isObj(parsed.defaults) ? parsed.defaults : {};
  const profiles = Array.isArray(parsed.profiles) ? parsed.profiles.filter(isObj) : [];
  if (!profiles.some((p) => aliasOf(p) !== '')) return configuredOnly(defaults, opts.home);
  const home = opts.home ?? homeDir();

  const rawPath = rawPathOf(defaults);
  const path = expandHome(rawPath !== '' ? rawPath : '~/.ssh/config', home);

  const includeRoots = includeRootsOf(defaults.sshConfigIncludeRoots, home);
  const { entries, sources } = await readSshConfig(path, { home, aclOptions: opts.aclOptions, includeRoots });
  const hops: Hop[] = [];

  for (const p of profiles) {
    const alias = aliasOf(p);
    if (alias === '') continue;
    const label = `Profile "${String(p.name)}" (sshConfigHost "${alias}"): `;
    const failAt = (reason: string, at: Value): never => { throw new SshConfigError(at.file, at.line, label + reason); };
    const failIn = (reason: string): never => { throw new SshConfigProfileError(`${label}${reason} in ${path}`); };

    const ev: Evaluated = evaluate(entries, {
      alias,
      localUser: opts.localUser,
      hostname: typeof p.host === 'string' ? p.host : undefined,
      user: typeof p.user === 'string' ? p.user : undefined,
    });
    if (!ev.matchedSpecific) failIn('alias not found');

    for (const [kw, rule] of Object.entries(REFUSED)) {
      const v = ev.first.get(kw);
      if (v && rule.refuse(v.args)) failAt(`${rule.name} is not supported`, v);
    }

    // OpenSSH refuses these directives with no argument or an empty one ("Missing argument"),
    // and with a second one ("extra arguments at end of line").
    const valueOf = (v: Value, name: string): string => {
      const a = v.args[0];
      if (a === undefined || a === '') return failAt(`${name} needs a value`, v);
      if (v.args.length > 1) return failAt(`${name} takes one value`, v);
      return a;
    };

    const localUser = (): string => {
      if (opts.localUser === '') {
        throw new SshConfigProfileError(`${label}local user name unavailable; set User in the ssh config or user in config.toml`);
      }
      return opts.localUser;
    };

    if (!Object.hasOwn(p, 'host')) {
      const hn = ev.first.get('hostname');
      if (hn) {
        const h = expandTokens(valueOf(hn, 'HostName'), { h: () => alias });
        p.host = h ?? failAt('HostName uses an unsupported token', hn);
      } else p.host = alias;
    }

    if (!Object.hasOwn(p, 'port')) {
      const pv = ev.first.get('port');
      if (pv) {
        const a = valueOf(pv, 'Port');
        const n = /^\d+$/.test(a) ? Number(a) : NaN;
        if (!(n >= 1 && n <= 65535)) failAt('Port out of range', pv);
        p.port = n;
      }
    }

    if (!Object.hasOwn(p, 'user')) {
      const uv = ev.first.get('user');
      if (uv) {
        const u = expandTokens(valueOf(uv, 'User'), {});
        p.user = u ?? failAt('User uses an unsupported token', uv);
      } else p.user = localUser();
    }

    const fileVars = (): Record<string, () => string> => ({
      d: () => home,
      h: () => String(p.host),
      p: () => String(typeof p.port === 'number' ? p.port : 22),
      r: () => String(p.user),
      u: localUser,
      n: () => alias,
    });
    const expandFile = (v: Value, name: string): string => {
      const raw = valueOf(v, name);
      const out = expandTokens(expandHome(raw, home), fileVars());
      if (out === null) return failAt(`${name} uses an unsupported token`, v);
      if (!isAbsolute(out)) return failAt(`${name} must be absolute or start with ~/`, v);
      return resolve(out);
    };

    // A keyRef under auth = "keychain" turns the keychain secret into a key, and under
    // "password" or a written "agent" it is a key nobody asked for, so IdentityFile only fills
    // it when auth is "key" or absent. Absent stays absent: the default agent is still offered
    // and the key is read beside it, as `ssh` does.
    if (!Object.hasOwn(p, 'keyRef') && (!Object.hasOwn(p, 'auth') || p.auth === 'key')) {
      const applied = ev.all.get('identityfile') ?? [];
      // Every applied one is obtained, not just those before the key that is chosen.
      for (const v of applied) valueOf(v, 'IdentityFile');
      const candidates = applied.filter((v) => v.args[0]!.toLowerCase() !== 'none');
      let chosen: string | undefined;
      let privateCandidate = false;
      for (const v of candidates) {
        const exp = expandFile(v, 'IdentityFile');
        // A public key (an agent or 1Password setup) is not a key file to read: the agent keeps it.
        if (exp.endsWith('.pub')) continue;
        privateCandidate = true;
        // Only a regular file is a key: a directory (`IdentityFile ~`) or a FIFO counts as missing.
        const isFile = await stat(exp).then((st) => st.isFile(), () => false);
        if (isFile) { chosen = exp; break; }
      }
      if (chosen !== undefined) p.keyRef = chosen;
      else if (privateCandidate) failIn('no IdentityFile exists');
    }

    // ssh-mcp presents a certificate only with the key file it was issued for, so without a keyRef there is nothing to pair it with.
    if (!Object.hasOwn(p, 'cert') && typeof p.keyRef === 'string') {
      const cv = ev.all.get('certificatefile')?.[0];
      if (cv) {
        // The file the connect will read, so a TOML keyRef's `~` is $HOME there, not `home`.
        const want = certFilePath(p.keyRef);
        if (expandFile(cv, 'CertificateFile') !== want) failAt('CertificateFile does not match IdentityFile', cv);
        p.cert = true;
      }
    }

    if (!Object.hasOwn(p, 'connectTimeoutMs')) {
      const tv = ev.first.get('connecttimeout');
      if (tv) {
        const a = valueOf(tv, 'ConnectTimeout');
        if (!/^\d+$/.test(a)) failAt('ConnectTimeout is not a whole number of seconds', tv);
        const n = Number(a) * 1000;
        if (!(n >= 1000 && n <= 600_000)) failAt('ConnectTimeout out of range', tv);
        p.connectTimeoutMs = n;
      }
    }

    if (!Object.hasOwn(p, 'via')) {
      const jv = ev.first.get('proxyjump');
      // Whichever of ProxyCommand (only `none` gets here) and ProxyJump was obtained first wins.
      const pc = ev.first.get('proxycommand');
      const spec = jv && !(pc && pc.seq < jv.seq) ? valueOf(jv, 'ProxyJump') : undefined;
      // OpenSSH reads ProxyJump from the line as written, up to a `#`, without unquoting or
      // unescaping, so any spelling where that differs from the token read here is refused.
      if (jv && spec !== undefined && jv.rest.split('#')[0]!.replace(/[ \t]+$/, '') !== spec) {
        failAt('ProxyJump must be one plain value, without quotes, escapes or #', jv);
      }
      if (jv && spec !== undefined && spec.toLowerCase() !== 'none') {
        if (spec.includes(',')) failAt('multi-hop ProxyJump; use via chains in config.toml', jv);
        const m = /^(?:ssh:\/\/)?(?:([^@]+)@)?(.+?)(?::(\d+))?$/.exec(spec);
        if (!m || /[:[]/.test(m[2]!)) failAt('ProxyJump is not understood', jv);
        hops.push({ profile: p, host: m![2]!, user: m![1], port: m![3], at: jv });
      }
    }
  }

  for (const hop of hops) {
    const p = hop.profile;
    const label = `Profile "${String(p.name)}" (sshConfigHost "${aliasOf(p)}"): `;
    const fail = (reason: string): never => { throw new SshConfigError(hop.at.file, hop.at.line, label + reason); };
    let targets = profiles.filter((t) => aliasOf(t) === hop.host);
    if (targets.length === 0) targets = profiles.filter((t) => t.name === hop.host);
    if (targets.length === 0) fail('ProxyJump target matches no profile');
    if (targets.length > 1) fail('ProxyJump target matches more than one profile');
    const target = targets[0]!;
    const tport = typeof target.port === 'number' ? target.port : 22;
    if ((hop.user !== undefined && hop.user !== target.user) || (hop.port !== undefined && Number(hop.port) !== tport)) {
      fail(`ProxyJump user/port disagrees with profile "${String(target.name)}"`);
    }
    p.via = target.name;
  }

  const byName = new Map<unknown, Raw>();
  for (const p of profiles) if (!byName.has(p.name)) byName.set(p.name, p);
  for (const hop of hops) {
    let cur: Raw | undefined = hop.profile;
    // An acyclic walk follows each of at most profiles.length profiles once, so running past that bound means a cycle.
    for (let steps = 0; cur !== undefined && cur.via !== undefined; steps++) {
      if (steps >= profiles.length) {
        throw new SshConfigError(hop.at.file, hop.at.line,
          `Profile "${String(hop.profile.name)}" (sshConfigHost "${aliasOf(hop.profile)}"): ProxyJump creates a via cycle`);
      }
      cur = byName.get(cur.via);
    }
  }

  return rawPath === '' ? { sources, includeRoots } : { sources, includeRoots, configuredPath: resolve(path) };
}
