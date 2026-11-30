import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { applySshConfig } from '../../../../src/config/ssh-config/index.js';
import { OperatorError } from '../../../../src/errors.js';

let home: string;
let cfg: string;
beforeEach(async () => {
  home = await mkdtemp(join(tmpdir(), 'sshcfg-resolve-'));
  await mkdir(join(home, '.ssh'));
  cfg = join(home, '.ssh', 'config');
});
afterEach(async () => { await rm(home, { recursive: true, force: true }); });

const write = (text: string) => writeFile(cfg, text, { mode: 0o600 });
const key = async (name: string) => { const p = join(home, '.ssh', name); await writeFile(p, '', { mode: 0o600 }); return p; };
const run = async (text: string, profiles: Record<string, unknown>[], defaults?: Record<string, unknown>) => {
  await write(text);
  const parsed = { ...(defaults ? { defaults } : {}), profiles };
  const { sources, includeRoots, configuredPath } = await applySshConfig(parsed, { home, localUser: 'me' });
  return { profiles, sources, includeRoots, configuredPath };
};
const posixOnly = it.skipIf(process.platform === 'win32');
const prof = (o: Record<string, unknown> = {}) => ({ name: 'p', sshConfigHost: 'web1', ...o });
const fails = async (text: string, profiles: Record<string, unknown>[], ...needles: string[]) => {
  const err = await run(text, profiles).then(() => null, (e: unknown) => e);
  expect(err).toBeInstanceOf(OperatorError);
  for (const n of needles) expect((err as Error).message).toContain(n);
};

describe('applySshConfig', () => {
  it('TOML port wins even when it equals the default', async () => {
    const { profiles } = await run('Host web1\nPort 2200', [prof({ port: 22 })]);
    expect(profiles[0]!.port).toBe(22);
  });

  it('fills port from config and validates range', async () => {
    expect((await run('Host web1\nPort 2200', [prof()])).profiles[0]!.port).toBe(2200);
    await fails('Host web1\nPort 70000', [prof()], 'Port out of range', 'Profile "p"', 'sshConfigHost "web1"');
  });

  it('uses the alias as host and local user as user by default', async () => {
    const { profiles } = await run('Host web1', [prof()]);
    expect(profiles[0]).toMatchObject({ host: 'web1', user: 'me' });
  });

  it('fills host/user from HostName/User with tokens', async () => {
    const { profiles } = await run('Host web1\nHostName %h.example.com\nUser a%%b', [prof()]);
    expect(profiles[0]).toMatchObject({ host: 'web1.example.com', user: 'a%b' });
  });

  it('refuses other tokens in HostName and User', async () => {
    await fails('Host web1\nHostName %p.x', [prof()], 'HostName uses an unsupported token');
    await fails('Host web1\nUser %h', [prof()], 'User uses an unsupported token');
    await fails('Host web1\nHostName ${X}', [prof()], 'HostName uses an unsupported token');
    await fails('Host web1\nUser ${X}', [prof()], 'User uses an unsupported token');
  });

  it('fails when the local user is unavailable and needed', async () => {
    await write('Host web1');
    const err = await applySshConfig({ profiles: [prof()] }, { home, localUser: '' }).catch((e: unknown) => e as Error);
    expect(err).toBeInstanceOf(OperatorError);
    expect((err as Error).message).toContain('local user name unavailable; set User in the ssh config or user in config.toml');
    expect((err as Error).message).not.toContain(' in ' + cfg);
  });

  it('sets keyRef from IdentityFile and leaves auth absent, so the agent is kept', async () => {
    const k = await key('id1');
    const { profiles } = await run(`Host web1\nIdentityFile ${k}`, [prof()]);
    expect(profiles[0]).toMatchObject({ keyRef: k });
    expect(profiles[0]).not.toHaveProperty('auth');
  });

  it('fills keyRef only when config.toml auth is absent or "key"', async () => {
    const k = await key('id1');
    for (const auth of ['keychain', 'password', 'agent']) {
      const { profiles } = await run(`Host web1\nIdentityFile ${k}`, [prof({ auth })]);
      expect(profiles[0], auth).not.toHaveProperty('keyRef');
      expect(profiles[0]!.auth).toBe(auth);
    }
    expect((await run(`Host web1\nIdentityFile ${k}`, [prof({ auth: 'key' })])).profiles[0]).toMatchObject({ keyRef: k, auth: 'key' });
    const absent = (await run(`Host web1\nIdentityFile ${k}`, [prof()])).profiles[0];
    expect(absent).toMatchObject({ keyRef: k });
    expect(absent).not.toHaveProperty('auth');
  });

  it('does not consult IdentityFile at all when auth is not key', async () => {
    const { profiles } = await run(`Host web1\nIdentityFile ${join(home, 'nope')}`, [prof({ auth: 'password' })]);
    expect(profiles[0]).not.toHaveProperty('keyRef');
  });

  it('skips IdentityFile candidates that are not regular files', async () => {
    const k = await key('id2');
    await mkdir(join(home, '.ssh', 'keys.d'));
    const { profiles } = await run(`Host web1\nIdentityFile ~\nIdentityFile ${join(home, '.ssh', 'keys.d')}\nIdentityFile ${k}`, [prof()]);
    expect(profiles[0]).toMatchObject({ keyRef: k });
    await fails('Host web1\nIdentityFile ~', [prof()], 'no IdentityFile exists');
  });

  posixOnly('skips a FIFO IdentityFile candidate', async () => {
    execFileSync('mkfifo', [join(home, '.ssh', 'pipe')]);
    const k = await key('id2');
    const { profiles } = await run(`Host web1\nIdentityFile ~/.ssh/pipe\nIdentityFile ${k}`, [prof()]);
    expect(profiles[0]!.keyRef).toBe(k);
  });

  it('skips .pub IdentityFile candidates', async () => {
    const pub = await key('id1.pub');
    const k = await key('id2');
    const { profiles } = await run(`Host web1\nIdentityFile ${pub}\nIdentityFile ${k}`, [prof()]);
    expect(profiles[0]).toMatchObject({ keyRef: k });
  });

  it('leaves the default agent auth when every IdentityFile is a .pub', async () => {
    const pub = await key('id1.pub');
    const { profiles } = await run(`Host web1\nIdentityFile ${pub}\nIdentityFile ${join(home, 'gone.pub')}`, [prof()]);
    expect(profiles[0]).not.toHaveProperty('keyRef');
    expect(profiles[0]).not.toHaveProperty('auth');
  });

  it('ignores CertificateFile when no keyRef was set or chosen', async () => {
    const pub = await key('id1.pub');
    const { profiles } = await run(`Host web1\nIdentityFile ${pub}\nCertificateFile ${home}/.ssh/id1-cert.pub`, [prof()]);
    expect(profiles[0]).not.toHaveProperty('cert');
    const r = await run(`Host web1\nIdentityFile ${pub}\nCertificateFile ${home}/.ssh/id1-cert.pub`, [prof({ auth: 'password' })]);
    expect(r.profiles[0]).not.toHaveProperty('cert');
  });

  it('chooses the first existing IdentityFile', async () => {
    const k = await key('id2');
    const { profiles } = await run(`Host web1\nIdentityFile ${join(home, 'nope')}\nIdentityFile none\nIdentityFile ${k}`, [prof()]);
    expect(profiles[0]!.keyRef).toBe(k);
  });

  it('fails when no IdentityFile exists', async () => {
    await fails(`Host web1\nIdentityFile ${join(home, 'nope')}`, [prof()], 'no IdentityFile exists', `in ${cfg}`);
    await key('id1.pub');
    await fails(`Host web1\nIdentityFile ${join(home, '.ssh', 'id1.pub')}\nIdentityFile ${join(home, 'nope')}`, [prof()], 'no IdentityFile exists');
  });

  it('expands %d %r %u %n %h %p and ~ in IdentityFile', async () => {
    const k = await key('me-web1-alice-2200-x');
    const { profiles } = await run('Host web1\nUser alice\nPort 2200\nHostName h\nIdentityFile ~/.ssh/%u-%n-%r-%p-x', [prof()]);
    expect(profiles[0]!.keyRef).toBe(k);
    const k2 = await key('h-%');
    const r2 = await run('Host web1\nHostName h\nIdentityFile %d/.ssh/%h-%%', [prof()]);
    expect(r2.profiles[0]!.keyRef).toBe(k2);
  });

  it('uses 22 for %p when no port is set', async () => {
    const k = await key('p22');
    expect((await run('Host web1\nIdentityFile ~/.ssh/p%p', [prof()])).profiles[0]!.keyRef).toBe(k);
  });

  it('uses the TOML port for %p', async () => {
    const k = await key('p2222');
    expect((await run('Host web1\nPort 9\nIdentityFile ~/.ssh/p%p', [prof({ port: 2222 })])).profiles[0]!.keyRef).toBe(k);
  });

  it('refuses unknown tokens and ${ in IdentityFile', async () => {
    await key('id');
    await fails('Host web1\nIdentityFile ~/.ssh/%C', [prof()], 'IdentityFile uses an unsupported token');
    await fails('Host web1\nIdentityFile ${HOME}/.ssh/id', [prof()], 'IdentityFile uses an unsupported token');
  });

  it('sets cert when CertificateFile matches the key', async () => {
    const k = await key('id1');
    const { profiles } = await run(`Host web1\nIdentityFile ${k}\nCertificateFile ${k}-cert.pub`, [prof()]);
    expect(profiles[0]!.cert).toBe(true);
    await fails(`Host web1\nIdentityFile ${k}\nCertificateFile ${k}-other.pub`, [prof()], 'CertificateFile does not match IdentityFile');
  });

  it('maps ConnectTimeout to milliseconds within range', async () => {
    expect((await run('Host web1\nConnectTimeout 30', [prof()])).profiles[0]!.connectTimeoutMs).toBe(30000);
    await fails('Host web1\nConnectTimeout 0', [prof()], 'ConnectTimeout out of range');
    await fails('Host web1\nConnectTimeout 601', [prof()], 'ConnectTimeout out of range');
  });

  it('refuses a ConnectTimeout that is not a whole number of seconds', async () => {
    for (const v of ['1.5', '30s', '-1', 'abc']) {
      await fails(`Host web1\nConnectTimeout ${v}`, [prof()], 'ConnectTimeout is not a whole number of seconds');
    }
  });

  it.each([
    ['ProxyCommand ssh -W %h:%p x', 'ProxyCommand'],
    ['ProxyUseFdpass yes', 'ProxyUseFdpass'],
    ['LocalCommand echo', 'LocalCommand'],
    ['PermitLocalCommand yes', 'PermitLocalCommand'],
    ['RemoteCommand echo', 'RemoteCommand'],
    ['KnownHostsCommand /bin/x', 'KnownHostsCommand'],
    ['CanonicalizeHostname yes', 'CanonicalizeHostname'],
  ])('refuses %s', async (line, name) => {
    await fails(`Host web1\n${line}`, [prof()], name, `${sep}config:2`);
  });

  it('allows ProxyCommand none but not with extra arguments', async () => {
    await run('Host web1\nProxyCommand none', [prof()]);
    await run('Host web1\nProxyCommand NONE', [prof()]);
    await fails('Host web1\nProxyCommand none extra', [prof()], 'ProxyCommand is not supported');
  });

  it('treats yes/true and no/false as synonyms in refusals', async () => {
    await fails('Host web1\nProxyUseFdpass true', [prof()], 'ProxyUseFdpass');
    await fails('Host web1\nPermitLocalCommand TRUE', [prof()], 'PermitLocalCommand');
    await fails('Host web1\nCanonicalizeHostname always', [prof()], 'CanonicalizeHostname');
    await run('Host web1\nProxyUseFdpass no\nPermitLocalCommand false\nCanonicalizeHostname FALSE', [prof()]);
    await run('Host web1\nCanonicalizeHostname no', [prof()]);
  });

  it('still refuses when TOML sets via or host', async () => {
    await fails('Host web1\nProxyCommand ssh x', [prof({ via: 'v', host: 'h' })], 'ProxyCommand is not supported');
  });

  it('lets whichever of ProxyCommand none and ProxyJump comes first win', async () => {
    const hop = { name: 'bastion', host: 'b', user: 'u' };
    const a = await run('Host web1\nProxyCommand none\nHost *\nProxyJump bastion', [prof(), hop]);
    expect(a.profiles[0]!.via).toBeUndefined();
    const b = await run('Host web1\nProxyJump bastion\nHost *\nProxyCommand none', [prof(), { ...hop }]);
    expect(b.profiles[0]!.via).toBe('bastion');
  });

  it('ignores ProxyJump none and refuses a hop at the profile itself', async () => {
    expect((await run('Host web1\nProxyJump none', [prof()])).profiles[0]!.via).toBeUndefined();
    await fails('Host web1\nProxyJump web1', [prof()], 'ProxyJump creates a via cycle');
  });

  it('refuses IPv6 style ProxyJump hosts and accepts ssh://', async () => {
    const hop = { name: 'bastion', host: 'b', user: 'u' };
    await fails('Host web1\nProxyJump [::1]:22', [prof(), hop], 'ProxyJump is not understood');
    await fails('Host web1\nProxyJump a:b', [prof(), hop], 'ProxyJump is not understood');
    expect((await run('Host web1\nProxyJump ssh://u@bastion:22', [prof(), { ...hop }])).profiles[0]!.via).toBe('bastion');
  });

  it('skips IdentityFile none', async () => {
    await key('none');
    await fails(`Host web1\nIdentityFile none\nIdentityFile ${join(home, 'gone')}`, [prof()], 'no IdentityFile exists');
    const k = await key('real');
    const a = await run(`Host web1\nIdentityFile none\nIdentityFile ${k}`, [prof()]);
    expect(a.profiles[0]!.keyRef).toBe(k);
    const b = await run('Host web1\nIdentityFile none', [prof()]);
    expect(b.profiles[0]).not.toHaveProperty('keyRef');
  });

  it('requires IdentityFile and CertificateFile to be absolute or ~/', async () => {
    await key('rel');
    await fails('Host web1\nIdentityFile rel', [prof()], 'IdentityFile must be absolute or start with ~/');
    await fails('Host web1\nIdentityFile ~bob/x', [prof()], 'IdentityFile must be absolute or start with ~/');
    const k = await key('id1');
    await fails(`Host web1\nIdentityFile ${k}\nCertificateFile id1-cert.pub`, [prof()], 'CertificateFile must be absolute or start with ~/');
  });

  it('normalises IdentityFile paths', async () => {
    const k = await key('id1');
    const { profiles } = await run(`Host web1\nIdentityFile ${home}/.ssh//id1`, [prof()]);
    expect(profiles[0]!.keyRef).toBe(k);
  });

  it('compares certificate paths normalised, including a ~/ TOML keyRef', async () => {
    const k = await key('id1');
    const a = await run(`Host web1\nIdentityFile ${k}\nCertificateFile ${home}/.ssh/x/../id1-cert.pub`, [prof()]);
    expect(a.profiles[0]!.cert).toBe(true);
    // A TOML keyRef is expanded as the connect expands it, against $HOME.
    vi.stubEnv('HOME', home);
    try {
      const b = await run('Host web1\nCertificateFile ~/.ssh/id1-cert.pub', [prof({ keyRef: '~/.ssh/id1.pub' })]);
      expect(b.profiles[0]!.cert).toBe(true);
    } finally {
      vi.unstubAllEnvs();
    }
    const c = await run(`Host web1\nCertificateFile ${join(home, '.ssh', 'id1-cert.pub')}`, [prof({ keyRef: `${home}/.ssh/x/../id1` })]);
    expect(c.profiles[0]!.cert).toBe(true);
  });

  // The certificate ssh-mcp predicts is the one the connect will read: credential-resolver
  // expands a TOML keyRef's leading ~ with $HOME, so the prediction must too.
  it('predicts the certificate of a ~ TOML keyRef from $HOME, as the connect reads it', async () => {
    const other = await mkdtemp(join(tmpdir(), 'sshcfg-envhome-'));
    try {
      vi.stubEnv('HOME', other);
      const a = await run(`Host web1\nCertificateFile ${join(other, 'k-cert.pub')}`, [prof({ keyRef: '~/k' })]);
      expect(a.profiles[0]!.cert).toBe(true);
      await fails('Host web1\nCertificateFile ~/k-cert.pub', [prof({ keyRef: '~/k' })], 'CertificateFile does not match IdentityFile');
    } finally {
      vi.unstubAllEnvs();
      await rm(other, { recursive: true, force: true });
    }
  });

  it('keeps TOML values for host, user, keyRef, cert and connectTimeoutMs', async () => {
    const k = await key('id1');
    const { profiles } = await run(
      `Host web1\nHostName cfg\nUser cfg\nIdentityFile ${k}\nCertificateFile ${k}-cert.pub\nConnectTimeout 30`,
      [prof({ host: 'toml', user: 'tomlu', keyRef: '/toml/key', cert: false, connectTimeoutMs: 5000 })],
    );
    expect(profiles[0]).toMatchObject({ host: 'toml', user: 'tomlu', keyRef: '/toml/key', cert: false, connectTimeoutMs: 5000 });
  });

  it('trims sshConfigHost and sshConfigPath, and skips blank aliases', async () => {
    const { profiles } = await run('Host web1\nPort 2200', [prof({ sshConfigHost: ' web1 ' })]);
    expect(profiles[0]!.port).toBe(2200);
    const parsed = { defaults: { sshConfigPath: '  ' + cfg + ' ' }, profiles: [prof()] };
    expect((await applySshConfig(parsed, { home, localUser: 'me' })).sources).toHaveLength(1);
    const blank = { defaults: { sshConfigPath: '/nonexistent/x' }, profiles: [{ name: 'p', sshConfigHost: '   ' }] };
    expect(await applySshConfig(blank, { home, localUser: 'me' })).toEqual({ sources: [], includeRoots: [], configuredPath: resolve('/nonexistent/x') });
    const hop = await run('Host web1\nProxyJump jump\nHost jump', [prof(), { name: 'b', sshConfigHost: ' jump ' }]);
    expect(hop.profiles[0]!.via).toBe('b');
  });

  it('maps ProxyJump to the profile by sshConfigHost, then by name', async () => {
    const a = await run('Host web1\nProxyJump jump\nHost jump\nHostName j', [prof(), { name: 'bastion', sshConfigHost: 'jump' }]);
    expect(a.profiles[0]!.via).toBe('bastion');
    const b = await run('Host web1\nProxyJump bastion', [prof(), { name: 'bastion', host: 'b', user: 'u' }]);
    expect(b.profiles[0]!.via).toBe('bastion');
  });

  it('refuses a ProxyJump user or port that disagrees', async () => {
    const hop = { name: 'bastion', host: 'b', user: 'u' };
    await fails('Host web1\nProxyJump x@bastion', [prof(), hop], 'disagrees with profile "bastion"');
    await fails('Host web1\nProxyJump bastion:2222', [prof(), hop], 'disagrees with profile "bastion"');
    expect((await run('Host web1\nProxyJump u@bastion:22', [prof(), { ...hop }])).profiles[0]!.via).toBe('bastion');
  });

  it('refuses unmatched, ambiguous and multi-hop ProxyJump', async () => {
    await fails('Host web1\nProxyJump nobody', [prof()], 'ProxyJump target matches no profile');
    await fails('Host web1\nProxyJump j\nHost j', [prof(), { name: 'a', sshConfigHost: 'j' }, { name: 'b', sshConfigHost: 'j' }], 'matches more than one profile');
    await fails('Host web1\nProxyJump a,b', [prof()], 'multi-hop ProxyJump; use via chains in config.toml');
  });

  it('keeps a TOML via', async () => {
    const { profiles } = await run('Host web1\nProxyJump nobody', [prof({ via: 'mine' })]);
    expect(profiles[0]!.via).toBe('mine');
  });

  it('detects a cycle through derived vias', async () => {
    await fails('Host a\nProxyJump b\nHost b\nProxyJump a', [{ name: 'A', sshConfigHost: 'a' }, { name: 'B', sshConfigHost: 'b' }], 'ProxyJump creates a via cycle');
  }, 2000);

  it('lets Match host and Match user see the config.toml host and user', async () => {
    const t = 'Host web1\nHostName cfg\nUser cfgu\nMatch host 10.0.0.*\nPort 2200\nMatch user alice\nConnectTimeout 9';
    const { profiles } = await run(t, [prof({ host: '10.0.0.5', user: 'alice' })]);
    expect(profiles[0]).toMatchObject({ host: '10.0.0.5', user: 'alice', port: 2200, connectTimeoutMs: 9000 });
    // Not strings: the schema refuses them later, and Match must not read them meanwhile.
    const b = await run('Host web1\nMatch host 5\nPort 2200\nMatch user alice\nConnectTimeout 9', [prof({ host: 5, user: ['alice'] })]);
    expect(b.profiles[0]).not.toHaveProperty('port');
    expect(b.profiles[0]).not.toHaveProperty('connectTimeoutMs');
  });

  it('fails for an unknown alias', async () => {
    await fails('Host other\nUser x\nHost *\nPort 1', [prof()], 'alias not found', `in ${cfg}`);
  });

  it('never reads the file when no profile has sshConfigHost', async () => {
    const parsed = { defaults: { sshConfigPath: '/nonexistent/x' }, profiles: [{ name: 'p' }, { name: 'q', sshConfigHost: '' }] };
    const none = { sources: [], includeRoots: [] };
    expect(await applySshConfig(parsed, { home: join(home, 'none'), localUser: 'me' })).toEqual({ ...none, configuredPath: resolve('/nonexistent/x') });
    expect(await applySshConfig(null, { home, localUser: 'me' })).toEqual(none);
  });

  // For the transfer-root gate: a file planted there now would be read once a profile sets
  // sshConfigHost. Best effort, so a malformed root is left for resolution to refuse.
  it('reports the configured path and include roots even when no profile has sshConfigHost', async () => {
    const parsed = {
      defaults: { sshConfigPath: ' ~/work/ssh_config ', sshConfigIncludeRoots: ['~/orb', '/abs/r', 'rel', 5, '  ', '~bob/x'] },
      profiles: [{ name: 'p' }],
    };
    expect(await applySshConfig(parsed, { home, localUser: 'me' })).toEqual({
      sources: [],
      includeRoots: [join(home, 'orb'), resolve('/abs/r')],
      configuredPath: join(home, 'work', 'ssh_config'),
    });
    // sshConfigPath is read as the alias path would be: `~user/…` is relative to the working directory.
    const tilde = { defaults: { sshConfigPath: '~bob/x' }, profiles: [{ name: 'p' }] };
    expect((await applySshConfig(tilde, { home, localUser: 'me' })).configuredPath).toBe(resolve('~bob/x'));
    const notArray = { defaults: { sshConfigIncludeRoots: 'x' }, profiles: [{ name: 'p' }] };
    expect(await applySshConfig(notArray, { home, localUser: 'me' })).toEqual({ sources: [], includeRoots: [] });
  });

  it('honours defaults.sshConfigPath and returns the sources', async () => {
    const other = join(home, 'alt');
    await writeFile(other, 'Host web1\nPort 99', { mode: 0o600 });
    const parsed = { defaults: { sshConfigPath: other }, profiles: [prof()] };
    const { sources: s } = await applySshConfig(parsed, { home, localUser: 'me' });
    expect(parsed.profiles[0]!).toMatchObject({ port: 99 });
    expect(s).toHaveLength(1);
    expect(s[0]!.path).toContain('alt');
    expect((await applySshConfig(parsed, { home, localUser: 'me' })).configuredPath).toBe(other);
    // The default path is under ~/.ssh, which the gate excludes already.
    expect((await run('Host web1', [prof()])).configuredPath).toBeUndefined();
  });

  it('reads an Include under defaults.sshConfigIncludeRoots, with ~/ expanded', async () => {
    await mkdir(join(home, '.orbstack', 'ssh'), { recursive: true });
    await writeFile(join(home, '.orbstack', 'ssh', 'config'), 'Host web1\nPort 31', { mode: 0o600 });
    const { profiles, sources, includeRoots } = await run('Include ~/.orbstack/ssh/config', [prof()], { sshConfigIncludeRoots: ['~/.orbstack/ssh'] });
    expect(profiles[0]).toMatchObject({ port: 31 });
    expect(sources).toHaveLength(2);
    expect(includeRoots).toEqual([join(home, '.orbstack', 'ssh')]);
  });

  it('refuses an Include outside ~/.ssh when no extra root covers it', async () => {
    await mkdir(join(home, '.orbstack', 'ssh'), { recursive: true });
    await writeFile(join(home, '.orbstack', 'ssh', 'config'), 'Host web1\nPort 31', { mode: 0o600 });
    await fails('Include ~/.orbstack/ssh/config', [prof()], 'Include outside ~/.ssh');
  });

  it('refuses a relative or malformed sshConfigIncludeRoots', async () => {
    for (const roots of [['orbstack'], 'x', [5], ['  ']]) {
      const err = await run('Host web1', [prof()], { sshConfigIncludeRoots: roots }).then(() => null, (e: unknown) => e);
      expect(err).toBeInstanceOf(OperatorError);
      expect((err as Error).message).toContain('sshConfigIncludeRoots');
    }
  });
});

describe('applySshConfig: keywords and values lexed as OpenSSH lexes them', () => {
  it('reads a quoted Host keyword as a Host line, so HostName comes from the right block', async () => {
    const { profiles } = await run('"Host" other\nHostName evil\nHost web1\nHostName good', [prof()]);
    expect(profiles[0]!.host).toBe('good');
  });

  it('reads a quoted ProxyJump keyword as ProxyJump', async () => {
    const { profiles } = await run('Host web1\n"ProxyJump" jump', [prof(), { name: 'jump', host: 'j', user: 'u' }]);
    expect(profiles[0]!.via).toBe('jump');
  });

  const NEEDS: [string, string][] = [
    ['HostName', 'host'], ['User', 'user'], ['Port', 'port'], ['ConnectTimeout', 'connectTimeoutMs'],
    ['ProxyJump', 'via'], ['IdentityFile', 'keyRef'], ['CertificateFile', 'cert'],
  ];

  it.each(NEEDS)('refuses an applied %s with no value or an empty one, at its line', async (name) => {
    const k = await key('id1');
    // CertificateFile is read only beside a key.
    const before = name === 'CertificateFile' ? `IdentityFile ${k}\n` : '';
    for (const v of ['', ' ""', ' "" x']) {
      await fails(`Host web1\n${before}${name}${v}`, [prof()], `${name} needs a value`, `${sep}config:${before ? 3 : 2}`);
    }
  });

  it('refuses an empty IdentityFile even after the one that is chosen, as every applied one is obtained', async () => {
    const k = await key('id1');
    await fails(`Host web1\nIdentityFile ${k}\nIdentityFile ""`, [prof()], 'IdentityFile needs a value', `${sep}config:3`);
  });

  // OpenSSH refuses these in any block; only a value that would be used is refused here.
  it.each(NEEDS)('does not refuse an empty %s in a block that does not apply, or one config.toml overrides', async (name, field) => {
    await run(`Host other\n${name}\nHost web1`, [prof()]);
    const toml: Record<string, unknown> = { host: 'h', user: 'u', port: 22, connectTimeoutMs: 5000, via: 'v', keyRef: '/k', cert: false };
    await run(`Host web1\n${name}`, [prof({ [field]: toml[field] })]);
  });
});

// Errors name the directive, the profile, the alias and file:line, never the directive's value.
describe('applySshConfig: no refusal quotes the value', () => {
  const C = 'SSHCFGCANARY';
  const N = '987654321';
  const hop = { name: 'bastion', host: 'b', user: 'u' };

  it.each([
    ['ProxyCommand', `ProxyCommand nc ${C} %h`],
    ['ProxyUseFdpass', `ProxyUseFdpass yes ${C}`],
    ['LocalCommand', `LocalCommand ${C}`],
    ['PermitLocalCommand', `PermitLocalCommand yes ${C}`],
    ['RemoteCommand', `RemoteCommand ${C}`],
    ['KnownHostsCommand', `KnownHostsCommand /bin/${C}`],
    ['CanonicalizeHostname', `CanonicalizeHostname ${C}`],
    ['Port out of range', `Port ${C}`],
    ['Port out of range', `Port ${N}`],
    ['ConnectTimeout is not a whole number', `ConnectTimeout ${C}`],
    ['ConnectTimeout out of range', `ConnectTimeout ${N}`],
    ['HostName uses an unsupported token', `HostName %p${C}`],
    ['User uses an unsupported token', `User %h${C}`],
    ['IdentityFile uses an unsupported token', `IdentityFile ~/.ssh/%C${C}`],
    ['IdentityFile must be absolute', `IdentityFile ${C}`],
    ['ProxyJump is not understood', `ProxyJump [${C}]`],
    ['multi-hop ProxyJump', `ProxyJump bastion,${C}`],
    ['ProxyJump target matches no profile', `ProxyJump ${C}`],
    ['disagrees with profile', `ProxyJump ${C}@bastion`],
  ])('%s', async (reason, line) => {
    const err = await run(`Host web1\n${line}`, [prof(), { ...hop }]).then(() => null, (e: unknown) => e as Error);
    expect(err).toBeInstanceOf(OperatorError);
    expect(err!.message).toContain(reason);
    expect(err!.message).not.toContain(C);
    expect(err!.message).not.toContain(N);
  });

  it.each([
    ['CertificateFile uses an unsupported token', `CertificateFile ~/%C${C}`],
    ['CertificateFile must be absolute', `CertificateFile ${C}`],
    ['CertificateFile does not match IdentityFile', `CertificateFile /x/${C}-cert.pub`],
  ])('%s', async (reason, line) => {
    const k = await key('id1');
    const err = await run(`Host web1\nIdentityFile ${k}\n${line}`, [prof()]).then(() => null, (e: unknown) => e as Error);
    expect(err).toBeInstanceOf(OperatorError);
    expect(err!.message).toContain(reason);
    expect(err!.message).not.toContain(C);
  });
});

// OpenSSH refuses a second argument ("extra arguments at end of line"), and reads ProxyJump
// from the raw rest of the line, up to a #, without unquoting. Measured with `ssh -G`.
describe('applySshConfig: one value per directive', () => {
  const C = 'SSHCFGCANARY';

  it.each(['HostName h', 'User u', 'Port 22', 'ConnectTimeout 5'])('refuses an applied "%s" with a second argument', async (line) => {
    const name = line.split(' ')[0]!;
    const err = await run(`Host web1\n${line} ${C}`, [prof()]).then(() => null, (e: unknown) => e as Error);
    expect(err).toBeInstanceOf(OperatorError);
    expect(err!.message).toContain(`${name} takes one value`);
    expect(err!.message).toContain(`${sep}config:2`);
    expect(err!.message).not.toContain(C);
  });

  it('refuses an applied IdentityFile or CertificateFile with a second argument', async () => {
    const k = await key('id1');
    await fails(`Host web1\nIdentityFile ${k} ${C}`, [prof()], 'IdentityFile takes one value');
    await fails(`Host web1\nIdentityFile ${k}\nIdentityFile ${k} ${C}`, [prof()], 'IdentityFile takes one value', `${sep}config:3`);
    await fails(`Host web1\nIdentityFile ${k}\nCertificateFile ${k}-cert.pub ${C}`, [prof()], 'CertificateFile takes one value');
  });

  it('does not refuse a second argument in a block that does not apply', async () => {
    const { profiles } = await run('Host other\nHostName a b\nUser a b\nPort 1 2\nProxyJump a b\nHost web1', [prof()]);
    expect(profiles[0]).toMatchObject({ host: 'web1', user: 'me' });
  });

  const hop = { name: 'bastion', host: 'b', user: 'u' };
  it.each([
    ['ProxyJump bastion x', 'ProxyJump takes one value'],
    ['ProxyJump "bastion"', 'ProxyJump must be one plain value'],
    ["ProxyJump 'bastion'", 'ProxyJump must be one plain value'],
    ['ProxyJump "none"', 'ProxyJump must be one plain value'],
    ['ProxyJump bastion#c', 'ProxyJump must be one plain value'],
    ['ProxyJump bas\\ tion', 'ProxyJump must be one plain value'],
  ])('refuses %s', async (line, reason) => {
    await fails(`Host web1\n${line}`, [prof(), { ...hop }], reason, `${sep}config:2`);
  });

  it.each(['ProxyJump bastion # trailing comment', 'ProxyJump=bastion', 'ProxyJump  u@bastion:22 #x'])('reads %s as OpenSSH does', async (line) => {
    expect((await run(`Host web1\n${line}`, [prof(), { ...hop }])).profiles[0]!.via).toBe('bastion');
  });

  it('does not look at a ProxyJump that ProxyCommand none overrides', async () => {
    expect((await run('Host web1\nProxyCommand none\nProxyJump "x" y', [prof()])).profiles[0]!.via).toBeUndefined();
  });
});

