import { describe, it, expect, beforeEach } from 'vitest';
import { chmod, mkdir, rm, writeFile } from 'fs/promises';
import { dirname } from 'path';
import { platform, userInfo } from 'os';
import { join, sep } from 'path';
import { useConfigDir, MINIMAL_CONFIG, makeHome, refusal, guardHome } from './helpers.js';
import { loadConfigWithDigest, getProfile, checkPermissions } from '../../../src/config/loader.js';
import type { AppConfig } from '../../../src/types.js';
import { defaultsFromArgv, loadAppConfig } from '../../../src/cli.js';
import { getConfigPath } from '../../../src/config/paths.js';
import { OperatorError, ConfigSchemaError, ConfigNotFoundError } from '../../../src/errors.js';
import { diffProfiles } from '../../../src/config/reload-diff.js';
import { SshConfigError } from '../../../src/config/ssh-config/parse.js';

const cfg = useConfigDir();

describe('loadConfigWithDigest', () => {
  it('loads a valid config with defaults applied', async () => {
    const path = await cfg.write(`
[defaults]
defaultProfile = "dev"

[[profiles]]
name = "dev"
host = "localhost"
port = 2222
user = "test"
auth = "password"
`);
    const { config } = await loadConfigWithDigest(path);
    expect(config.defaults.defaultProfile).toBe('dev');
    expect(config.defaults.sessionMaxPerConnection).toBe(5);
    expect(config.profiles).toHaveLength(1);
    expect(config.profiles[0].name).toBe('dev');
    expect(config.profiles[0].port).toBe(2222);
    expect(config.profiles[0].sessionMaxPerConnection).toBe(5);
  });

  it('reads sshConfigHost on a profile and keeps the explicit host and user', async () => {
    const path = await cfg.write(`
[[profiles]]
name = "web"
host = "web.example"
user = "u"
sshConfigHost = "x"
`);
    const home = await makeHome('Host x\nPort 2200\n');
    const { config } = await loadConfigWithDigest(path, {}, { home });
    expect(config.profiles[0].sshConfigHost).toBe('x');
    expect(config.profiles[0].host).toBe('web.example');
  });

  it('loads a single-line profile description as written, tabs and quotes included', async () => {
    const path = await cfg.write(`${MINIMAL_CONFIG}description = "Logs\\tare in \\"logs/\\""\n`);
    const { config } = await loadConfigWithDigest(path);
    expect(config.profiles[0].description).toBe('Logs\tare in "logs/"');
  });

  it.each([
    ['multiline TOML', '"""first\nsecond"""'],
    ['trailing LF', '"note\\n"'],
    ['CR', '"first\\rsecond"'],
    ['vertical tab', '"first\\u000Bsecond"'],
    ['form feed', '"first\\fsecond"'],
    ['next line', '"first\\u0085second"'],
    ['line separator', '"first\\u2028second"'],
    ['paragraph separator', '"first\\u2029second"'],
  ])('rejects a line break in a profile description (%s)', async (_label, value) => {
    const path = await cfg.write(`${MINIMAL_CONFIG}description = ${value}\n`);
    await expect(loadConfigWithDigest(path)).rejects.toThrow('profiles.0.description: description must be a single line');
  });

  it('resolves an sshConfigHost profile to the same Profile as its written-out twin', async () => {
    const home = await makeHome('Host web1\nHostName 10.0.0.5\nPort 2200\nUser ops\n');
    const viaAlias = await cfg.write(`
[[profiles]]
name = "web"
sshConfigHost = "web1"
`);
    const { config: a, sshConfigSources } = await loadConfigWithDigest(viaAlias, {}, { home });
    const twin = await cfg.write(`
[[profiles]]
name = "web"
host = "10.0.0.5"
port = 2200
user = "ops"
`);
    const { config: b } = await loadConfigWithDigest(twin, {}, { home });
    const { sshConfigHost, ...rest } = a.profiles[0];
    expect(sshConfigHost).toBe('web1');
    expect(rest).toEqual(b.profiles[0]);
    expect(sshConfigSources).toHaveLength(1);
    expect(sshConfigSources[0].path).toBe(join(home, '.ssh', 'config'));
    expect(sshConfigSources[0].sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it('takes the user from the local account when the ssh config sets none', async () => {
    const home = await makeHome('Host web1\nHostName h\n');
    const path = await cfg.write('[[profiles]]\nname = "web"\nsshConfigHost = "web1"\n');
    const { config } = await loadConfigWithDigest(path, {}, { home });
    expect(config.profiles[0].user).toBe(userInfo().username);
  });

  it('reports no ssh config sources when no profile uses sshConfigHost', async () => {
    const path = await cfg.write();
    const { sshConfigSources } = await loadConfigWithDigest(path, {}, { home: '/nonexistent/home' });
    expect(sshConfigSources).toEqual([]);
  });

  it('rejects with SshConfigError when the ssh config uses a refused directive', async () => {
    const home = await makeHome('Host web1\nProxyCommand nc %h %p\n');
    const path = await cfg.write('[[profiles]]\nname = "web"\nsshConfigHost = "web1"\n');
    const err = await refusal(loadConfigWithDigest(path, {}, { home }), SshConfigError);
    expect(err).toBeInstanceOf(OperatorError);
  });

  it('reads defaults.sshConfigPath as given', async () => {
    const path = await cfg.write(`
[defaults]
sshConfigPath = "/etc/ssh/ssh_config"

[[profiles]]
name = "web"
host = "web.example"
user = "u"
`);
    const { config } = await loadConfigWithDigest(path);
    expect(config.defaults.sshConfigPath).toBe('/etc/ssh/ssh_config');
  });

  it('rejects a non-string defaults.sshConfigPath', async () => {
    const path = await cfg.write(`
[defaults]
sshConfigPath = 5

[[profiles]]
name = "web"
host = "web.example"
user = "u"
`);
    await expect(loadConfigWithDigest(path)).rejects.toThrow(ConfigSchemaError);
  });

  it('reads defaults.sshConfigIncludeRoots and rejects a non-list', async () => {
    const ok = await cfg.write(`
[defaults]
sshConfigIncludeRoots = ["~/.orbstack/ssh"]

[[profiles]]
name = "web"
host = "web.example"
user = "u"
`);
    expect((await loadConfigWithDigest(ok)).config.defaults.sshConfigIncludeRoots).toEqual(['~/.orbstack/ssh']);
    const bad = await cfg.write(`
[defaults]
sshConfigIncludeRoots = "~/.orbstack/ssh"

[[profiles]]
name = "web"
host = "web.example"
user = "u"
`);
    await expect(loadConfigWithDigest(bad)).rejects.toThrow(ConfigSchemaError);
  });

  it('reads an independent sudo keychain entry with SSH key authentication', async () => {
    const path = await cfg.write(`
[[profiles]]
name = "dev"
host = "localhost"
user = "u"
auth = "key"
keyRef = "~/.ssh/id_ed25519"
sudoKeychainEntry = "ssh-mcp/dev-sudo"
`);
    const { config } = await loadConfigWithDigest(path);
    expect(config.profiles[0].auth).toBe('key');
    expect(config.profiles[0].sudoKeychainEntry).toBe('ssh-mcp/dev-sudo');
  });

  it.each(['', 'service', 'service/', '/account', 'a/b/c', 'a b/c'])(
    'rejects malformed sudo keychain entry %j', async (entry) => {
      const path = await cfg.write(`
[[profiles]]
name = "dev"
host = "localhost"
user = "u"
sudoKeychainEntry = ${JSON.stringify(entry)}
`);
      await expect(loadConfigWithDigest(path)).rejects.toThrow(/sudoKeychainEntry/);
    },
  );

  it("reads keyboardInteractive and connectTimeoutMs per profile, 'off' and 20000 by default", async () => {
    const path = await cfg.write(`
[[profiles]]
name = "plain"
host = "a"
user = "u"

[[profiles]]
name = "bmc"
host = "b"
user = "u"
keyboardInteractive = "password"
connectTimeoutMs = 90000
`);
    const { config } = await loadConfigWithDigest(path);
    const [plain, bmc] = config.profiles;
    expect(plain.keyboardInteractive).toBe('off');
    expect(plain.connectTimeoutMs).toBe(20000);
    expect(bmc.keyboardInteractive).toBe('password');
    expect(bmc.connectTimeoutMs).toBe(90000);
  });

  // A config reload compares profiles field by field. If the default existed only as "unset",
  // writing it out (as the README's example profile does) would read as a change to a field
  // that closes the connection.
  it('reads a profile that writes the two defaults out the same as one that leaves them unset', async () => {
    const profile = (extra: string) => cfg.write(`
[[profiles]]
name = "dev"
host = "localhost"
user = "u"
${extra}
`);
    const before = (await loadConfigWithDigest(await profile(''))).config.profiles;
    const after = (await loadConfigWithDigest(
      await profile('keyboardInteractive = "off"\nconnectTimeoutMs = 20000'),
    )).config.profiles;
    expect(diffProfiles(before, after).changed).toEqual([]);
  });

  it('refuses a keyboardInteractive mode it does not know, and the old boolean', async () => {
    for (const value of ['"always"', 'true']) {
      const path = await cfg.write(`
[[profiles]]
name = "dev"
host = "localhost"
user = "u"
keyboardInteractive = ${value}
`);
      await expect(loadConfigWithDigest(path)).rejects.toThrow(/keyboardInteractive/);
    }
  });

  // One second to ten minutes. Each bound is checked on both sides, so an off-by-one moves a
  // test, and a fraction is refused rather than handed to setTimeout.
  it('takes connectTimeoutMs from 1000 to 600000 whole milliseconds, and nothing else', async () => {
    const withTimeout = (value: string) => cfg.write(`
[[profiles]]
name = "dev"
host = "localhost"
user = "u"
connectTimeoutMs = ${value}
`);
    for (const value of ['0', '999', '600001', '1500.5']) {
      await expect(loadConfigWithDigest(await withTimeout(value))).rejects.toThrow(/connectTimeoutMs/);
    }
    for (const value of [1000, 600000]) {
      const { config } = await loadConfigWithDigest(await withTimeout(String(value)));
      expect(config.profiles[0].connectTimeoutMs).toBe(value);
    }
  });

  // Regression: [defaults] used to be validated but only two session keys were
  // ever merged into profiles, so a documented default silently did nothing —
  // an approvalMode that never applies is a security downgrade, not a papercut.
  it('cascades every [defaults] key into profiles that omit it', async () => {
    const path = await cfg.write(`
[defaults]
approvalMode = "ask-all"
commandTimeoutMs = 30000
commandMaxChars = 1234
commandMaxOutputBytes = 2048
commandOutputTruncation = "tail"
sessionBackgroundMaxMs = 111000
sessionMaxPerConnection = 9
sessionIdleTimeoutMs = 222000
transferMaxBytes = 4096
transferTimeoutMs = 7000

[[profiles]]
name = "dev"
host = "localhost"
user = "test"
`);
    const { config } = await loadConfigWithDigest(path);
    const p = config.profiles[0];
    expect(p.approvalPolicy).toBe('ask-all');
    expect(p.timeout).toBe(30000);
    expect(p.maxChars).toBe(1234);
    expect(p.maxOutputBytes).toBe(2048);
    expect(p.outputTruncation).toBe('tail');
    expect(p.sessionBackgroundMaxMs).toBe(111000);
    expect(p.sessionMaxPerConnection).toBe(9);
    expect(p.sessionIdleTimeoutMs).toBe(222000);
    expect(p.transferMaxBytes).toBe(4096);
    expect(p.transferTimeoutMs).toBe(7000);
  });

  describe('the streaming transfer settings', () => {
    it('defaults to a byte cap and an idle budget that are coherent with each other', async () => {
      const path = await cfg.write(MINIMAL_CONFIG);
      const { config } = await loadConfigWithDigest(path);
      // 256 MiB and a 5-minute *idle* budget. The pairing is the point of #206:
      // an earlier proposal shipped a 1 GiB cap against a 60s wall-clock
      // timeout, which demanded 17.9 MB/s sustained to be reachable at all.
      expect(config.defaults.transferMaxBytes).toBe(268_435_456);
      expect(config.defaults.transferTimeoutMs).toBe(300_000);
      expect(config.profiles[0].transferMaxBytes).toBe(268_435_456);
      expect(config.profiles[0].transferTimeoutMs).toBe(300_000);
    });

    it('has no transferRoot unless the operator wrote one', async () => {
      const path = await cfg.write(MINIMAL_CONFIG);
      // Absence is the refusal: the streaming file tools have no "anywhere"
      // setting, so an operator who did not choose a directory has not
      // consented to those tools touching local disk.
      expect((await loadConfigWithDigest(path)).config.defaults.transferRoot).toBeUndefined();
    });

    it('reads a transferRoot from [defaults]', async () => {
      const path = await cfg.write(`${MINIMAL_CONFIG}
[defaults]
transferRoot = "/srv/ssh-mcp-transfers"
`);
      expect((await loadConfigWithDigest(path)).config.defaults.transferRoot).toBe('/srv/ssh-mcp-transfers');
    });

    it('lets a profile override the cap and the budget but not the root', async () => {
      const path = await cfg.write(`
[defaults]
transferRoot = "/srv/transfers"
transferMaxBytes = 4096
transferTimeoutMs = 7000

[[profiles]]
name = "slow-link"
host = "localhost"
user = "test"
transferMaxBytes = 512
transferTimeoutMs = 60000
`);
      const { config } = await loadConfigWithDigest(path);
      expect(config.profiles[0].transferMaxBytes).toBe(512);
      expect(config.profiles[0].transferTimeoutMs).toBe(60_000);
      // transferRoot names a directory on this machine, not anything about a
      // host, so it is refused on a profile rather than quietly ignored.
      await expect(loadConfigWithDigest(await cfg.write(`
[[profiles]]
name = "dev"
host = "localhost"
user = "test"
transferRoot = "/tmp/elsewhere"
`))).rejects.toThrow(/transferRoot/);
    });

    it('refuses a zero or negative cap rather than reading it as unlimited', async () => {
      // 0 means "unlimited" for commandQuotaPerDay and approvalGrantTtlMs in
      // this same file. It must not mean that here, where it would remove the
      // only bound on how much a single call writes to local disk.
      for (const value of ['0', '-1']) {
        await expect(loadConfigWithDigest(await cfg.write(`
[defaults]
transferMaxBytes = ${value}

[[profiles]]
name = "dev"
host = "localhost"
user = "test"
`))).rejects.toThrow(/transferMaxBytes/);
      }
    });
  });

  it('lets an explicit profile value override [defaults]', async () => {
    const path = await cfg.write(`
[defaults]
approvalMode = "ask-all"
commandTimeoutMs = 30000

[[profiles]]
name = "dev"
host = "localhost"
user = "test"
approvalPolicy = "auto"
timeout = 5000
`);
    const { config } = await loadConfigWithDigest(path);
    expect(config.profiles[0].approvalPolicy).toBe('auto');
    expect(config.profiles[0].timeout).toBe(5000);
  });

  it('falls back to schema defaults when [defaults] is absent', async () => {
    const path = await cfg.write(`
[[profiles]]
name = "dev"
host = "localhost"
user = "test"
`);
    const { config } = await loadConfigWithDigest(path);
    const p = config.profiles[0];
    expect(p.approvalPolicy).toBe('ask-destructive');
    expect(p.timeout).toBe(60_000);
    expect(p.maxOutputBytes).toBe(1_048_576);
    expect(p.outputTruncation).toBe('head');
  });

  it('lets a profile override outputTruncation', async () => {
    const path = await cfg.write(`
[defaults]
commandOutputTruncation = "tail"

[[profiles]]
name = "inherits"
host = "localhost"
user = "test"

[[profiles]]
name = "overrides"
host = "localhost"
user = "test"
outputTruncation = "head"
`);
    const { config } = await loadConfigWithDigest(path);
    expect(config.defaults.commandOutputTruncation).toBe('tail');
    expect(config.profiles.find((p) => p.name === 'inherits')?.outputTruncation).toBe('tail');
    expect(config.profiles.find((p) => p.name === 'overrides')?.outputTruncation).toBe('head');
  });

  it('keeps head as the truncation default when run from flags, with no config file', () => {
    // defaultsFromArgv is its own copy of the defaults; the schema test above does not
    // reach it, and a 'tail' here would change every flags-only setup.
    expect(defaultsFromArgv({}).commandOutputTruncation).toBe('head');
  });

  it('rejects unknown profile keys instead of silently dropping them', async () => {
    const path = await cfg.write(`
[[profiles]]
name = "dev"
host = "localhost"
user = "test"
hostFingerprint = "SHA256:abc"
`);
    // hostFingerprint was accepted-but-unimplemented; a user pinning with it
    // got plain TOFU. Unknown keys must now fail loudly.
    await expect(loadConfigWithDigest(path)).rejects.toThrow(/hostFingerprint|Config validation/);
  });

  it('rejects config with no profiles', async () => {
    const path = await cfg.write(`
[defaults]
defaultProfile = "dev"
`);
    await expect(loadConfigWithDigest(path)).rejects.toThrow(/profiles/);
  });

  it('rejects invalid approval mode', async () => {
    const path = await cfg.write(`
[[profiles]]
name = "dev"
host = "localhost"
user = "test"
approvalPolicy = "yolo"
`);
    await expect(loadConfigWithDigest(path)).rejects.toThrow();
  });

  // POSIX only. Windows has no mode bits — Node synthesises 0o666 for every
  // file there, chmod cannot change it, and the check is skipped as a result
  // (#138). Running the assertion on Windows would test the emulation layer.
  it.skipIf(platform() === 'win32')('rejects world-readable config', async () => {
    const path = await cfg.write(`
[[profiles]]
name = "dev"
host = "localhost"
user = "test"
`, 0o644);
    await expect(loadConfigWithDigest(path)).rejects.toThrow(/group\/world accessible/);
  });

  it('rejects malformed TOML', async () => {
    const path = await cfg.write(`this is not = valid = toml [[[[`);
    await expect(loadConfigWithDigest(path)).rejects.toThrow(/Failed to parse TOML/);
  });

  it('applies per-profile overrides for session limits', async () => {
    const path = await cfg.write(`
[defaults]
sessionMaxPerConnection = 5

[[profiles]]
name = "prod"
host = "prod.example.com"
user = "deploy"
sessionMaxPerConnection = 2
`);
    const { config } = await loadConfigWithDigest(path);
    expect(config.profiles[0].sessionMaxPerConnection).toBe(2);
  });
});

/**
 * Two profiles with one name used to load: the live connection used the first entry
 * (getProfile's `find`) while a reload's diff and swap used the last (a Map), so the
 * two disagreed about which host and user the name meant. Refused by the loader, which
 * startup and reload both run, naming the indices and never the name.
 */
describe('duplicate profile names', () => {
  const NAME = 'dup-name-7c1e';
  const dupConfig = `
[[profiles]]
name = "${NAME}"
host = "a.example.test"
user = "test"

[[profiles]]
name = "other"
host = "b.example.test"
user = "test"

[[profiles]]
name = "${NAME}"
host = "c.example.test"
user = "test"
`;

  it('refuse to start, naming the field path and the index it repeats', async () => {
    const path = await cfg.write(dupConfig);
    const err: any = await loadAppConfig({ config: path }).catch((e) => e);
    expect(err).toBeInstanceOf(OperatorError);
    expect(err.message).toContain('profiles[2].name');
    expect(err.message).toContain('profiles[0].name');
    expect(err.message).toContain(path);
    expect(err.message).not.toContain(NAME);
  });
});

describe('loadAppConfig with the default path', () => {
  it('runs with every variable getConfigPath reads pointed at the guard directory', () => {
    for (const k of ['HOME', 'USERPROFILE', 'XDG_CONFIG_HOME', 'APPDATA']) expect(process.env[k], k).toBe(guardHome());
  });

  it('refuses, rather than falling back to unconfigured, when the ssh config is missing', async () => {
    const path = getConfigPath();
    // This test writes to the default path, so it must never be the developer's real config.
    expect(path.startsWith(guardHome() + sep)).toBe(true);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, '[[profiles]]\nname = "web"\nsshConfigHost = "web1"\n', { mode: 0o600 });
    try {
      const err = await refusal(loadAppConfig({}));
      expect(err).not.toBeInstanceOf(ConfigNotFoundError);
    } finally {
      await rm(path, { force: true });
    }
  });
});

describe('getProfile', () => {
  let config: AppConfig;

  beforeEach(async () => {
    const path = await cfg.write(`
[defaults]
defaultProfile = "dev"

[[profiles]]
name = "dev"
host = "localhost"
user = "test"

[[profiles]]
name = "prod"
host = "prod.example.com"
user = "deploy"
`);
    ({ config } = await loadConfigWithDigest(path));
  });

  it('returns default profile when no name given', () => {
    const p = getProfile(config);
    expect(p.name).toBe('dev');
  });

  it('returns named profile', () => {
    const p = getProfile(config, 'prod');
    expect(p.name).toBe('prod');
  });

  it('throws for unknown profile', () => {
    expect(() => getProfile(config, 'staging')).toThrow(/not found/);
  });

  // Reported in #54: with several hosts configured and no default chosen, the
  // old fallback ran the command against profiles[0] — no argument, no warning,
  // and typically the first host written down, which tends to be production.
  describe('ambiguous selection', () => {
    async function configWithoutDefault(...names: string[]): Promise<AppConfig> {
      const path = await cfg.write(
        names.map((n) => `\n[[profiles]]\nname = "${n}"\nhost = "${n}.example.com"\nuser = "test"\n`).join(''),
      );
      return (await loadConfigWithDigest(path)).config;
    }

    it('refuses to guess between several profiles', async () => {
      const c = await configWithoutDefault('prod', 'staging', 'dev');
      expect(() => getProfile(c)).toThrow(/No profile selected/);
    });

    it('names the candidates and both ways out', async () => {
      const c = await configWithoutDefault('prod', 'staging');
      // An error that does not say what to do next just moves the guessing.
      expect(() => getProfile(c)).toThrow(/prod, staging/);
      expect(() => getProfile(c)).toThrow(/defaultProfile/);
    });

    it('still resolves when only one profile exists', async () => {
      const c = await configWithoutDefault('only');
      expect(getProfile(c).name).toBe('only');
    });

    it('still resolves when the caller names one', async () => {
      const c = await configWithoutDefault('prod', 'staging');
      expect(getProfile(c, 'staging').name).toBe('staging');
    });
  });
});

describe('checkPermissions', () => {
  // The reproduction for #138, and the reason the Windows CI job exists: this
  // is the exact shape of config that used to be rejected there — a normal
  // file, created normally, in the documented location.
  it.runIf(platform() === 'win32')('accepts an ordinary Windows file', async () => {
    const path = await cfg.write(MINIMAL_CONFIG);
    await expect(checkPermissions(path)).resolves.toBeUndefined();
    // Asserts the config was actually parsed, and — via inspectAcl — that the ACL
    // check produced a verdict rather than being waved through. `toBeTruthy()`
    // was satisfied by the fail-open path, so this test used to pass whether or
    // not the check ran at all.
    const { inspectAcl } = await import('../../../src/config/windows-acl.js');
    expect((await inspectAcl(path)).status).toBe('restricted');
    expect((await loadConfigWithDigest(path)).config.profiles[0].host).toBe('localhost');
  });

  it('passes for 0600 file', async () => {
    const path = await cfg.write(``, 0o600);
    await expect(checkPermissions(path)).resolves.not.toThrow();
  });

  it.skipIf(platform() === 'win32')('fails for 0644 file', async () => {
    const path = await cfg.write(``, 0o644);
    await expect(checkPermissions(path)).rejects.toThrow(/accessible/);
  });

  it.skipIf(platform() === 'win32')('fails for world-readable directory', async () => {
    const cfgPath = await cfg.write('', 0o600);
    await chmod(cfg.dir, 0o777);
    try {
      await expect(checkPermissions(cfgPath)).rejects.toThrow(/directory.*accessible/i);
      // A directory nobody can chmod is the Docker case: the message has to say
      // what to do when tightening it is not an option.
      await expect(checkPermissions(cfgPath)).rejects.toThrow(/bind-mount|--config/);
    } finally {
      await chmod(cfg.dir, 0o700);
    }
  });
});

describe('getProfile with nothing configured', () => {
  /**
   * The invariant, not the product rule.
   *
   * A lookup helper must not hand back `undefined` typed as `Profile`, which is what an
   * empty list fell through to before — a TypeError somewhere downstream instead of an
   * explanation. Note that an empty list is a state *this change introduced*:
   * `configSchema` requires `profiles` to have at least one entry, so no config file could
   * ever produce one, and before the server learned to start unconfigured nothing else
   * could either.
   *
   * The decision that an unconfigured server refuses work lives one layer up, in
   * `ConnectionRegistry` — see test/unit/ssh/unconfigured-registry.test.ts. It has to,
   * because the check here can only sit in the no-profile-named branch, which is why the
   * named branch below still answers as a pure lookup.
   */
  const empty = (): AppConfig => ({ defaults: defaultsFromArgv({}), profiles: [] });

  it('refuses with the operator message rather than returning undefined', () => {
    expect(() => getProfile(empty())).toThrow(/No config file found/);
    expect(() => getProfile(empty())).toThrow(OperatorError);
  });

  it('still names a profile that was asked for and does not exist', () => {
    // Pure lookup: the registry is what turns this into the unconfigured explanation
    // before a caller can ever get here.
    expect(() => getProfile(empty(), 'prod')).toThrow(/Profile "prod" not found/);
  });
});
