# Reading host settings from `~/.ssh/config`

**Issue:** [#337](https://github.com/tufantunc/ssh-mcp/issues/337) (feature request).
**Status:** design questions answered by the maintainer on 2026-11-30; this document awaits review.
**Release:** minor, with a changeset.

## Why

Most people who run ssh-mcp already describe their hosts in `~/.ssh/config`: the real host
name behind an alias, the user, the port, which key, which jump host. Today all of that has to
be copied into `config.toml` by hand, and the two copies drift.

The same file also holds things ssh-mcp must never do: `ProxyCommand`, `Match exec`,
`LocalCommand` and `KnownHostsCommand` run local commands, and `StrictHostKeyChecking no`
turns off host-key checking. Reading it is only safe if it is read as data, for a fixed set of
directives, and if anything that would change where or how we connect but cannot be honoured
stops the profile instead of being skipped.

## Decisions (maintainer, 2026-11-30)

1. **Per-profile reference.** A profile opts in with `sshConfigHost = "<alias>"`. No host
   becomes reachable unless a profile in `config.toml` names it, so group, role, policy and
   every other ssh-mcp setting stay in `config.toml`. Bulk import by pattern is out of scope.
2. **Refuse, don't skip.** If the settings resolved for an alias contain a directive from the
   refused list below, the profile does not load. The error names the directive and its
   file and line.
3. **`ProxyJump` maps to an existing profile.** The jump host must be another profile in
   `config.toml`, found by its `sshConfigHost` or its name. That profile becomes `via` and
   keeps its own policy. If no profile matches, the profile does not load.
4. **Our own parser.** It is a small subset parser with no new dependency. Running `ssh -G`
   is ruled out, because it evaluates `Match exec`.

## Goals

- A profile can take `host`, `port`, `user`, its key and its jump host from `~/.ssh/config`,
  and write only what ssh-mcp itself needs: `name`, `group`, `role` and any overrides.
- Reading the file never runs anything, never reads a file outside `~/.ssh`, and never relaxes
  host-key checking.
- A profile resolved from the ssh config is indistinguishable downstream from one written out
  in full. Policy, reload classification, audit and the connection code see the same
  `Profile`.
- Resolution errors are loud and specific, at startup and on reload alike.

## Non-goals

- Bulk import (`Host web-*` → many profiles).
- `known_hosts` / `UserKnownHostsFile`. Host-key trust stays with `--hostKeyMode` and
  `trustedHostKey`; reading `known_hosts` would be its own feature.
- `ForwardAgent`. That waits on #345's design decision; the directive is ignored here.
- Port forwarding, `ControlMaster`, `IdentityAgent`, `Ciphers`/`KexAlgorithms`/`MACs`. These
  are ignored (see "Directives").
- Resolving an alias passed to `--host` in single-host CLI mode.
- Watching the ssh config for changes. It is re-read on `reload-config` and at startup only,
  like `config.toml`.

## Configuration

```toml
[defaults]
# Optional. Defaults to ~/.ssh/config. Read only if some profile sets sshConfigHost.
sshConfigPath = "~/.ssh/config"

[[profiles]]
name = "web1"
sshConfigHost = "web1"      # alias in ~/.ssh/config
group = "prod"
role = "operator"

[[profiles]]
name = "bastion"
sshConfigHost = "jump"
group = "prod"
```

When `sshConfigHost` is set, `host` and `user` stop being required by the schema. After
resolution every profile still has both, or loading fails.

**Precedence, per field:** a value written in `config.toml` wins. Otherwise the ssh config's
value is used. Otherwise ssh-mcp's default applies. One exception follows OpenSSH: with no
`HostName`, the host is the alias itself, and with no `User`, it is the local user name
(`os.userInfo().username`).

## Directives

### Read

| ssh config | Profile field | Notes |
|---|---|---|
| `HostName` | `host` | `%h` and `%%` expanded. |
| `Port` | `port` | 1–65535, or the profile fails. |
| `User` | `user` | `%%` only. |
| `IdentityFile` | `keyRef`; `auth` is left as written, so when it is absent the default agent is offered with the key beside it | First value that exists on disk, after expansion. ssh-mcp uses one key per profile. If none exists, the profile fails. |
| `CertificateFile` | `cert = true` | Only when it is the `<IdentityFile>-cert.pub` that `cert` already reads. Any other path fails the profile, so ssh-mcp never presents a different certificate than the one configured. |
| `ConnectTimeout` | `connectTimeoutMs` | Seconds × 1000. Must fall within the existing 1 000–600 000 bounds, or the profile fails. |
| `ProxyJump` | `via` | See below. |

Expansion in `IdentityFile`/`CertificateFile`: a leading `~`, and the tokens `%%`, `%d`
(home directory), `%h`, `%p`, `%r`, `%u` (local user), `%n` (alias). Any other token, and
any `${VAR}`, fails the profile.

### Refused (the profile does not load)

`ProxyCommand` (unless `none`), `ProxyUseFdpass yes`, `LocalCommand`, `PermitLocalCommand yes`,
`RemoteCommand`, `KnownHostsCommand`, `Match exec`, `Match canonical`/`final`,
`CanonicalizeHostname` other than `no`, and a multi-hop `ProxyJump`.

Each of these either runs something locally or changes which machine we reach. Ignoring one
could connect somewhere the operator did not intend.

### Ignored

Every other directive is ignored and not echoed. That includes `StrictHostKeyChecking`,
`UserKnownHostsFile`, `HostKeyAlias`, `ForwardAgent`, forwards, `IdentityAgent`,
`IdentitiesOnly`, algorithm lists and `ServerAliveInterval`. The README lists them.

## `ProxyJump`

- `none` means no jump host.
- One hop, `[user@]host[:port]`: `host` must equal the `sshConfigHost` of exactly one other
  profile, or failing that, a profile `name`. That profile becomes `via`.
  - A `user@` or `:port` in the hop that disagrees with that profile's resolved `user`/`port`
    fails the profile, so the hop never runs with credentials or a port the operator did not
    configure.
- `via` written in TOML wins, and `ProxyJump` is then not consulted.
- More than one hop (`a,b`) fails the profile, with a message pointing to `via` chains in
  `config.toml`.
- The loader validates `via` today for neither an unknown target nor a cycle: an unknown one
  fails at connect time, and a cycle is only noticed by reload's close ordering
  (`reload.ts:438`). A `via` derived from `ProxyJump` is checked at resolution instead: the
  target exists by construction, and a cycle through derived `via`s (`a` jumps via `b`, `b`
  via `a`) fails the profiles involved. Validating hand-written `via` the same way would be a
  worthwhile separate fix, but it stays out of this change.

## Parsing and matching

These follow `ssh_config(5)` for the supported subset:

- One directive per line: `Keyword value` or `Keyword=value`, case-insensitive keywords, `#`
  comments, double-quoted values.
- `Host` patterns are whitespace-separated, with `*`, `?` and `!` negation. A block applies
  if any pattern matches and no negated pattern does.
- `Match` supports `all`, `host`, `originalhost`, `user` and `localuser`, with
  comma-separated patterns and `!`. `exec`, `canonical` and `final` are refused when a block
  using them would be evaluated for the alias being resolved. A file containing them for
  other hosts still loads.
- First obtained value wins, except `IdentityFile` and `CertificateFile`, which accumulate.
- `Include`:
  - accepts globs; relative paths resolve against `~/.ssh`;
  - is processed in place, also inside a `Host`/`Match` block, as OpenSSH does;
  - nests at most 16 levels;
  - each target's real path, after symlinks, must lie under the real path of `~/.ssh`, or
    of a directory listed in `[defaults] sshConfigIncludeRoots` (added 2026-11-30 for
    OrbStack/Colima, whose configs live outside `~/.ssh`), or loading fails. Entries are
    absolute or `~/`; a missing one is ignored and a filesystem root fails the load;
  - an absent glob match is not an error.
- Every file read, `Include`s included, passes a permission check that mirrors OpenSSH's:
  owned by the current user or root, and not group- or world-writable. Unlike `config.toml`,
  0644 is accepted: the file holds no secrets, and the risk is someone else writing to it.
  On Windows, the existing ACL check applies.
- Files larger than 1 MiB fail, so a runaway `Include` glob cannot exhaust memory.

The parser is pure: text in, directives with file and line out. File access sits in a thin
reader around it. Every rule above gets its own unit test against the parser.

## Where it runs

`loadConfigWithDigest` resolves profiles after schema validation and before
`assertUniqueProfileNames`/`normalizeConfig`. Startup and `reload-config` share that function,
so they share the behaviour:

- A resolution error is a `ConfigSchemaError`-style failure, naming the profile, the alias,
  the directive, and the file and line. At startup it is fatal; on reload the previous config
  stays in effect, as for any invalid file.
- The ssh config is read only if at least one profile sets `sshConfigHost`.
- The digest reported for a load covers `config.toml` and every ssh config file read, in
  order, so the operator can tell which bytes are live.

**Reload classification:** `sshConfigHost` and `sshConfigPath` are connection fields, the
latter through every profile that uses it. The resolved `host`/`port`/`user`/`keyRef`/`via`/
`connectTimeoutMs` are already classified, so a changed `~/.ssh/config` closes exactly the
connections whose resolved values changed. Nothing new is needed in `reload-diff` beyond
the new field.

**Visibility:** the profile resource and `/status` show `sshConfigHost`, and the resolved
values as they already do for any profile. Ignored directives are not listed per profile.

## Security notes

- Nothing from the ssh config is executed, and no path outside `~/.ssh` is read through
  `Include`. `IdentityFile` may point anywhere, as `keyRef` already can; it is read by the
  existing key-loading code.
- Host-key checking is unaffected by anything in the file.
- A profile that resolves through the ssh config gets the same group/role tier as one written
  out. With no `group`, the existing name-based guess and strictest-tier fallback apply.
- The new parser never sees `config.toml` content, and its errors quote directive names and
  line numbers, never values. An `IdentityFile` path may still name a user's key layout, so
  values stay out of the client-facing error.

## Testing

- **Parser:**
  - `Host` patterns and negation, first-value-wins, `IdentityFile` accumulation;
  - each `Match` criterion, and refusal of each forbidden one only when evaluated;
  - quoting, `=`, comments, token expansion, rejected tokens.
- **Reader:**
  - `Include` glob, nesting limit, symlink escape out of `~/.ssh`, `..` escape;
  - permission refusal (group-writable, other owner), size limit.
- **Resolver:**
  - precedence (TOML over ssh config over defaults), alias-as-host and local-user fallbacks;
  - `ProxyJump` → `via` by `sshConfigHost` and by name, user/port mismatch, multi-hop refusal,
    TOML `via` winning;
  - every refused directive.
- **Loader and reload:**
  - a profile with `sshConfigHost` loads to the same `Profile` as its written-out twin;
  - a changed `~/.ssh/config` plus `reload-config` closes only the affected connection;
  - a broken ssh config keeps the previous config live.
- **Integration:** one profile resolved from an ssh config file connects to the docker test
  target, and one goes through the bastion via `ProxyJump`.
- Every test is accepted only after its production line is removed and it fails.

## Docs and release

- README: a "Using ~/.ssh/config" section with the three directive lists, precedence, and the
  `ProxyJump` rule. Add a line in "Credential Resolution Order" for keys that come from
  `IdentityFile`, and the new fields in the reload table.
- `config.default.toml`: a commented example.
- `minor` changeset.
