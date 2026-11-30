# Reading host settings from `~/.ssh/config`

**Issue:** [#337](https://github.com/tufantunc/ssh-mcp/issues/337) (feature request).
**Status:** design approved by the maintainer on 2026-11-30 and implemented. Revised the same
day after review; "Revisions after review" lists what changed from the approved version.
**Release:** minor, with a changeset.

## Why

Most people who run ssh-mcp already describe their hosts in `~/.ssh/config`: the real host
name behind an alias, the user, the port, which key, which jump host. Today all of that has to
be copied into `config.toml` by hand, and the two copies drift.

The same file also holds things ssh-mcp must never do: `ProxyCommand`, `Match exec`,
`LocalCommand` and `KnownHostsCommand` run local commands, and `StrictHostKeyChecking no`
turns off host-key checking. Reading it is only safe if it is read as data, for a fixed set of
directives, and if anything that would change where or how we connect but cannot be honoured
stops the load instead of being skipped.

## Decisions (maintainer, 2026-11-30)

1. **Per-profile reference.** A profile opts in with `sshConfigHost = "<alias>"`. No host
   becomes reachable unless a profile in `config.toml` names it, so group, role, policy and
   every other ssh-mcp setting stay in `config.toml`. Bulk import by pattern is out of scope.
2. **Refuse, don't skip.** If the settings resolved for an alias contain a directive from the
   refused list below, loading the config fails. The error names the profile, the directive
   and its file and line. (The first version said only that profile would not load; a
   resolution failure fails the whole load, at startup and on reload alike.)
3. **`ProxyJump` maps to an existing profile.** The jump host must be another profile in
   `config.toml`, found by its `sshConfigHost` or its name. That profile becomes `via` and
   keeps its own policy. If no profile matches, loading fails.
4. **Our own parser.** It is a small subset parser with no new dependency. Running `ssh -G`
   is ruled out, because it evaluates `Match exec`.
5. **Include roots** (added after the first version). `[defaults] sshConfigIncludeRoots`
   lists directories an `Include` may read from besides `~/.ssh`, for OrbStack and Colima,
   whose configs live outside it.
6. **Keep the agent** (added after review). A key taken from `IdentityFile` is offered
   beside the SSH agent, not in its place, as `ssh` does.

## Goals

- A profile can take `host`, `port`, `user`, its key, its connect timeout and its jump host
  from `~/.ssh/config`, and write only what ssh-mcp itself needs: `name`, `group`, `role` and
  any overrides.
- Reading the file never runs anything, never reads a file outside `~/.ssh` and the
  configured include roots through `Include`, and never relaxes host-key checking.
- Where the file means something OpenSSH would read differently from us, loading fails rather
  than guessing.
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
# Optional. Directories an Include may read from besides ~/.ssh.
sshConfigIncludeRoots = ["~/.orbstack/ssh"]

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

`sshConfigPath` expands `~` and `~/` only; a relative path resolves against the server's
working directory. Once a profile sets `sshConfigHost`, a missing file fails the load.

**Precedence, per field:** a value written in `config.toml` wins, even when it equals the
default (`port = 22` beats `Port 2200`). Otherwise the ssh config's value is used. Otherwise
ssh-mcp's default applies. One exception follows OpenSSH: with no `HostName`, the host is the
alias itself, and with no `User`, it is the local user name (`os.userInfo().username`, with no
fallback to the `USER` environment variable).

## Directives

### Read

| ssh config | Profile field | Notes |
|---|---|---|
| `HostName` | `host` | `%h` and `%%` expanded; any other `%` token fails. |
| `Port` | `port` | 1–65535, or loading fails. |
| `User` | `user` | `%%` only; any other `%` token fails. |
| `IdentityFile` | `keyRef`; `auth` is left as written | See "Keys". |
| `CertificateFile` | `cert = true` | Only when the profile has a `keyRef` and the path is that key's `-cert.pub`, which `cert` already reads. Any other path fails the load, so ssh-mcp never presents a different certificate than the one configured. Without a `keyRef` it is ignored. |
| `ConnectTimeout` | `connectTimeoutMs` | A whole number of seconds from 1 to 600, × 1000. It bounds the whole login, not only the TCP connect. |
| `ProxyJump` | `via` | See below. |

Expansion in `IdentityFile`/`CertificateFile`: a leading `~`, and the tokens `%%`, `%d`
(home directory), `%h`, `%p`, `%r`, `%u` (local user), `%n` (alias). Any other token, and
any `${`, fails the load. After expansion the path must be absolute; a relative one fails.

### Keys

- `IdentityFile` is consulted only when `config.toml` sets no `keyRef` and `auth` is absent or
  `"key"`. Under `"agent"`, `"password"` or `"keychain"` it is not read.
- `IdentityFile none` and any path ending in `.pub` are skipped, since agent and 1Password
  setups point `IdentityFile` at a public key. If every applicable value is skipped, no
  `keyRef` is set and the profile uses the agent alone.
- Otherwise the first value that exists as a regular file sets `keyRef`. ssh-mcp uses one key
  per profile. If none exists, loading fails.
- `auth` is not changed. With `auth` absent the profile's auth is `"agent"`, and the key is
  offered beside the agent.
- Under `auth = "agent"`, when `SSH_AUTH_SOCK` names an agent and the key is encrypted with
  no passphrase set (`SSH_MCP_PASSPHRASE` or `SSH_MCP_<NAME>_PASSPHRASE`), the key and its
  certificate are left out with one stderr line naming the profile, and the agent alone is
  used. ssh2 would otherwise fail the connect on the key before it ever asked the agent. This
  applies to a hand-written `auth = "agent"` with a `keyRef` too. With no agent, or under an
  explicit `auth = "key"`, the key is always offered.
- The certificate path ssh-mcp predicts while resolving and the one the connection reads come
  from the same helper in `credential-resolver`.

### Refused (loading fails)

When they apply to the alias being resolved: `ProxyCommand` other than `none`,
`ProxyUseFdpass yes`, `LocalCommand`, `PermitLocalCommand yes`, `RemoteCommand`,
`KnownHostsCommand`, `CanonicalizeHostname` other than `no`, a multi-hop `ProxyJump` (when
`via` is not set in `config.toml`), `Match exec` and `Match canonical`. `Match … final` fails
the load anywhere in the file, because it changes which blocks every alias gets.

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
    fails the load, so the hop never runs with credentials or a port the operator did not
    configure.
  - A hop host that matches more than one profile, or an IPv6 hop host, fails the load.
- OpenSSH reads `ProxyJump` as the rest of the line up to a `#`, without removing quotes or
  escapes. The parser keeps that raw text beside the split arguments, and a value whose raw
  text differs from its single argument (quoted, escaped, a `#` inside it, or a second word)
  fails the load.
- `ProxyCommand none` obtained before `ProxyJump` disables the jump. Any other
  `ProxyCommand` that applies fails the load, even where OpenSSH would ignore it after a
  `ProxyJump`.
- `via` written in TOML wins, and `ProxyJump` is then not consulted.
- More than one hop (`a,b`) fails the load, with a message pointing to `via` chains in
  `config.toml`.
- The loader validates `via` today for neither an unknown target nor a cycle: an unknown one
  fails at connect time, and a cycle is only noticed by reload's close ordering. A `via`
  derived from `ProxyJump` is checked at resolution instead: the target exists by
  construction, and a cycle through derived `via`s (`a` jumps via `b`, `b` via `a`) fails the
  load. Validating hand-written `via` the same way would be a worthwhile separate fix, but it
  stays out of this change.

## Parsing and matching

These follow `ssh_config(5)` and OpenSSH's own lexer for the supported subset; where the
behaviour was unclear it was measured with `ssh -G` against scratch files, never with
`Match exec`.

- **Lines.** One directive per line. The keyword is split off as OpenSSH's `strdelim` does:
  by spaces, tabs or one `=`, and it may be wrapped in double quotes (`"Host" web1`).
  Keywords are case-insensitive. `#` starts a comment.
- **Refused lines.** An unterminated quote, any other quote or a backslash in a keyword, or a
  keyword that is not plain letters and digits fails the load. So does `HostName`, `User`,
  `Port`, `ConnectTimeout`, `ProxyJump`, `IdentityFile` or `CertificateFile` with no value,
  an empty `""` or a second value, where it applies.
- **`Host`** patterns are whitespace-separated, with `*`, `?` and `!` negation, and are
  case-sensitive, as in OpenSSH. A block applies if any pattern matches and no negated
  pattern does.
- **`Match`** supports `all`, `host`, `originalhost`, `user` and `localuser`, also written
  `key=value`, with comma-separated patterns and `!`. `Match all` cannot be combined or
  negated. Criteria are evaluated left to right and evaluation stops at the first that does
  not match, so an unsupported criterion fails the load only when evaluation reaches it.
  `host` and `originalhost` compare case-insensitively; `user` and `localuser` are
  case-sensitive. A `host` or `user` written in `config.toml` is what `Match host` and
  `Match user` compare against, as with `ssh -o`.
- **Alias not found.** An alias that only `Host *`, `Match all` or a non-host `Match`
  criterion matches fails the load as "alias not found", because that is almost always a
  typo.
- First obtained value wins, except `IdentityFile` and `CertificateFile`, which accumulate.
- **`Include`:**
  - relative paths resolve against `~/.ssh`; `~` and `~/` expand to the home directory, and
    a `~user` path fails the load;
  - `*` and `?` are allowed in the last path segment only, and as in OpenSSH they do not
    match a leading `.` unless the pattern starts with one; a `[` anywhere in the argument
    fails the load, since OpenSSH would read it as a bracket class;
  - is processed in place, also inside a `Host`/`Match` block, as OpenSSH does;
  - nests at most 16 levels and reads at most 256 files in all;
  - each target's real path, after symlinks and with the native `realpath` (so Windows 8.3
    short names are expanded), must lie under the real path of `~/.ssh` or of a directory
    listed in `sshConfigIncludeRoots`, compared with the shared `isWithinRoot`, or loading
    fails. Root entries are absolute or `~/`; a missing one is ignored, one that cannot be
    read for another reason or that is a filesystem root fails the load, and they are checked
    up front, whether or not anything is included;
  - a missing target is skipped. As in OpenSSH, so is a target or wildcard match that is a
    dangling symlink, that runs through a regular file, or that sits in a directory that can
    be listed but not searched. A symlink that leads through one of those, or any other
    target that cannot be read (a symlink loop, say), fails the load. Non-regular files are
    refused.
- **Files.** Each file is opened once, with `O_NOFOLLOW` and `O_NONBLOCK`, and checked on the
  open handle: it must be a regular file, at most 1 MiB, owned by the current user or root,
  and not group- or world-writable. Unlike `config.toml`, 0644 is accepted: the file holds no
  secrets, and the risk is someone else writing to it. On Windows, the existing ACL check
  applies. The size limit stops a runaway `Include` glob from exhausting memory.

The parser is pure: text in, directives with file and line out. File access sits in a thin
reader around it, and an evaluator picks the directives that apply to an alias.

### Where we are stricter than OpenSSH

Following "refuse, don't skip", some lines OpenSSH accepts fail the load here: `ProxyJump a b`,
`ProxyJump ""`, a quoted `ProxyJump` value, a keyword that is not plain letters and digits, a
`ProxyCommand` after a `ProxyJump`, `Match … final` anywhere, and a file that starts with a
UTF-8 byte-order mark. Each would otherwise need a second guess at what OpenSSH does with it.

## Where it runs

`loadConfigWithDigest` resolves profiles on the raw TOML before schema validation, then the
schema, `assertUniqueProfileNames`/`normalizeConfig` and reload classification follow.
Startup and `reload-config` share that function, so they share the behaviour:

- A resolution error fails the whole load, naming the profile, the alias, the directive, and
  the file and line. At startup it is fatal; on reload the previous config stays in effect, as
  for any invalid file.
- The ssh config is read only if at least one profile sets `sshConfigHost`.
- The status of a load lists every ssh config file read, in order, with its `sha256`, so the
  operator can tell which bytes are live.

**Reload classification:** `sshConfigHost` is a connection field. `sshConfigPath` is not a
profile field; a changed path, like a changed file, shows up through the resolved
`host`/`port`/`user`/`keyRef`/`cert`/`via`/`connectTimeoutMs`, which are already classified, so
a changed `~/.ssh/config` closes exactly the connections whose resolved values changed.

**Transfers:** `[defaults] transferRoot` must not overlap any ssh config file read, the file
`sshConfigPath` names (even before any profile reads it), or any `sshConfigIncludeRoots`
directory, so a transfer cannot rewrite what the next load reads. `~/.ssh`, and with it the
default `~/.ssh/config`, was excluded already. The list is built at startup and replaced on
every successful reload.

**Visibility:** the profile resource and `/status` show `sshConfigHost`, and the resolved
values as they already do for any profile. Ignored directives are not listed per profile.

## Security notes

- Nothing from the ssh config is executed, and no path outside `~/.ssh` and the configured
  include roots is read through `Include`. `IdentityFile` may point anywhere, as `keyRef`
  already can; it is read by the existing key-loading code.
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
  - quoting, `=`, comments, keyword lexing as `strdelim` does, empty and extra values, the
    raw `ProxyJump` text, token expansion, rejected tokens.
- **Reader:**
  - `Include` glob, nesting and file limits, symlink escape out of `~/.ssh`, `..` escape,
    include roots, dangling symlinks, symlink loops and paths through a regular file;
  - permission refusal (group-writable, other owner), size limit, non-regular files, the
    Windows ACL check, and the `sha256` of each file read.
- **Resolver:**
  - precedence (TOML over ssh config over defaults), alias-as-host and local-user fallbacks;
  - `ProxyJump` → `via` by `sshConfigHost` and by name, user/port mismatch, multi-hop refusal,
    TOML `via` winning;
  - every refused directive;
  - no directive value reaches an error message.
- **Credentials:** an encrypted OpenSSH or PEM key with no passphrase beside an agent is left
  out; with no agent, or under `auth = "key"`, it is offered.
- **Loader and reload:**
  - a profile with `sshConfigHost` loads to the same `Profile` as its written-out twin;
  - a changed `~/.ssh/config` plus `reload-config` closes only the affected connection;
  - a broken ssh config keeps the previous config live;
  - the transfer-root exclusions at startup and after a reload.
- **Integration:** one profile resolved from an ssh config file connects to the docker test
  target, and one goes through the bastion via `ProxyJump`.
- Every test is accepted only after its production line is removed and it fails.

## Docs and release

- README: a "Using ~/.ssh/config" section with the three directive lists, precedence, the
  lexing rules, the `ProxyJump` and `Include` rules and permissions. A line in "Credential
  Resolution Order" for keys that come from `IdentityFile`, the transfer-root exclusions, and
  the new fields in the reload table.
- `config.default.toml`: a commented example.
- `minor` changeset.

## Revisions after review (2026-11-30)

- `IdentityFile` no longer sets `auth = "key"`; the agent is kept (decision 6), and an
  encrypted key with no passphrase is left out while an agent is available.
- `transferRoot` must stay clear of the ssh config files, `sshConfigPath` and the include
  roots.
- Lines are lexed as OpenSSH lexes them; lines it would read differently, and empty or extra
  values, fail the load.
- `Include` errors follow OpenSSH: dangling symlinks and unsearchable directories are
  skipped, symlink loops and symlinks through a regular file fail the load.
- Containment uses the shared `isWithinRoot` and the native `realpath`.
- The local user name no longer falls back to the `USER` environment variable.
- A resolution error fails the whole config load, not only the profile.
