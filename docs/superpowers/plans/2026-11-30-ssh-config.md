# `~/.ssh/config` Host Settings Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A profile in `config.toml` can set `sshConfigHost = "<alias>"` and take `host`, `port`, `user`, its key, its connect timeout and its jump host from `~/.ssh/config`. The file is read as data only.

**Architecture:** The new code sits between TOML parsing and schema validation in `loadConfigWithDigest`. For each raw profile that names an alias, it fills only the keys the TOML did not write. Because it works on the raw TOML object, "TOML wins" is a key-presence test, and zod's defaults and bounds then apply unchanged.

The code lives in `src/config/ssh-config/`, in four parts, all pure except the reader:
- `parse.ts`: text to lines;
- `reader.ts`: file system to flattened entries, handling `Include`, containment, permissions and size;
- `evaluate.ts`: entries plus alias to resolved directives, handling `Host`/`Match` and refusals;
- `resolve.ts`: resolved directives to profile keys, handling tokens, `ProxyJump` and cycles.

**Tech Stack:** TypeScript (ESM, `.js` import suffixes), zod 4, vitest, Node `^18.19 || >=20.6`. Node 18 rules out `fs.glob`.

**Spec:** `docs/superpowers/specs/2026-11-30-ssh-config-design.md`

## Global Constraints

- Nothing from the ssh config is ever executed. No `child_process` import anywhere under `src/config/ssh-config/`, and no `ssh -G`.
- Files reached through `Include` must have a real path, after symlinks, under the real path of `~/.ssh`. `sshConfigPath` itself may be anywhere, because the operator named it explicitly.
- Refused directives: `ProxyCommand` (unless `none`), `ProxyUseFdpass yes`, `LocalCommand`, `PermitLocalCommand yes`, `RemoteCommand`, `KnownHostsCommand`, `Match exec`/`canonical`/`final`, `CanonicalizeHostname` other than `no`, and a multi-hop `ProxyJump`. Each one fails the profile.
- Read directives: `HostName`, `Port`, `User`, `IdentityFile`, `CertificateFile`, `ConnectTimeout`, `ProxyJump`. Everything else is ignored.
- Token expansion, only in `IdentityFile`/`CertificateFile`: leading `~`, `%%`, `%d`, `%h`, `%p`, `%r`, `%u`, `%n`. In `HostName` only `%h` and `%%` are expanded; in `User` only `%%`. Any other `%x` or any `${` fails the profile.
- `Include` nesting is limited to 16 levels, and each file is limited to 1 MiB (1_048_576 bytes).
- POSIX permission rule for every ssh config file: the owner must be the current uid or 0, and `mode & 0o022` must be 0. On Windows the existing `assertPrivateOnWindows(path, aclOpts)` applies.
- Error messages name the profile, the alias, the directive keyword, and the file and line. They never quote a directive's value.
- Nothing about unfixed classifier gaps goes in public text, as usual.
- Every test is accepted only after deleting its production line and seeing it fail.
- `minor` changeset. No attribution lines in commits.

## Rulings (decisions this plan makes where the spec is silent)

- **R1, digest.** The spec says the load digest "covers config.toml and every ssh config file read". The existing `sha256` keeps its documented meaning: the bytes of `config.toml` that were parsed. The load also returns `sshConfigSources: { path, sha256 }[]` in read order, and the startup and reload lines print them. *If wrong:* a one-line change, folding them into `sha256` instead.
- **R2, unknown alias.** If no `Host` or `Match` condition other than a bare `*` or `all` matched the alias, the profile fails with "alias not found". OpenSSH would quietly treat the alias as a host name, and here that is almost always a typo that would dial the wrong name. *If wrong:* remove one check.
- **R3, Include globs.** A wildcard is allowed only in the last path segment, such as `config.d/*`. A wildcard in a directory segment fails the load, because Node 18 has no `fs.glob`. Matches are sorted the way OpenSSH's glob sorts them.
- **R4, `IdentityFile none`.** It means no key; the value is skipped.
- **R5, host and user.** The schema keeps `host` and `user` required. The resolver always fills them for an `sshConfigHost` profile: from `HostName` or the alias, and from `User` or the local user. A profile without `sshConfigHost` is unchanged.

## Review Focus

1. **`Include` inside a `Host` block.** The included lines must apply only when that block matches. Test: a `Host other` block that includes a file setting `User x`; resolving `web1` must not get `User x`.
2. **`Match host` after `HostName`.** It matches the host name resolved so far, not the alias. Test: `Host web1` / `HostName 10.0.0.5`, then `Match host 10.0.0.*` / `User ops`, resolves the user to `ops`.
3. **A `Match exec` block that is never evaluated for this alias must not refuse it.** Test: `Match host other exec "x"` loads fine for `web1`. `Match host web1 exec "x"` refuses it.
4. **Symlink escape.** Test: `~/.ssh/config.d/evil` is a symlink to `/tmp/x`, and `Include config.d/*` fails the load.
5. **TOML wins even when the value equals the schema default.** Test: a TOML `port = 22` with `Port 2200` in the ssh config gives 22.

---

### Task 1: Schema, types and reload classification

**Files:**
- Modify: `src/config/schema.ts` (profileSchema, defaultsSchema)
- Modify: `src/types.ts` (`Profile`, `Defaults`)
- Modify: `src/config/reload-diff.ts` (`CONNECTION_FIELDS`)
- Modify: `src/tools/resources.ts` (profile resource)
- Test: `test/unit/config/reload-diff.test.ts`, `test/unit/config/loader.test.ts`

**Interfaces:**
- Produces: `Profile.sshConfigHost?: string` and `Defaults.sshConfigPath?: string`. `'sshConfigHost'` is added to `CONNECTION_FIELDS`.

- [ ] **Step 1: Failing tests.**
  - In `reload-diff.test.ts`, add `{ field: 'sshConfigHost', cls: 'connection' }` to the classification table. The table test fails for any `Profile` key that is not classified.
  - In `loader.test.ts`, add one test: a profile with `sshConfigHost = "x"` and explicit `host`/`user` parses, and `config.profiles[0].sshConfigHost === 'x'`. Use `cfg.write` like the neighbouring tests.
  - Add a second test: `[defaults] sshConfigPath = 5` is rejected with a `ConfigSchemaError`.
- [ ] **Step 2:** Run `npx vitest run test/unit/config/reload-diff.test.ts test/unit/config/loader.test.ts`. Expect FAIL: an unknown key under `.strict()`, and the table missing the field.
- [ ] **Step 3: Implement.**
  - In `profileSchema`, after `keychainEntry`, add `sshConfigHost: z.string().trim().min(1, 'sshConfigHost cannot be empty').optional(),`.
  - In `defaultsSchema`, add `sshConfigPath: z.string().trim().min(1).optional(),` with a comment: "Read only if some profile sets sshConfigHost; defaults to ~/.ssh/config."
  - Add both fields to the `Profile` and `Defaults` interfaces, with one-line docs.
  - Add `'sshConfigHost'` to `CONNECTION_FIELDS`.
  - Add `sshConfigHost: profile.sshConfigHost` to the resource object in `resources.ts`.
- [ ] **Step 4:** Run the same command. Expect PASS. Then run `npx tsc --noEmit -p .`.
- [ ] **Step 5:** Commit: `feat(config): sshConfigHost and sshConfigPath keys`.

---

### Task 2: Line parser (pure)

**Files:**
- Create: `src/config/ssh-config/parse.ts`
- Test: `test/unit/config/ssh-config/parse.test.ts`

**Interfaces:**
- Produces:
  ```ts
  export interface SshConfigLine { keyword: string; args: string[]; file: string; line: number }
  // keyword is lower-cased; args are unquoted. line is 1-based.
  export class SshConfigError extends OperatorError {
    constructor(readonly file: string, readonly line: number, reason: string) // message: `${reason} at ${file}:${line}`
  }
  export function parseSshConfig(text: string, file: string): SshConfigLine[]
  ```
  `SshConfigError` extends `OperatorError` from `src/errors.ts`, and its message never includes argument values.

- [ ] **Step 1: Failing tests,** one `it` per row. The input is a template string; the expected value is the `keyword`/`args` of each line.

  | Input | Expected |
  |---|---|
  | `Host web1 web2` | `host`, `['web1','web2']` |
  | `  HostName=10.0.0.5` | `hostname`, `['10.0.0.5']` |
  | `User = deploy` | `user`, `['deploy']` |
  | `IdentityFile "~/my keys/id"` | `identityfile`, `['~/my keys/id']` |
  | `# comment` and blank lines | no lines |
  | `Port 22 # trailing` | `port`, `['22']` (a token starting with `#` ends the line) |
  | `Host "a b` | throws `SshConfigError` with `/unterminated quote/` and `:1` in the message |
  | `ProxyJump` (no value) | `proxyjump`, `[]` (the resolver decides) |
  | CRLF line endings | same result as LF |
  | line numbers | the 3rd line of the input reports `line: 3` |
- [ ] **Step 2:** Run `npx vitest run test/unit/config/ssh-config/parse.test.ts`. Expect FAIL: module not found.
- [ ] **Step 3: Implement.**
  ```ts
  import { OperatorError } from '../../errors.js';

  export interface SshConfigLine { keyword: string; args: string[]; file: string; line: number }

  export class SshConfigError extends OperatorError {
    constructor(readonly file: string, readonly line: number, reason: string) {
      super(`${reason} at ${file}:${line}`);
      this.name = 'SshConfigError';
    }
  }

  /** ssh_config(5) lexing for the subset ssh-mcp reads. Values are never put in errors. */
  export function parseSshConfig(text: string, file: string): SshConfigLine[] {
    const out: SshConfigLine[] = [];
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i]!.trim();
      if (raw === '' || raw.startsWith('#')) continue;
      const m = /^([^\s=]+)\s*(?:=\s*|\s+|$)(.*)$/.exec(raw);
      if (!m) throw new SshConfigError(file, i + 1, 'unreadable line');
      out.push({ keyword: m[1]!.toLowerCase(), args: splitArgs(m[2]!, file, i + 1), file, line: i + 1 });
    }
    return out;
  }

  function splitArgs(rest: string, file: string, line: number): string[] {
    const args: string[] = [];
    let i = 0;
    while (i < rest.length) {
      while (i < rest.length && /\s/.test(rest[i]!)) i++;
      if (i >= rest.length) break;
      if (rest[i] === '#') break;
      if (rest[i] === '"') {
        const end = rest.indexOf('"', i + 1);
        if (end < 0) throw new SshConfigError(file, line, 'unterminated quote');
        args.push(rest.slice(i + 1, end));
        i = end + 1;
      } else {
        let j = i;
        while (j < rest.length && !/\s/.test(rest[j]!)) j++;
        args.push(rest.slice(i, j));
        i = j;
      }
    }
    return args;
  }
  ```
- [ ] **Step 4:** Run the test. Expect PASS. Then delete each branch (the comment skip, the quote branch, the `#` break) one at a time, watch the matching test fail, and restore it.
- [ ] **Step 5:** Commit: `feat(ssh-config): line parser`.

---

### Task 3: Reader, with `Include`, containment, permissions and size

**Files:**
- Create: `src/config/ssh-config/reader.ts`
- Test: `test/unit/config/ssh-config/reader.test.ts`. Use real temporary directories under `os.tmpdir()`; pass `home` explicitly and never touch the real `~/.ssh`.

**Interfaces:**
- Consumes: `parseSshConfig` and `SshConfigError` from Task 2.
- Produces:
  ```ts
  export type Cond =
    | { id: number; kind: 'host'; patterns: string[]; file: string; line: number }
    | { id: number; kind: 'match'; args: string[]; file: string; line: number };
  export type Entry =
    | { type: 'cond'; cond: Cond; outer: number[] }                       // outer: ids of enclosing include-site conds
    | { type: 'dir'; keyword: string; args: string[]; file: string; line: number; outer: number[]; block: number | null };
  export interface ReadResult { entries: Entry[]; sources: { path: string; sha256: string }[] }
  export interface ReaderOptions { home: string; aclOptions?: AclOptions; isWindows?: boolean }
  export async function readSshConfig(path: string, opts: ReaderOptions): Promise<ReadResult>
  ```
- Rules:
  - `~` expands to `opts.home`.
  - The `Include` root is `realpath(join(home, '.ssh'))`. A relative `Include` argument resolves against `join(home, '.ssh')`.
  - Each `Include` argument is one pattern; a line may carry several.
  - Wildcards (`*`, `?`) are allowed in the basename only (R3). Match with a small `globToRegExp`, take `readdir` of the directory, `sort()`, keep regular files and symlinks.
  - A pattern with no matches is not an error.
  - Depth > 16 → `SshConfigError(..., 'Include nested deeper than 16')`.
  - For every file:
    - compute `realpath`;
    - check containment, for included files only: refuse with `'Include outside ~/.ssh'` unless `real === root || real.startsWith(root + sep)`;
    - check permissions (below);
    - check size against 1 MiB with `stat().size` before reading;
    - record the sha256 of the bytes.
  - POSIX permissions: `const s = await stat(real)`. Refuse with `'is writable by group or others'` if `s.mode & 0o022`. Refuse with `'is not owned by you or root'` if `s.uid !== process.getuid!() && s.uid !== 0`. On Windows call `assertPrivateOnWindows(real, opts.aclOptions)`.
  - A missing top-level file → `OperatorError("ssh config <path> not found; it is needed by profiles that set sshConfigHost")`.
  - Flattening:
    - `host` and `match` lines become `cond` entries with a fresh `id`, and set the current file's `block`;
    - an `include` line recurses with `outer = [...outer, ...(block !== null ? [block] : [])]`;
    - the included file starts with `block = null`;
    - every other line becomes a `dir` entry with the current `outer` and `block`.

- [ ] **Step 1: Failing tests,** each with its own temporary home:
  1. Flattening: `Host a` / `User u` / `Host b` / `Port 2` produces cond(a), dir(user, block = a's id), cond(b), dir(port, block = b's id).
  2. `Include config.d/*` with files `20-x` and `10-y` reads `10-y` before `20-x`, and `sources` has three entries in read order.
  3. An `Include` inside `Host a` gives the included directives `outer: [aId]` and `block: null`.
  4. A symlink in `config.d` pointing outside `.ssh` fails with `/Include outside ~\/\.ssh/`. Also `Include ../x`. Skip on win32.
  5. A config that includes itself fails with `/deeper than 16/`.
  6. `chmod 0o664` fails with `/writable by group or others/`. `0o644` loads. Skip on win32.
  7. A 1 MiB + 1 byte file fails with `/larger than 1 MiB/`.
  8. `Include sub*/config` fails with `/wildcard.*directory/`.
  9. `Include nomatch-*` loads with no extra entries.
  10. A missing top-level file fails with `/not found/`.
- [ ] **Step 2:** Run `npx vitest run test/unit/config/ssh-config/reader.test.ts`. Expect FAIL.
- [ ] **Step 3:** Implement `reader.ts` to the rules above. Use `fs/promises` (`stat`, `realpath`, `readFile`, `readdir`) and `createHash('sha256')`. Keep `globToRegExp` local and unexported: escape regex metacharacters, then map `*`→`[^/]*` and `?`→`[^/]`.
- [ ] **Step 4:** Run the test and expect PASS. Then run the deletion check for the containment test, the permission test, the depth test and the size test, one at a time.
- [ ] **Step 5:** Commit: `feat(ssh-config): reader with Include containment and permission checks`.

---

### Task 4: Evaluator, with `Host`/`Match`, first value wins and refusals

**Files:**
- Create: `src/config/ssh-config/evaluate.ts`
- Test: `test/unit/config/ssh-config/evaluate.test.ts`. The tests build `Entry[]` through `parseSshConfig` plus a test-local flatten helper that mirrors the reader for a single file, so no file system is involved.

**Interfaces:**
- Consumes: `Entry` and `Cond` from Task 3, and `SshConfigError`.
- Produces:
  ```ts
  export interface Value { args: string[]; file: string; line: number }
  export interface Evaluated {
    first: Map<string, Value>;          // keyword → first obtained value
    all: Map<string, Value[]>;          // identityfile, certificatefile: every value in order
    matchedSpecific: boolean;           // R2: a Host/Match other than bare `*` / `all` matched
  }
  export function evaluate(entries: Entry[], ctx: { alias: string; localUser: string }): Evaluated
  ```
- Rules:
  - Walk the entries in order, keeping `results = new Map<number, boolean>()`.
  - A `cond` entry is evaluated only if every id in `outer` is true in `results`. Otherwise it is recorded as false.
  - `host` cond: the patterns are the args. A negated pattern that matches makes the cond false. Otherwise the cond is true if any positive pattern matches the alias. Matching is case-insensitive.
  - `match` cond: parse the args left to right as criteria. `all` takes no argument; `host`, `originalhost`, `user` and `localuser` each take one comma-separated pattern list. Evaluate in order and stop at the first false criterion, as OpenSSH skips `exec` after a failed criterion. Reaching `exec`, `canonical` or `final` while still true throws `SshConfigError(file, line, 'Match <criterion> cannot be evaluated')`. An unknown criterion throws `'Match criterion not supported'`.
    - `host` compares against the current `hostname` value: the first `hostname` obtained so far with `%h` → alias, or the alias if there is none.
    - `originalhost` compares against the alias.
    - `user` compares against the current `user` value, or `localUser`. This one is case-sensitive.
    - `localuser` compares against `localUser`.
  - A `dir` entry applies if every id in `outer` is true and `block` is null or true.
    - For `identityfile`/`certificatefile`, append to `all`.
    - For any other keyword, set `first` only if it is not already set.
    - `include` never reaches here, because the reader consumed it.
  - `matchedSpecific` is set when a `host` cond is true through a positive pattern other than `*`, or a `match` cond is true with a criterion other than `all`.
  - Pattern matching is `*` and `?` glob with `!` negation, the same helper for `Host` and `Match`. `Host` lists are separated by whitespace (they are already separate args); `Match` lists by commas.

- [ ] **Step 1: Failing tests,** one each:
  - first value wins across two blocks;
  - `IdentityFile` accumulates in order;
  - `Host *.example.com !bad.example.com` matches `a.example.com` but not `bad.example.com`;
  - `Host` is case-insensitive;
  - Review Focus 1, 2 and 3;
  - `Match all` applies;
  - `Match user root` against `localUser 'root'` with no `User` set applies;
  - `Match canonical` evaluated → throws, with the line number in the message;
  - `Match localuser x exec y` with `localUser` other than `x` → no throw;
  - `matchedSpecific` is false when only `Host *` matched (R2).
- [ ] **Step 2:** Run `npx vitest run test/unit/config/ssh-config/evaluate.test.ts`. Expect FAIL.
- [ ] **Step 3:** Implement as specified. Keep `matchPattern(pattern, value, caseInsensitive)` and `matchList(patterns, value, ci)` as module-private functions.
- [ ] **Step 4:** Run the test and expect PASS. Then run the deletion check on the `outer` test, the `exec`-after-false short-circuit, and the negation check.
- [ ] **Step 5:** Commit: `feat(ssh-config): Host/Match evaluator`.

---

### Task 5: Profile resolver, with tokens, refusals, `ProxyJump` and cycles

**Files:**
- Create: `src/config/ssh-config/resolve.ts`, `src/config/ssh-config/index.ts` (re-exports `applySshConfig`)
- Test: `test/unit/config/ssh-config/resolve.test.ts`. Temporary home directories; key files created as empty files where existence matters.

**Interfaces:**
- Consumes: `readSshConfig` (Task 3) and `evaluate` (Task 4).
- Produces:
  ```ts
  export interface ApplyOptions { home: string; localUser: string; aclOptions?: AclOptions }
  /** Mutates raw TOML profile objects in place, filling only absent keys. Returns the files read. */
  export async function applySshConfig(parsed: unknown, opts: ApplyOptions): Promise<{ path: string; sha256: string }[]>
  ```
- Rules:
  - If `parsed` is not an object, or `parsed.profiles` is not an array, or no profile has a non-empty string `sshConfigHost`, return `[]` without touching the file system.
  - Path: `parsed.defaults?.sshConfigPath` if it is a string, else `~/.ssh/config`. Expand `~`. Read once through `readSshConfig` and reuse the entries for every profile.
  - For each such profile `p` with alias `a`, run `evaluate(entries, { alias: a, localUser })`, then:
    - If `!matchedSpecific`, fail with `alias not found in <path>` (R2).
    - Refusals, checked on `first`: each refused keyword from Global Constraints fails the profile, naming the directive with the file and line of its `Value`. Value-sensitive keywords: `proxycommand` is allowed when its value is `none`; `proxyusefdpass` and `permitlocalcommand` are refused when `yes`; `canonicalizehostname` is refused when not `no`.
    - `host` absent → from `hostname`, with `%h`→alias and `%%`→`%` and any other `%` refused, or else the alias.
    - `port` absent and `port` present in config → must be an integer 1..65535, else fail `Port out of range`.
    - `user` absent → from `user`, where `%%` is the only token, or else `localUser`.
    - `keyRef` absent → the first `identityfile` value that is not `none` and that exists after expansion. Expansion uses `~`, `%%`, `%d` = home, `%h` = resolved host, `%p` = resolved port or 22, `%r` = resolved user, `%u` = localUser, `%n` = alias; any other token or `${` fails. If no candidate exists → fail `no IdentityFile exists`. When one is chosen and `auth` is absent, set `auth = 'key'`.
    - `cert` absent and `certificatefile` present → its first value, expanded, must equal `<keyRef without .pub>-cert.pub`. If so set `cert = true`, else fail `CertificateFile does not match IdentityFile`.
    - `connectTimeoutMs` absent and `connecttimeout` present → integer seconds × 1000, within 1000..600000, else fail.
    - `via` absent and `proxyjump` present and not `none`:
      - comma in value → fail `multi-hop ProxyJump; use via chains in config.toml`;
      - otherwise parse `[user@]host[:port]` and record the hop for the second pass.
  - Second pass, over hops:
    - Find the profiles whose `sshConfigHost === hop.host`. If there are none, find those whose `name === hop.host`. Exactly one must exist, else fail `ProxyJump target matches no profile` or `matches more than one profile`.
    - If the hop has a user or port, it must equal the target's (already filled) `user` / `port ?? 22`, else fail `ProxyJump user/port disagrees with profile "<target name>"`.
    - Set `via = target.name`.
  - Cycle check over all profiles' `via` (TOML-written and derived). Walk from each profile that has a derived `via`; if the walk revisits a profile, fail `ProxyJump creates a via cycle` for that profile. Hand-written cycles that involve no derived `via` are left alone, per the spec.
  - All failures throw `SshConfigError` with message `Profile "<name>" (sshConfigHost "<alias>"): <reason> at <file>:<line>`. Where no line applies (R2, missing key file), end with `in <path>` instead.

- [ ] **Step 1: Failing tests,** one each:
  - Review Focus 5 (TOML `port = 22` wins);
  - alias-as-host when there is no `HostName`;
  - local user when there is no `User`;
  - `IdentityFile` → `keyRef` plus `auth: 'key'`;
  - a TOML `auth = "agent"` with `IdentityFile` keeps `agent` but still sets `keyRef`;
  - the first existing `IdentityFile` is chosen;
  - no existing `IdentityFile` → fail;
  - `%d/%r/%u/%n` expansion;
  - `%C` → fail;
  - `${HOME}` → fail;
  - `CertificateFile` matching → `cert: true`, and a mismatch → fail;
  - `ConnectTimeout 30` → 30000, and `ConnectTimeout 0` → fail;
  - each refused directive → fail, naming it;
  - `ProxyCommand none` → ok;
  - `ProxyJump jump` → `via` = the profile with `sshConfigHost "jump"`, and by name when no `sshConfigHost` matches;
  - `ProxyJump x@jump` with a mismatched user → fail;
  - `ProxyJump a,b` → fail;
  - a TOML `via` wins;
  - a cycle through two derived `via`s → fail;
  - an unknown alias → fail (R2);
  - no `sshConfigHost` anywhere → the file is never read (pass a home with no `.ssh` and expect `[]`).
- [ ] **Step 2:** Run `npx vitest run test/unit/config/ssh-config/resolve.test.ts`. Expect FAIL.
- [ ] **Step 3:** Implement as specified. Keep `expandTokens(value, vars, allowed)` private and shared by `HostName`/`User`/`IdentityFile`/`CertificateFile`, each with its own allowed set.
- [ ] **Step 4:** Run the test and expect PASS. Then run the deletion check on: the key-presence guard (Review Focus 5), the R2 check, the `%` refusal, the user/port hop check, and the cycle check.
- [ ] **Step 5:** Commit: `feat(ssh-config): resolve profiles from ssh config`.

---

### Task 6: Loader, startup and reload wiring

**Files:**
- Modify: `src/config/loader.ts` (`loadConfigWithDigest`)
- Modify: `src/cli.ts` (`loaded(...)` call sites), `src/config/reload.ts` (validate/finish lines), `src/config/loaded.ts` (`LoadedConfig.sshConfigSources?`)
- Test: `test/unit/config/loader.test.ts`, `test/unit/config/reload.test.ts` (reuse `reload-rig.ts`)

**Interfaces:**
- Consumes: `applySshConfig` (Task 5).
- Produces: `loadConfigWithDigest(...)` returns `{ config, sha256, sshConfigSources }`, where `sshConfigSources` is `{ path; sha256 }[]` and empty when unused.

- [ ] **Step 1: Failing tests.**
  - **Loader, written-out twin:** with a temporary home, a `config.toml` profile using `sshConfigHost` loads to a `Profile` deep-equal to its written-out twin, apart from `sshConfigHost`. Inject the home through a new optional `loadConfigWithDigest(path, aclOpts, { home })` third parameter, which defaults to `homedir()`.
  - **Loader, error class:** a refused directive makes `loadConfigWithDigest` reject with `SshConfigError`, an `OperatorError` subclass.
  - **Reload, success:** change `HostName` in the ssh config and reload. The diff marks only that profile's `host` changed, and its connection is closed while the other profile's stays.
  - **Reload, failure:** break the ssh config (`ProxyCommand x`) and reload. It fails and the previous config stays live.
  - **Task 1's loader test:** once this task wires the resolver in, its `sshConfigHost = "x"` profile would read the developer's real `~/.ssh/config`. Give it a temporary home whose `.ssh/config` has `Host x`, and pass it through the new third parameter. No test may resolve against the real home directory. Add a guard in `test/unit/config/helpers.ts` that sets `HOME`/`USERPROFILE` to an empty temporary directory for the whole config test folder.
- [ ] **Step 2:** Run `npx vitest run test/unit/config/loader.test.ts test/unit/config/reload.test.ts`. Expect FAIL.
- [ ] **Step 3: Implement.**
  - In `loadConfigWithDigest`, right after `parseTOML` and before `configSchema.safeParse`, add:
    ```ts
    const sshConfigSources = await applySshConfig(parsed, {
      home: io.home ?? homedir(),
      localUser: localUserName(),
      aclOptions: opts,
    });
    ```
    `localUserName()` is `try { return userInfo().username } catch { return process.env.USER ?? process.env.USERNAME ?? '' }`. If it is empty and a profile needs it, the resolver fails `local user name unavailable; set User or user`.
  - Return `sshConfigSources` alongside `sha256`.
  - Thread it into `LoadedConfig`. Append `; ssh config: <path> sha256 <hex>, …` to the startup and reload log lines when the list is non-empty.
- [ ] **Step 4:** Run the tests, then the full `npm test`, `npx tsc --noEmit -p .` and `npm run lint`. Expect all green.
- [ ] **Step 5:** Commit: `feat(config): resolve sshConfigHost profiles at load and reload`.

---

### Task 7: Integration test, docs and changeset

**Files:**
- Create: `test/integration/ssh-config.test.ts`
- Modify: `README.md`, `config.default.toml`
- Create: `.changeset/ssh-config-hosts.md`

- [ ] **Step 1: Integration test.** It follows `proxy-jump.test.ts`'s fixtures and skips when the servers are down, like its siblings.
  - Write a temporary home with `.ssh/config` (0600):
    - `Host op` / `HostName <SSH_HOST>` / `Port <operator port>` / `User operator`;
    - `Host jump` / `HostName <SSH_HOST>` / `Port 2225` / `User bastion`;
    - `Host behind` / `HostName ssh-operator` / `Port 2222` / `User operator` / `ProxyJump jump`.
  - Write a `config.toml` with three profiles using `sshConfigHost`, load it through `loadConfigWithDigest(path, {}, { home })`, build a `ConnectionRegistry` and run `id -un` on `op` and on `behind`.
  - Expect `operator` both times.
- [ ] **Step 2:** Run `npx vitest run test/integration/ssh-config.test.ts` with the docker targets up (`docker compose up -d` as for the other integration tests). Expect PASS. Then remove the `via` assignment in `resolve.ts`, see `behind` fail, and restore it.
- [ ] **Step 3: README.** Add a "Using ~/.ssh/config" section with:
  - the example from the spec;
  - the precedence rule;
  - the Read / Refused / Ignored lists;
  - the `ProxyJump` rule;
  - the `Include` and permission rules;
  - R2, that an unknown alias fails.

  Also add a line to "Credential Resolution Order" saying `IdentityFile` fills `keyRef` only when the profile has none, and add `sshConfigHost` to the reload table's connection row.
- [ ] **Step 4: `config.default.toml`.** Add a commented `sshConfigHost` example and `[defaults] # sshConfigPath = "~/.ssh/config"`.
- [ ] **Step 5: Changeset.**
  ```md
  ---
  "ssh-mcp": minor
  ---

  Profiles can take their host, port, user, key, connect timeout and jump host from `~/.ssh/config` with `sshConfigHost = "<alias>"`. The file is read as data: directives that would run a local command or change how the host is reached (`ProxyCommand`, `Match exec`, `LocalCommand`, …) stop the profile from loading instead of being skipped, `Include` is limited to `~/.ssh`, and host-key settings in the file are ignored. Group, role and policy stay in `config.toml`.
  ```
- [ ] **Step 6:** Run the full `npm test`, `npm run lint` and `npx tsc --noEmit -p .`. Commit: `docs: ~/.ssh/config support`.
