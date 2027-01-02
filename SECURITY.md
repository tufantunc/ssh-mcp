# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in SSH MCP Server, please report it responsibly:

1. **DO NOT** open a public GitHub issue.
2. Report it privately, either way:
   - [Open a private security advisory](https://github.com/tufantunc/ssh-mcp/security/advisories/new) — preferred, since it keeps the report, the fix and the CVE in one thread; or
   - email <tufan.tunc.91@gmail.com>.
3. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Affected versions
   - Potential impact

### Disclosure timeline

| When | What |
|---|---|
| Within 72 hours | Acknowledgement that the report arrived, and whether it is reproducible |
| Within 7 days | An assessment: affected versions, severity, and whether a fix is planned |
| Within 90 days | Coordinated public disclosure, or sooner once a fixed release is published |

Please keep the vulnerability private until a fixed release is out, or until the 90 days
elapse — whichever comes first. Reporters are credited in the advisory unless they ask not
to be.

## Threat Model

SSH MCP Server gives LLM agents the ability to execute shell commands on remote hosts via SSH. This creates a **"Lethal Trifecta"** risk (Simon Willison's framework):

1. **Access to private data** — the SSH session reaches the target host's filesystem
2. **Exposure to untrusted content** — the LLM may have ingested prompt-injected data via tool results
3. **Ability to communicate outward** — the SSH session has network access for data exfiltration

### v2 Mitigations

| Risk | Mitigation |
|------|------------|
| Prompt injection via tool output | Command classifier + policy engine + human-in-the-loop approval for commands classified `destructive` or `privileged` — a narrower set than it sounds, see the `ask-destructive` note below |
| Credential leakage via CLI args (CWE-214) | Credentials loaded from env vars / config files / SSH agent — never CLI args |
| Sudo password in process list (CWE-522) | Sudo password piped via SSH channel stdin, not command-line `printf` |
| Command injection via metadata | Sanitizer strips CR/LF/NUL from all metadata; `description` feature removed |
| MITM attacks | TOFU host key verification by default, **for the life of one process** — see "Host key trust does not survive a restart" below. `trustedHostKey` on the profile is the only control here that outlives a restart |
| Weak SSH algorithms | Frozen algorithm allow-list per RFC 9142 (no SHA-1, no CBC, no ssh-rsa) |
| PTY session leaks (MaxSessions) | Interactive sessions are bounded, not absent: `sessionMaxPerConnection` (default 5), `sessionIdleTimeoutMs` (10 min), `sessionBackgroundMaxMs` (1 h), and a reaper that sweeps expired sessions every 60s. One-shot commands use `exec()` and hold no channel. No persistent `su` shells |
| Unbounded agent actions | Per-profile RBAC, rate limits, denylist, approval modes |
| Bearer token guessing | `--authFailureLimit` — a per-client budget spent only on failed auth, on by default |

## Stopping a Command

Seven things stop a command. Where one reaches a command's exec channel it escalates the
same way — `SIGINT` immediately, `SIGTERM` after 1s, `SIGKILL` after 2s, then the channel is
closed — but the last three rows reach less than their names suggest; see the note under the
table:

| trigger | policy check | audit record |
|---|---|---|
| the command's timeout | no | the failed command's own record |
| an MCP client cancelling the request | no | the failed command's own record |
| a channel that arrives after the request already timed out or was cancelled | no | trace only (`ssh.exec.lateStop`) |
| `close-session` on a background session | **no** | yes (`session:close …`, `ruleId session-release`) |
| a config reload that closes the connection (profile removed, a connection field changed, or its bastion closing) — escalates background sessions only | no | yes (`session:close … (reload)`, one per session) |
| the session reaper (idle TTL, or `sessionBackgroundMaxMs`, 1h by default) — escalates background sessions only | no | **no** |
| connection teardown — shutdown, or the idle-connection reaper — escalates background sessions only | no | **no** |

**A session or connection close escalates only a background session's command.** Closing an
interactive session ends its shell and signals nothing remote. A config reload or connection
teardown closes each of the connection's sessions as above and then ends the SSH client, and
a one-shot command still running on that connection is not signalled at all: ending the
client drops its channel, and dropping a channel was measured not to stop a command (#146).
Such a command may keep running on the host until it ends by itself or is signalled there,
for instance with `signal-process` through a profile that still reaches that host. The
idle-connection reaper does not do this to a call in progress: it leaves a connection alone
until every call using it has ended, one still waiting for approval included.

**A command run through `sudo` may outlive all of this.** The signals are sent as the login
user, who may not signal a root process. Measured on Debian 12 and 13: after its timeout, a
`privileged-command` was still running on the host. With `tty = true` on the profile it did
end, because closing the terminal hangs it up; a profile with `sudoKeychainEntry` never gets
a terminal for `sudo`. Otherwise stop it as root, with another `privileged-command` such as
`pkill`.

**Nothing on that list is policy-gated, and two of them leave no record.** The first four
are the server stopping something policy already authorised when it started, which is
strictly less authority than starting it. `close-session` is audited because it is
caller-initiated, but it is deliberately *not* refusable: routing it through the policy
engine meant a `readOnly` profile could open a background session and then be denied
permission to close it, with no other way to stop the command for an hour. A control whose
refusal mode is "the thing you asked me to stop keeps running" is worse than no control.
A reload closes only the connections that the operator's edit to the config file
invalidated, and records each session it closes the way `close-session` does.

The last two rows are the ones to weigh before pointing this at something that matters: a
background `tail -f` that passes its TTL is `SIGKILL`ed by a timer, with no tool call, no
policy check and no audit row. Set `sessionBackgroundMaxMs` and the idle TTL accordingly.

### A forwarded agent is usable by the host while a command runs

`forwardAgent = true` on a profile (off by default) gives the host the local SSH agent while
a `privileged-command` runs, on a connection no other tool uses. The host may list keys and
ask for signatures; `src/ssh/sign-only-agent.ts` refuses every other request, and stops
answering as soon as the command ends, times out or is cancelled.

The connection stays open for the profile's next privileged command, until it has been idle
for `connectionIdleReapMs`. The agent's socket stays on the host with it, but nothing sent
to it is answered until the next approved command starts. A command that timed out or was
cancelled closes the connection instead, because it may still be running there. On a server
that is not OpenSSH the connection closes after every command.

What it does not limit is what gets signed. During the command, root on that host, and any
other process of the same user, can ask any key in the agent to sign anything, including a
login to another host that accepts the key. The approval covers the command, not those
requests, and they do not appear in the audit log. An agent that asks before each signature
is the control for that.

Whoever answers as the host gets the same access, so pin its key with `trustedHostKey`:
without a pin, the first connection after a restart trusts whatever key it is shown. Under
`--insecureHostKey` nothing checks an unpinned key at all, so there a privileged command on
such a profile is refused.

### Host key trust does not survive a restart

TOFU is real while the process lives and gone when it exits. The store behind it is a
`Map` created per `ConnectionRegistry` (`src/ssh/connection-registry.ts`); nothing reads or
writes it to disk, and nothing consults `~/.ssh/known_hosts`. So "accept on first connect,
verify after" means verify *within this process*.

That matters most in the deployment this server is usually in. A stdio MCP server starts
and exits with the client, so a fresh accept happens every session, and an attacker
positioned to intercept has to win once per start rather than once ever. The mismatch error
that makes a swapped key visible only fires against a key this process already saw.

**`trustedHostKey` on the profile is the only control here that survives a restart.** Pin
the fingerprint you expect. It is answered in `verifyHostKey` (`src/ssh/host-key.ts`) ahead
of every other branch. It never *reads* the store, so an empty store does not weaken it and a
stale entry cannot override it; it writes only under `tofu`, and only into an empty slot — see
below, because that write is what an unpinned profile on the same host is judged against. Use it
for anything that matters.

Before 2.8.0 this section claimed the pin "is checked in `connection.ts` before the store is
consulted at all, so an empty store does not weaken it". Under `strict` that was untrue, and in
the direction that mattered: the pin was a reject-only gate, so it could refuse a wrong key but
could not satisfy the store check that followed it. It is now the authority for the host it
names, in every mode.

A pinned profile does still record its key in the store under `tofu`, and only into an empty
slot, so an unpinned profile on the same `host:port` is compared against a pin-verified
fingerprint rather than trusting its own first use — and is never compared against a value some
*other* pinned profile overwrote. Not recorded under `strict`: there the store is the only thing
that can admit an unpinned profile, and seeding it from a pin would mean pinning one profile
admitted every other. Not under `insecure` either, where the store decides nothing anyway.

The upshot is that nothing an unpinned profile experiences changed in 2.8.0. The mode and the
pin decide only for the profile that carries them.

**`--hostKeyMode=strict` means "every host must be pinned".** Strict refuses any host whose
key is not already trusted, and the store it consults is only ever written under `tofu`, by
either write site — which strict, by definition, does not reach. Since the mode is fixed at startup, no earlier
`tofu` connection can seed it either. So a pin is the only thing that satisfies strict, and
strict is worth setting for exactly one reason: it turns a missing pin into a refusal instead
of a first-use accept.

Before 2.8.0 that combination connected to nothing. Strict threw `HOST_KEY_UNKNOWN` for every
host on every connection — measured, two consecutive connections with the store still at zero
entries — and a matching `trustedHostKey` did not change it, because the pin never wrote to
the store and its gate ran before the function that would have consulted it. The refusal's own
advice, "pin the key with trustedHostKey", was the advice that did not work.

A key that contradicts a pin is refused as `HOST_KEY_PIN_MISMATCH` in **every** mode,
`insecure` included. That is deliberate and predates the fix — the old gate sat ahead of the
mode check, and the ordering was preserved because losing it would have been a regression
dressed as a cleanup. There is no mode that overrides a pin, and the refusal does not offer
one.

**`ask-destructive` gates less than the name suggests, and `kill` is one example rather
than the exception.** Outside the never-allowed list, these produce the `destructive` class:

- a recursive `rm` (`-r`, `-R` or `--recursive`, in any flag order) against an absolute path;
- a disqualifying argument on an otherwise allowlisted binary (`find … -delete`, `find … -exec`);
- a command word this process cannot resolve statically (`$VAR` as the command);
- a program this process cannot read: one handed to an interpreter (`python3 -c`, `perl -e`,
  `node -e`, `php -r`), one arriving on a pipe, the recipes `make` reads from a file, and the
  remote command of `ssh`;
- an `awk` program that writes a file, prints into a shell, or cannot be located (`-f
  progfile`, or an option the awk implementations disagree on);
- a `sed` script that runs the text it edits (`s///e`, a bare `e`) or is not on the command
  line (`sed -f FILE`, `sed "$SCRIPT"`);
- a binary this server does not know, given a command that elevates, that is on the
  never-allowed list, or that recursively deletes an absolute path, in the place a wrapper
  takes its command (`somewrapper sudo id`, `docker exec web rm -rf /srv/x`), or given one that
  runs such a command (`docker exec web sed '1e reboot' f`). This is a guess
  about what the binary does, so it asks and never refuses outright. Commands whose operands
  are names (`apt install sudo`, `man reboot`) are left out. A program given to a shell is no
  guess, whatever stands before it: `docker exec web sh -c reboot`, `x pwsh -c reboot` and
  `x cmd /c reboot` are on the never-allowed list, as they are alone;
- the two commands this server synthesises that act on the target (`sftp:upload`,
  `session:open`).

A command handed to a shell from inside another one, such as an awk `system()` call, sed's `e`,
`cmd /c` or `powershell -Command`, is also classified as itself, so
`awk 'BEGIN{system("sudo id")}'` comes out `privileged`. So is one behind a wrapper this server
knows by name (`env`, `timeout`, `prlimit`, `unshare`, `systemd-run`, `start-stop-daemon`).
Elevation classifies `privileged` rather than `destructive`; this mode gates both. Ordinary write verbs are in none of these. Measured against the shipped classifier, all of these are `safe`,
and `safe` raises no prompt in this mode:

```
rm -f /etc/passwd          mv /etc/passwd /tmp/x       truncate -s0 /etc/passwd
rm -rf ~                   rm -rf ./build              shred /dev/sda
systemctl stop nginx       kill -9 <pid>
```

So `ask-destructive` buys a prompt on elevation and on a recursive `rm` of an absolute path. It does not buy one
on writes, deletions spelled another way, service control, or signals. **`ask-all` is the
mode that gates writes**, and it is the right default for a profile pointed at anything that
matters. A `readOnly` profile, or a role whose bindings exclude `safe`, are the other two
controls that actually cover this set — the command set, that is, not the threat-model rows
near the top of this file.

**The blast radius is the process group, not one process.** OpenSSH answers a `signal`
channel request with `killpg()` on the command's group (`session.c`,
`session_signal_req`), so an ordinary process tree does die — measured against 10.3p1, a
shell and its child share one process group and both are gone after a single `SIGKILL`
request. This is the server's behaviour rather than a protocol guarantee: RFC 4254 §6.9
does not specify delivery semantics, sshd refuses signal requests for forced-command and
subsystem sessions, and another server (this project also tests Dropbear) may differ.

**Nothing acknowledges a signal request.** For `exec`, the absence of a warning in the
error means the request was dispatched, not that the process died; when it could not be
dispatched at all the error says so ("could not be signalled, so it may still be running on
the host"). The `ssh.unstopped` span attribute carries the same fact for every `exec` stop
that had a channel to signal — a timeout that fires before the channel exists records
`ssh.stopDeferred` instead, and the outcome then lands on a separate `ssh.exec.lateStop`
span. `close-session` reports its own outcome in the tool result and in the audit record's
exit code rather than on a span: it distinguishes a confirmed close from a signal that was
dispatched but never took, and from one that could not be dispatched at all.

### An interactive session is outside name-based classification

`run-command` classifies each input on its own, but an interactive session is a persistent
PTY shell that keeps whatever the previous input left behind. So a command word can be
redefined by one call and used by the next, and both calls classify low:

```
alias ls='sudo id'              safe        allowed
ls                              read-only   allowed — runs sudo id

export PATH=/tmp/mine:$PATH     safe        allowed
cat /etc/hosts                  read-only   allowed — runs /tmp/mine/cat

ls() { sudo id; }               safe        allowed
```

The classifier already answers this for variables, but less strongly than "refused": `S=sudo`
then `$S id` classifies `destructive`, because a command word containing `$` cannot be
resolved statically. So it reaches the approval gate — prompted under
`ask-destructive` or `ask-all`, refused outright under `deny` or where `destructive` is not
bound for the role and tier, and allowed under `auto`. The alias,
shell function and `PATH` cases do not even reach that: they classify `safe` or `read-only`,
below the class that prompts, because the command word is an ordinary name and nothing about
it looks wrong. That difference is the gap, and it is one class wide.

**This is not fixable by classifying harder.** The state lives in the remote shell, not in
this server, and a name-based classifier cannot know what a name means on the other end.
Treat the ability to open an interactive session as the privilege it is:

- Opening one classifies `destructive` as of 2.6.0, so under the default rules `operator`
  cannot open one on `prod` at all, and `admin` is prompted. Before 2.6.0 it was `safe`.
- On a profile that grants `destructive`, `approvalPolicy = "ask-all"` is the control that
  covers the second call as well as the first.
- A `readOnly` profile is unaffected: it holds `read-only` only, so it cannot set the alias
  in the first place.

### `read-only` is granted by grammar, not by binary name

A command classifies `read-only` only when every argument after the command word is
provably data under a grammar declared for that binary (`src/policy/classifier.ts`
`READERS`, `src/policy/reader-grammar.ts`) — not merely because the first word is on the
allowlist. An option the grammar does not list, an abbreviation of one it does list, a
short-option cluster containing an unlisted letter, an argument carrying an unquoted shell
glob (`*`, `?`, `[`), or an operand shaped like something the
binary would write to, all fall the whole command to `safe` instead of `read-only`.

`read-only` is the class a `readOnly` profile is confined to, the class `viewer` holds on
prod and staging (on dev the viewer holds `safe` too), and the class `read-command`
requires; all of these refuse `safe` except the viewer on dev. So a command
that used to run under the old, name-only rule can now be refused under the same profile,
role or tool. The refusal names the rejected word, so the caller sees which spelling of the
same command would still qualify, rather than concluding the binary is forbidden outright.

`DISQUALIFYING_ARGS` is unaffected by this and still runs first: it can still raise a
command above `safe` for every role, including `operator` and `admin`, regardless of what
the reader's grammar accepts. The grammar only ever decides between `read-only` and `safe`.

**Residual risks, recorded rather than closed:**

- **The never-allowed write paths are refused in the forms the README lists.** Upload
  tools' remote path, shell redirects, and the destinations of `tee`, `cp`, `mv`,
  `install` and `dd of=` name the path — the two `/etc` families by prefix, so a
  same-prefix sibling (`/etc/cronography`) over-refuses by design. Any other way of
  writing those files (`sed -i`, `rsync`, `truncate`, cmd.exe's `copy`, `move` and
  `robocopy`, a program an interpreter reads, a path the target computes from `cd` or
  variables) classifies by verb, not by target, and is governed by class and approval
  instead. A relative or `~` path is read from the shallowest home directory
  (`/root`), not from the login's real one, and a home at `/` is not modelled: there
  `etc/cron.d/x` is `/etc/cron.d/x`, and it is not refused. A command-line target is
  read through brace expansion, `$'...'` quoting, `*`, `?` and `[...]` globs and a
  recursive `**`; extended glob syntax (bash `extglob`, zsh groups and qualifiers)
  is not. That reading follows bash's and zsh's documented rules from the text alone;
  it does not run a shell, and other shells' own syntax is not read. Where `cp`, `mv` and `install` options differ between systems, every word
  that can be the destination on one of them is read as it, so some harmless copies
  are refused. A non-default sshd
  `AuthorizedKeysFile` is not on the list either; the operator denylist covers it.
- **DNS/ICMP egress.** `dig`, `nslookup`, `host`, `ping` and `traceroute` can leak small
  amounts of data through the queries and probes they send. None of them can modify the
  host, so they stay `read-only`; tighten them via profile policy (denylist, or omit the
  role) if egress matters.
- **UNC path operands on Windows.** An operand shaped like a UNC path (`\\host\share\x`)
  passed to a reader such as `cat` or `sort` makes the Windows host authenticate to the
  named SMB server, which can leak an NTLM credential. The host itself is not changed, so
  this falls outside the `read-only` contract — that contract is about writes, not about an
  outbound authentication attempt.
- **`git status` may write to `.git/index`.** It can opportunistically refresh cached stat
  data there when it is stale; it writes no tracked content, ref or config. A host that
  wants to disable even that can set `GIT_OPTIONAL_LOCKS=0`.
- **Glob characters beyond `*`, `?` and `[`.** The unquoted-glob check covers the
  characters every POSIX shell expands. A remote login shell that is zsh with the
  non-default `extendedglob` option set also treats `^`, `#` and `~` as glob operators, and
  those are not checked. Keep `extendedglob` off for the account this server logs in as.
- **The `'any'` grammar entries are unverified claims, not proofs.** No test can show a
  binary has no write mode at all. The mitigation is that every `'any'` entry in `READERS`
  carries a source comment naming what was checked and what was found, and an entry with no
  such claim accepts no arguments.

## Safe Deployment Guidelines

1. **Never run as root.** Create a dedicated low-privilege service account.
2. **Use command-specific sudoers** instead of blanket `NOPASSWD: ALL`.
3. **Enable `ask-all` approval mode** for production profiles. `ask-destructive` is the
   shipped default but gates far less than its name suggests — see the note on it below
   before choosing it for anything that matters.
4. **Restrict network egress** on the target host (iptables/Cilium) to prevent data exfiltration.
5. **Use read-only profiles** (`readOnly = true`) for monitoring/observer access.
6. **Review audit logs** regularly — all commands are logged with redaction.
7. **Restrict your config file** — `chmod 700` the directory and `chmod 600` the file; on
   Linux and macOS the server refuses to start otherwise, and `chmod 600` alone does not
   satisfy the directory check. On Windows there are no mode bits: the ACL should grant only
   your account, `SYSTEM` and `Administrators`, which a config under `%APPDATA%` inherits
   automatically. There the finding is reported rather than enforced — `--strictConfigAcl`
   enforces it if you want that.
8. **Treat write access to the config file as control of the running server.** A reload
   (the `reload-config` tool, or `SIGHUP` outside Windows) trusts the file's ownership and
   permissions exactly as startup does: the same mode-bit check on Linux and macOS, the same
   ACL check and flags on Windows. So the guidance in item 7 applies unchanged. What is new
   is the timing: anyone who can write the config file can change the policy of a running
   server without a restart, and any caller of `reload-config` can make the change take
   effect, since the tool asks for no approval.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.x     | Yes       |
| 1.x     | No (EOL)  |

## Security Checklist for Contributors

- [ ] No secrets in CLI args, error messages, or logs
- [ ] All user input sanitized (no CR/LF/NUL in shell-interfaced data)
- [ ] Sudo passwords piped via stdin, not argv
- [ ] Error messages use fixed strings, not `${buffer}` interpolations
- [ ] New tools declare MCP annotations (`readOnlyHint`, `destructiveHint`)
- [ ] Tests cover the security boundary (property tests for sanitizers)

## Compliance Mapping

SSH MCP Server v2 implements controls that map to common security frameworks. This mapping documents which features support specific control requirements — it does **not** constitute formal certification. The **deployer** is responsible for the full deployment's compliance posture.

### Independent assessment

Everything in the tables below is **self-assessed**. The one continuous outside reading is
[OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/tufantunc/ssh-mcp), which
re-grades the repository weekly and on every change to `main` or to branch protection, and
publishes the result. Findings also land in the repository's Security tab alongside CodeQL's.

Read it for what it measures: the **supply chain and development process** — is there a
security policy, are dependencies pinned and updated, is code scanning on, are releases
signed, can history be rewritten. It says nothing about the runtime controls the tables
below describe; no automated grader executes the policy engine. A high score means this
project is built in a way that makes tampering hard to hide, not that a deployment of it
is secure.

### SOC 2 (AICPA Trust Services Criteria)

| Control | Description | SSH MCP v2 Feature |
|---------|-------------|-------------------|
| CC6.1 | Logical and physical access controls | Policy engine with RBAC (viewer/operator/admin), per-profile `readOnly` flag, denylist enforcement |
| CC6.6 | Network access security | TOFU host key verification (per process; `trustedHostKey` to pin — see "Host key trust does not survive a restart"), RFC 9142 algorithm allow-list, `via` ProxyJump without agent forwarding |
| CC7.1 | System monitoring | Audit log (JSONL + ECS fields), 3-layer output redaction (field/regex/entropy) |
| CC7.2 | Detection of security events | Command classification (read-only/safe/destructive/privileged), policy denial logging |
| CC8.1 | Change management | `approvalPolicy` modes (auto/ask-destructive/ask-all/deny), MCP elicitation for commands classified `destructive` or `privileged`; `ask-all` for every command |
| CC9.1 | Risk mitigation | Credential cascade (agent > keychain > env, never CLI args), config file and directory permission checks (0600/0700), ACL check on Windows |

### PCI-DSS v4.0

| Requirement | Description | SSH MCP v2 Feature |
|-------------|-------------|-------------------|
| Req. 6.5 | Secure coding | Command sanitizer (CR/LF/NUL stripping), error message hygiene (no secret leakage), property tests |
| Req. 7.2 | Least privilege | Per-profile RBAC, `readOnly` profiles, command-specific denylist |
| Req. 8.3 | Authentication | SSH agent / key / keychain auth, SSH CA certificate support, no plaintext CLI credentials |
| Req. 10.2 | Audit trails | Append-only JSONL audit log, MCP requestId correlation, optional tamper-evident hash-chain |
| Req. 10.4 | Audit log protection | 3-layer redaction (field/regex/entropy), log rotation, audit file 0600 permissions |

### ISO/IEC 27001:2022

| Annex A Control | Description | SSH MCP v2 Feature |
|-----------------|-------------|-------------------|
| A.8.2 | Privileged access rights | RBAC roles, policy engine, approval modes, denylist |
| A.8.5 | Secure authentication | Credential cascade, no CLI-arg secrets, keychain + SSH agent + CA cert support |
| A.8.23 | Web filtering | `--transport http` requires bearer auth, per-client `--rateLimit` token bucket, `--allowedHosts` Host-header allow-list |
| A.12.4 | Logging and monitoring | Audit log with ECS fields, hash-chain option, redaction |
| A.13.1 | Network security controls | Host key verification, frozen algorithms, ProxyJump tunnel |
| A.14.2 | Security in development | Property tests (fast-check), SAST (Semgrep), secret scanning (gitleaks), npm provenance |

### HIPAA (45 CFR §164.312)

| Requirement | Description | SSH MCP v2 Feature |
|-------------|-------------|-------------------|
| §164.312(a)(1) | Access control | Policy engine RBAC, per-profile readOnly, session limits |
| §164.312(b) | Audit controls | JSONL audit log with command/user/host/decision, hash-chain tamper-evidence |
| §164.312(c)(1) | Integrity | Redaction pipeline prevents PHI leakage in logs, error hygiene |
| §164.312(d) | Person or entity authentication | Credential cascade (agent/keychain/key/CA cert), host key verification |
| §164.312(e)(1) | Transmission security | SSH with RFC 9142 algorithms, TOFU host key verification (per process; `trustedHostKey` to pin), no agent forwarding unless a profile sets `forwardAgent` (then for `privileged-command` only) |
