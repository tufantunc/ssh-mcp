# ssh-mcp

## 2.36.0

### Minor Changes

- [`aae37d1`](https://github.com/tufantunc/ssh-mcp/commit/aae37d127fc408a9827dbf2dafb87185ad80a74b) Thanks [@tufantunc](https://github.com/tufantunc)! - Fix commands that ran without approval behind another program (GHSA-c6jf-wvpc-9rj9, GHSA-cq94-8m24-g3v3, GHSA-f9c2-rh6x-3cgc).
  
  An elevation or a destructive command was classified `safe` when it was handed over by a wrapper the classifier did not list (`prlimit sudo id`), by GNU sed's `e` command, or by an option spelling that PowerShell, docker, systemd-run or nsenter accepts and the classifier did not (`pwsh /enc …`, `docker exec -iu 0`, `systemd-run -pUser=root`).
  
  What changes for you:
  
  - A command behind a known wrapper, sed's `e`, `cmd /c`, PowerShell, `script` or `start-stop-daemon` gets its own class, and the never-allowed list applies to it. So does a command in an `Exec…=` property of `systemd-run`.
  - A binary the classifier does not know is `destructive` when it is given a command that elevates, is never allowed, or recursively deletes an absolute path. `docker exec web rm -rf /srv/x` now asks for approval, and an operator on `prod` is refused.
  - A program given to PowerShell or `cmd /c` is read as certain behind any word, as one given to `sh -c` was already. `docker exec web cmd /c reboot` is on the never-allowed list, and no approval overrides that.
  - A command that `cmd /c` is to take from a variable (`cmd /c %X%`, `cmd /c call %X%`) asks for approval, as `$X` does.
  - A variable whose value a program runs is read in front of any command, when the value has more than one word: `PAGER='sudo id' journalctl` is `privileged`. More of them are known, among them `SYSTEMD_PAGER`, `MANPAGER`, `LESSOPEN` and `RSYNC_RSH`. `RSYNC_RSH='ssh -p 2222' rsync …` asks for approval, as `rsync -e 'ssh -p 2222' …` does.
  - `sed -f FILE`, `sed "$SCRIPT"` and `s///e` ask for approval, because what they run is not on the command line.
  - `powershell WORDS` is read as the command it is, so it asks for approval. A single `.ps1` file is not affected.
  - The operands of a reading command behind such a wrapper are no longer taken for commands: `prlimit grep 'sudo id' FILE` is `safe`.
  - `podman`, `docker compose run`/`exec` and `docker create` are read like `docker run`: `--privileged` and a root user are `privileged`.

### Patch Changes

- [#399](https://github.com/tufantunc/ssh-mcp/pull/399) [`0490540`](https://github.com/tufantunc/ssh-mcp/commit/04905402024c249aa89ebbc5a7b966575e53ab2d) Thanks [@tufantunc](https://github.com/tufantunc)! - An idle connection is no longer closed while a call is using it. The idle limit (`connectionIdleReapMs`, 15 minutes by default) was counted from the end of the last command, whatever was running since, so a command or file transfer that crossed it was cut off, and a command approved after it ran on a new connection that nothing closed until the server stopped. A command whose connection drops while it waits for approval now reconnects through the registry, which also makes it work behind a bastion (`via`), where it used to time out.

- [#401](https://github.com/tufantunc/ssh-mcp/pull/401) [`ee00f91`](https://github.com/tufantunc/ssh-mcp/commit/ee00f9167ef29166a07525088c5d78c3ffaebf63) Thanks [@tufantunc](https://github.com/tufantunc)! - A command is no longer sent again after the host may have started it. When the connection dropped, or the host closed the channel without an answer, the command was sent up to three times although the first copy could already have run. The call now fails and says that the command may have run. Dropbear does this to a command that arrives while another channel is still closing, so a file transfer and closing an interactive session now wait up to a second for the host to close the channel.
  
  Commands behind a bastion (`via`) are now stopped when the server shuts down. The bastion's connection used to close first, before the signals could reach them.

- [#395](https://github.com/tufantunc/ssh-mcp/pull/395) [`1a067eb`](https://github.com/tufantunc/ssh-mcp/commit/1a067eb715a8a7b23ef3303f030cbf075dfd6b03) Thanks [@tufantunc](https://github.com/tufantunc)! - `--otelEndpoint` now turns on traces only. It also used to register OpenTelemetry log and metric exporters aimed at `http://localhost:4318` (or whatever the standard `OTEL_*` variables named) instead of the endpoint given. ssh-mcp emits neither signal, so by default nothing was sent; a dependency that did would have had its records, with the host and process attributes, exported there. The exception was `OTEL_NODE_EXPERIMENTAL_SDK_METRICS=true`, which had the OpenTelemetry SDK send metrics about itself to that address; those are no longer sent. As a result, `OTEL_LOGS_EXPORTER`, `OTEL_METRICS_EXPORTER` and `OTEL_NODE_EXPERIMENTAL_SDK_METRICS` no longer have any effect.

### Security

- Fixed [GHSA-c6jf-wvpc-9rj9](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-c6jf-wvpc-9rj9): a command handed over by a wrapper the classifier did not list (`prlimit sudo id`) or by GNU sed's `e` command reached class `safe`, with no never-allowed match. Reported by @amanverma-wsu, @swarnpriya, @gaopeng32 and @basavesh.
- Fixed [GHSA-cq94-8m24-g3v3](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-cq94-8m24-g3v3): a PowerShell program given through a parameter prefix or a `/` switch (`-Enco`, `/c`) reached class `safe`, with no never-allowed match. Reported by @GarciaVillenaLuis.
- Fixed [GHSA-f9c2-rh6x-3cgc](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-f9c2-rh6x-3cgc): root and privileged options of `docker`, `systemd-run` and `nsenter` in some spellings (`docker exec -iu 0`, `systemd-run -pUser=root`) reached class `safe`. Reported by @GarciaVillenaLuis.

## 2.35.0

### Minor Changes

- [`dcde162`](https://github.com/tufantunc/ssh-mcp/commit/dcde1620111621586406fa0a16e226a732f9a26f) Thanks [@tufantunc](https://github.com/tufantunc)! - The never-allowed write list now reads a write on a command line with its expansions made. Braces are expanded and `$'...'` is decoded by the rules of bash and zsh, by both where they differ, whether they spell the target, the command or the program handed to `bash -c`, and a glob (`*`, `?`, `[...]`, a recursive `**`) is refused when the part of the path that names `/etc/cron`, `/etc/systemd` or an `authorized_keys` file could match it. The destination of `cp`, `mv` and `install` is every word that can be one under GNU's or BSD's options. Where a reading is uncertain the command is refused, so a few harmless spellings are too, such as `authorized_key[0-9]` or `cp conf/* /etc/`. A command whose brace expansion or nested commands take more work to read than the limit allows is refused too, whether or not it writes; a number range such as `{1..15000}` does not count. That limit also bounds how long one command can keep the server busy before it is approved. An upload tool's remote path is still checked as written, since nothing expands it.

### Patch Changes

- [#391](https://github.com/tufantunc/ssh-mcp/pull/391) [`1913f79`](https://github.com/tufantunc/ssh-mcp/commit/1913f79aa129838c6b8ccee6653f3fd777a8ea88) Thanks [@i3laze](https://github.com/i3laze)! - The `open-session` and `run-command` descriptions now say how to start one command on several profiles at nearly the same time. `run-command` waits for its command and carries `destructiveHint`, so a client such as Claude Code runs several such calls one after another even when they are sent together; on a slow host (a Dell iDRAC answers `racadm` in about 15 s) two "simultaneous" resets ended up 15 s apart. A background `open-session` returns as soon as its command has started, so opening one per profile back to back starts them about a second apart. The `open-session` description also says that a background session is removed with its output as soon as its command exits, so the outcome of a short command has to be checked with a separate command.

- [#389](https://github.com/tufantunc/ssh-mcp/pull/389) [`cd9118c`](https://github.com/tufantunc/ssh-mcp/commit/cd9118c3d7cc2531940fac7d95195e495fef382c) Thanks [@tufantunc](https://github.com/tufantunc)! - A command run inside a session whose output passes the session buffer (the last 2,097,152 characters) now ends with the same `[output truncated: stdout omitted … characters from the start]` line plain commands have carried since 2.32.0, and what it keeps starts at a whole line. Such a run also no longer waits for its timeout when the shell's working directory is long: the end of the command was missed once the buffer had been trimmed.

### Security

- Fixed [GHSA-m936-hxwh-7m93](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-m936-hxwh-7m93): a write to an `authorized_keys` file, `/etc/cron*` or `/etc/systemd` whose target was spelled with a glob or a brace expansion (`authorized_key[s]`, `/e?c/cron.d`) reached class `safe`, with no never-allowed match. Reported by @ZackaryLoevseth.

## 2.34.0

### Minor Changes

- [#353](https://github.com/tufantunc/ssh-mcp/pull/353) [`7b6b944`](https://github.com/tufantunc/ssh-mcp/commit/7b6b944cd96ceefda31864f288f387442b59df68) Thanks [@fviolence](https://github.com/fviolence)! - Add optional per-profile `sudoKeychainEntry` support, independent of SSH authentication. Each authorized privileged call resolves the configured entry at execution time. The entry takes precedence over `SSH_MCP_<NAME>_SUDO_PASSWORD` and `SSH_MCP_SUDO_PASSWORD`. A lookup failure stops the call before execution. The lookup is bounded and cancellable, and the credential is delivered over non-PTY stdin. The privileged call's progress and final output use the shared best-effort redactor, whose literal masking requires a complete match of at least four characters; output of other commands on the profile is not checked for the keychain password.
  
  Adding, rotating, or removing the entry on reload keeps the connection and its sessions open. Removing it restores the per-profile then global sudo environment precedence on the existing connection. If a config reload occurs during a successful lookup, the call is refused with `CONFIG_RELOADED` and audited as a deny. Lookup failures and cancellations report their own errors.
  
  A missing entry and an unusable stored value (empty, or containing a line break or NUL byte) are refused with different messages. For every profile, a sudo password is no longer written to a channel whose request was cancelled while the channel was opening.
  
  The SSH authentication and sudo paths share `service/account` parsing. SSH authentication keeps its historical component defaults.

- [#388](https://github.com/tufantunc/ssh-mcp/pull/388) [`e21b459`](https://github.com/tufantunc/ssh-mcp/commit/e21b459f0c85dd3e435394132e8dc68ef7070329) Thanks [@tufantunc](https://github.com/tufantunc)! - The never-allowed write list now refuses writes to `authorized_keys2`, which OpenSSH's default `AuthorizedKeysFile` also reads, and reads a relative or `~` path from the shallowest home directory a host has (`/root`), so a path that climbs out of the home to `/etc/cron` or `/etc/systemd` (`../etc/cron.d/x`, `~/../etc/systemd/system/x.service`) is refused like its absolute spelling. A relative path that climbs to a same-named directory elsewhere (`../etc/systemd/x` after `cd /srv/app/build`) is refused too, with no override; write it with an absolute path. The `authorized_keys` refusal now reads "writing to any user's authorized_keys or authorized_keys2". Thanks to @mrAndreyIsachenko for the report.

### Patch Changes

- [#386](https://github.com/tufantunc/ssh-mcp/pull/386) [`8649c7a`](https://github.com/tufantunc/ssh-mcp/commit/8649c7ac58ffdaceca0e6b65ac52945bcf217230) Thanks [@HeyImBG](https://github.com/HeyImBG)! - `--otelEndpoint` with a trailing slash (`http://collector:4318/`) no longer exports traces to `//v1/traces`, which a collector answers with a redirect or a 404. An endpoint that already ends in `/v1/traces` is used as it is.

## 2.33.0

### Minor Changes

- [#379](https://github.com/tufantunc/ssh-mcp/pull/379) [`57b4e6d`](https://github.com/tufantunc/ssh-mcp/commit/57b4e6d5375ba4eed3afc7ec6f52b1470d1b492d) Thanks [@glanzel](https://github.com/glanzel)! - The server now serves protocol revision `2026-07-28` alongside `2025-11-25`. A client that opens with a modern envelope gets `server/discover`, and a destructive or privileged command is now asked about with an `input_required` result instead of a server-to-client elicitation request. The 2025-era path keeps `elicitInput()` unchanged. Clients that pool a stdio server per protocol revision can now share one process.
  
  An approval is bound to the exact call it was asked for. The client receives a signed, single-use nonce in `requestState`; the fingerprint of the tool, profile, command as shown, resource and execution flags stays on the server. The nonce expires after ten minutes, is bound to the request method and, over HTTP, to a hash of the bearer token it authenticated with, and is consumed when the answer arrives. A retry with different arguments gets a new prompt while the earlier nonce still approves only the call it was minted for; an expired, replayed or invalidated answer refuses the command. A config reload between prompt and answer invalidates it too. An expired or tampered `requestState` is refused by the SDK's verification seam with `-32602` before the handler runs; the pending round is audited, but that retry is not a second record. If a client answers in a shape the SDK cannot read (a wrapped `{method, result}` entry), the prompt is re-issued without consuming the approval. A retry that carries no answer under the prompt's key, or a non-elicitation result there, is refused with `APPROVAL_UNAVAILABLE`, as the 2025-era path reports a malformed reply, not as `APPROVAL_DENIED`.
  
  The pending round is now audited with `decision: require-approval` and no exit code, so a client that never answers leaves a record. A modern client whose request does not declare form elicitation is refused with `APPROVAL_UNAVAILABLE`, audited as before, instead of receiving a result the SDK would reject with `-32021`.
  
  HTTP requests on `2026-07-28` are sessionless by design. Quotas (already process-wide), approval grants and pending approvals are therefore shared across the process for the modern path; the 2025-era sessionful path keeps its current per-session grants. The HMAC key and pending table are per process: a restart or a second instance invalidates pending approvals, which fails closed. At most 1024 approvals may be pending; when the table is full a new prompt is refused with `APPROVAL_UNAVAILABLE` rather than evicting one that may still be open.

## 2.32.0

### Minor Changes

- [#382](https://github.com/tufantunc/ssh-mcp/pull/382) [`c88cc42`](https://github.com/tufantunc/ssh-mcp/commit/c88cc42c006d1ae565b0cfb9276bdacd6b252965) Thanks [@CvH](https://github.com/CvH)! - `list-connections` and `ssh://connections` now show a profile's `workdir` when one is set (`ssh://connections/{profile}` already did). Add an optional single-line `description` to `[[profiles]]`. Clients can read the note in `list-connections`, `ssh://connections`, and `ssh://connections/{profile}`. After a config reload, the next discovery call shows the updated note without reconnecting.

### Patch Changes

- [#373](https://github.com/tufantunc/ssh-mcp/pull/373) [`7b39d25`](https://github.com/tufantunc/ssh-mcp/commit/7b39d259ee503416433fe60be0552b7763827198) Thanks [@paulcakeface](https://github.com/paulcakeface)! - `sftp-download` now says when a file is not plain UTF-8 text. The contents are returned as before, with bytes that are not UTF-8 shown as U+FFFD, and the result ends with `[not plain UTF-8 text: ...]` naming what was found (invalid UTF-8, NUL bytes). The tool's description says the same and points to `sftp-download-file` for a byte-exact copy.

- [#371](https://github.com/tufantunc/ssh-mcp/pull/371) [`eb90735`](https://github.com/tufantunc/ssh-mcp/commit/eb9073555eca686648867d714f79984c97f8a6f6) Thanks [@paulcakeface](https://github.com/paulcakeface)! - When a command's output passes `commandMaxOutputBytes` (or a profile's `maxOutputBytes`), the result now ends with a line saying how much was dropped and from which end, for example `[output truncated: stdout omitted 282 characters from the start]`, instead of dropping it silently. Commands run inside a `session` are not covered yet.

- [#369](https://github.com/tufantunc/ssh-mcp/pull/369) [`53b15a0`](https://github.com/tufantunc/ssh-mcp/commit/53b15a0867fb7f79c0bb3fe11f2169cb7d2d8bba) Thanks [@paulcakeface](https://github.com/paulcakeface)! - Enable TCP_NODELAY on SSH connections to reduce request/acknowledgement latency, particularly for SFTP.

## 2.31.1

### Patch Changes

- [#375](https://github.com/tufantunc/ssh-mcp/pull/375) [`544bdca`](https://github.com/tufantunc/ssh-mcp/commit/544bdca5371b142dbeb4666be9dd48b0873ab7a9) Thanks [@tufantunc](https://github.com/tufantunc)! - Over the HTTP transport, `commandQuotaPerDay` is now counted per profile across every MCP session, as the README describes. Each HTTP session builds its own MCP server, and each one kept its own count, so a new session started the profile's 24-hour window over. stdio is unchanged: it has one session.

## 2.31.0

### Minor Changes

- [#364](https://github.com/tufantunc/ssh-mcp/pull/364) [`0df302d`](https://github.com/tufantunc/ssh-mcp/commit/0df302dc5cbaef0ba354b92c969b1957a0641474) Thanks [@glanzel](https://github.com/glanzel)! - **Node 18 is no longer supported.** The server now runs on the split v2 MCP SDK (`@modelcontextprotocol/server` for the server and `@modelcontextprotocol/node` for the Streamable HTTP transport) instead of `@modelcontextprotocol/sdk` v1, and the v2 packages require Node 20 or newer; `engines` now says `>=20.6.0`. The published Docker image already used Node 22.
  
  What stays the same: the server still answers the 2025-era `initialize` handshake and offers no newer revision, still asks for approval with `elicitInput()` and still refuses when a client cannot answer, and policy, quotas, role bindings, host groups, the denylist, OPA and `client-tool` decide exactly as before. Every tool keeps its name, description, annotations and input schema properties.
  
  What a client or an operator can see change, all from the SDK:
  
  - **A call to a tool that does not exist** is answered with a JSON-RPC error (`-32602`, `Tool <name> not found`) instead of a tool result with `isError: true`, as the 2025-11-25 spec has it.
  - **Refusal text loses its `MCP error -32602: ` prefix.** An input the server refuses (a command with a line break or a null byte, a reserved `sftp:`/`session:` prefix, an empty or over-long command, a bad path) now reads, for example, `Command cannot contain a null byte`, in the tool result and in the audit record's `error` field alike. A log or SIEM rule anchored on the old prefix needs updating; one that matches the message itself does not. Schema validation failures are worded slightly differently too.
  - **`tools/list`** declares each input schema as JSON Schema 2020-12 rather than draft-07, and no longer sends `execution: { taskSupport: "forbidden" }` on every tool.
  - **stdio:** when stdin closes, requests already read are answered before the process exits, for up to 5 seconds, instead of racing the exit; and the process now also exits when the transport closes on its own (a stdout write error, or a single message over the SDK's 10 MB limit) rather than staying up with nobody to answer.
  
  This is the groundwork for the `2026-07-28` revision; that revision is not offered yet.

### Patch Changes

- [#357](https://github.com/tufantunc/ssh-mcp/pull/357) [`cb45896`](https://github.com/tufantunc/ssh-mcp/commit/cb45896f70aec1e2650dbd20915c82331426e3fe) Thanks [@dependabot](https://github.com/apps/dependabot)! - Update OpenTelemetry to 0.301: `@opentelemetry/sdk-node` and `@opentelemetry/exporter-trace-otlp-http` go from `^0.300.0` to `^0.301.2`, the only part of this bump that changes what `npm i ssh-mcp` resolves, since a caret on a 0.x version does not reach the next minor. The lockfile also moves `@opentelemetry/resources` and the other 3.x OpenTelemetry packages to 3.1.1, `@opentelemetry/semantic-conventions` to 1.45.0 and `import-in-the-middle` to 3.6.0, all inside ranges already declared. No package is added or removed, and `npm audit --omit=dev` reports nothing.

## 2.30.0

### Minor Changes

- [#355](https://github.com/tufantunc/ssh-mcp/pull/355) [`e6565f6`](https://github.com/tufantunc/ssh-mcp/commit/e6565f6cc3c8c755482ef0a75e3f18863351dc67) Thanks [@tufantunc](https://github.com/tufantunc)! - Profiles can take their host, port, user, key, connect timeout and jump host from `~/.ssh/config` with `sshConfigHost = "<alias>"`. The file is read as data: directives that would run a local command or change how the host is reached (`ProxyCommand`, `Match exec`, `LocalCommand`, …) fail the config load instead of being skipped, `Include` is limited to `~/.ssh` and the directories listed in `[defaults] sshConfigIncludeRoots` (for OrbStack's or Colima's ssh config), and host-key settings in the file are ignored. Lines OpenSSH would read differently, such as a quoted keyword or a directive with an empty value, fail the load too. `defaults.transferRoot` must be separate from the ssh config files read, the file `sshConfigPath` names and the `sshConfigIncludeRoots` directories, even before a profile uses them, so a transfer cannot rewrite them. Group, role and policy stay in `config.toml`.
  
  A key from `IdentityFile` is used alongside the SSH agent rather than in its place, and under `auth = "agent"` (the default when config.toml sets no `auth`, or written by hand with a `keyRef`) an encrypted key with no passphrase set is now skipped with a one-line notice while an agent is available, where it used to fail the connection.

### Patch Changes

- [#350](https://github.com/tufantunc/ssh-mcp/pull/350) [`f247641`](https://github.com/tufantunc/ssh-mcp/commit/f247641343f72495aff862b7687bace611f8b29e) Thanks [@tufantunc](https://github.com/tufantunc)! - The audit record of a call that fails after it was approved now names the approver. A failure from that point on, such as a connection dropping while an approved command runs or the daily quota refusing it, used to be recorded without one, although the command may already have changed the host. This applies to elicitation, `client-tool` and approval-grant approvals alike.

- [#354](https://github.com/tufantunc/ssh-mcp/pull/354) [`c1f25cd`](https://github.com/tufantunc/ssh-mcp/commit/c1f25cda172062b52007c10e99aefad7f69fcb71) Thanks [@tufantunc](https://github.com/tufantunc)! - Progress notifications for a running command now use the same redaction options as the command's final result.

## 2.29.0

### Minor Changes

- [#347](https://github.com/tufantunc/ssh-mcp/pull/347) [`065a79b`](https://github.com/tufantunc/ssh-mcp/commit/065a79b24530d92f055865689d5eaca55775547f) Thanks [@i3laze](https://github.com/i3laze)! - Two opt-in profile settings for hosts that cannot be logged in to with the `password` method in one quick round: `keyboardInteractive` and `connectTimeoutMs`.
  
  ssh2 only offers the `keyboard-interactive` method when `tryKeyboard` is set, and ssh-mcp never set it. Two common kinds of host were then unreachable with a correct password, both ending in `All configured authentication methods failed`:
  
  - **VMware ESXi** with the usual hardening `PasswordAuthentication no`. sshd takes passwords only through keyboard-interactive, as one hidden `Password:` prompt, and refuses the `password` method.
  - **Dell iDRAC7/8** accepts the password with partial success (PuTTY prints "Further authentication required") and then runs one more keyboard-interactive round with no prompts. Measured against an iDRAC7 on firmware 2.65.65.65: `none`, then `password` (partial success), then `keyboard-interactive` with no prompts, then success.
  
  `keyboardInteractive` takes `"off"` (the default when unset), `"empty"` or `"password"`:
  
  - `"empty"` offers the method and answers every prompt with an empty string. That covers the iDRAC. A real question gets `''`, so the login fails at once instead of waiting for a person.
  - `"password"` does the same, except that a round of exactly one hidden prompt that asks for a password is answered with the profile's password. That covers ESXi. A one-time code, several prompts, or a prompt that echoes all still get `''`, so the password never reaches a question it was not meant for.
  
  With either mode on, the password goes out at most once per login: by the `password` method when the server lists that method, or else by the one prompt. A wrong password is not sent a second time within the login, and the `password` method is not tried on a server that does not offer it (ESXi with `PasswordAuthentication no`), where it would only count as a failed login.
  
  It stays off by default because every extra attempt counts against a server's failed-login limit.
  
  `connectTimeoutMs` (default 20000, unchanged; 1000 to 600000) is the ceiling on connecting and logging in. It replaces the two fixed 20 s bounds, the handshake limit and the connect timer. That iDRAC took 10 to 40 s per login, so the fixed limit refused a login that was going to succeed. The timeout error now names the limit and the setting.
  
  On a config reload, a change to `keyboardInteractive` closes the live connection, as a change to `auth` does. A change to `connectTimeoutMs` leaves it open and applies from the next login. Writing either default out (`"off"`, `20000`) is not a change.

## 2.28.0

### Minor Changes

- [#336](https://github.com/tufantunc/ssh-mcp/pull/336) [`ff07689`](https://github.com/tufantunc/ssh-mcp/commit/ff0768978694f1387d5252b7648330fda7483b12) Thanks [@tyrel](https://github.com/tyrel)! - New approval mode for MCP clients that cannot show an elicitation prompt: `approvalPolicy = "client-tool"`. Under the `ask-*` modes such a client never gets to answer, so every destructive and privileged command fails with `APPROVAL_UNAVAILABLE`, and the only way through was `auto`. Under `client-tool` the client's own tool-call consent prompt is the approval. A destructive or privileged command on `run-command` is refused with `APPROVAL_VIA_TOOL` and pointed at the new `destructive-command` tool. That tool, `privileged-command`, an interactive `open-session` and the `sftp-upload`, `sftp-upload-file` and `sftp-download-file` tools run gated commands without elicitation, audited as `approver: "client-tool-consent"`. Role bindings, host groups, the denylist, OPA and quotas apply as before; on such a profile OPA sees a gated shell command as `action.tool = "destructive-command"`, so a Rego rule matched on `input.action.tool == "run-command"` needs the new name too. Opt-in and weaker than elicitation: "Always allow" on `destructive-command` in the client makes the profile behave like `auto`.
  
  Upgrade note: `destructive-command` is listed to every client of every installation. On a profile whose `approvalPolicy` is not `client-tool` it runs nothing, not even a safe command: it is refused with `CLIENT_TOOL_ONLY`, before OPA is asked, and pointed at `run-command`. Nothing else changes for a profile that does not choose `client-tool`.

## 2.27.1

### Patch Changes

- [#342](https://github.com/tufantunc/ssh-mcp/pull/342) [`bdc4110`](https://github.com/tufantunc/ssh-mcp/commit/bdc41106bf72dfedc55cd8f64f0bdf1a2cc05d82) Thanks [@tufantunc](https://github.com/tufantunc)! - The classifier finds the end of every `$(…)`, `<(…)` and `>(…)` in one pass over the command. It looked for each one separately, so a command with many substitutions that never close took time in proportion to the square of its length (0.8 s for 60 KB; 0.26 s now). No class and no never-allowed answer changes.

## 2.27.0

### Minor Changes

- [`949dc85`](https://github.com/tufantunc/ssh-mcp/commit/949dc85d9679777987918a8505a7d8bcf8a58049) Thanks [@tufantunc](https://github.com/tufantunc)! - The classifier now finds the program an interpreter is handed when options stand between the interpreter and the program. A shell's `-c` is a switch, so its program is the first operand wherever `-c` stands: `sh -c -- CMD`, `sh -c -e CMD`, `sh -o errexit -c CMD` and `bash --rcfile FILE -c CMD` are classified, and checked against the never-allowed list, as `CMD`. For the other interpreters the classifier knows the options that take no value and takes every other option to have one, so an option's value no longer hides the program flag behind it (`python3 -W ignore -c CODE`, `perl -I lib -e CODE`, `node -r ./x -e CODE`, `ruby -r json -e CODE`, `php -d a=b -r CODE`, `lua -l os -e CODE`, `osascript -l JavaScript -e CODE`), nor does a cluster of flags (`perl -lane CODE`) or a program attached to its flag (`perl -e'CODE'`). `vim`, `vi`, `ex`, `view`, `nvim` and `gdb` are read with their options after operands too (`vim FILE -c CMD`, `gdb PROG -ex CMD`), and vim's `+CMD` is read as `-c CMD`. This reading applies behind a command the classifier has no table entry for as well (`unshare -m sh -c -- CMD`, `docker exec NAME python3 -W ignore -c CODE`). Before, each of these was `safe`.
  
  More names are read as interpreters: a version after the name (`python3.11`, `perl5.36`, `php8.2`, `lua5.4`, `ksh93`), `mksh`, `pdksh`, `oksh`, `yash`, `rbash`, `posh`, `fish`, `csh`, `tcsh`, `nodejs`, `pypy`, `pypy3`, `jruby`, `luajit`, `nvim`, `rvim`, `rview`, `gview` and `gdb-multiarch`. More program flags are read: `php -B`, `-R`, `-E` and `--run`, `bun --eval`, `-p` and `--print`, and gdb's `-eval-command`, `-iex`, `-eiex` and their abbreviations with one dash or two.
  
  Upgrade notes:
  
  - The invocations above that ran without a prompt now follow the policy for a program handed to an interpreter: `destructive` for code the classifier does not read, and the class of the command itself for a shell's `-c`.
  - An interpreter option the classifier does not know is taken to have a value. `python3 --some-new-flag run.py -c config.yml` is then read as `-c` handing `config.yml` to python and is `destructive`; with an option it knows (`python3 -u run.py -c config.yml`) the line keeps its class. Report such an option and it is added.
  - `vim +q FILE`, `ex -s +'%s/a/b/' +wq FILE` and any other `+COMMAND` are `destructive`, and so is a `+/PATTERN` that holds a `|`. `vim +10 FILE`, `vim + FILE` and `vim +/pattern FILE` keep their class.
  - `fish -c CMD`, `csh -c CMD` and `tcsh -c CMD` are `destructive` at least: their program is not read as POSIX shell text.
  - A script's own arguments are not read: `python3 -u train.py -c config.yml`, `python3 -m gunicorn -c conf.py app` and `node server.js -p 3000` keep their class.

- [`949dc85`](https://github.com/tufantunc/ssh-mcp/commit/949dc85d9679777987918a8505a7d8bcf8a58049) Thanks [@tufantunc](https://github.com/tufantunc)! - The command classifier now reads the shell's own grammar. A command inside a subshell or a brace group, in an `if`, loop or `case` block, in a function body, next to a redirection, in a `trap` action, behind `builtin`, `coproc` or `time`, in zsh's `repeat`, `foreach` and short loop forms, inside `=(…)` or `${ …; }`, in a `$(…)` that holds a quoted parenthesis, or fed to a shell as a here-string or through a pipe into a group is classified, and checked against the never-allowed list, as the command it runs. Before, most of these were classified by a word that names no program and came out `safe`.
  
  Upgrade notes:
  
  - Commands of these shapes that ran without a prompt now follow the policy for the command inside them. `(sudo id)` and `if true; then sudo id; fi` are `privileged`, and `{ reboot; }` is refused, exactly as `sudo id` and `reboot` are when sent on their own. Commands whose grammar holds nothing elevating or destructive keep their class: `( cd /srv && ls )`, `for f in *.log; do wc -l "$f"; done`, `{ date; uptime; } > out.txt`.
  - A command word that the shell rewrites before running it, a glob or a brace expansion such as `./run-*.sh` or `/opt/app-{a,b}/bin/start`, is now `destructive`: the name of what runs is not in the command. Write the name out.
  - `(( … ))` is read as commands, because `dash` runs it as a subshell. `(( $n > 5 ))` and `(( count*2 > 10 ))` are now `destructive`; `(( n > 5 ))` and `[ $((count*2)) -gt 10 ]` keep their class.
  - A word that names an elevating or never-allowed command is read as that command wherever some shell would run it: a `case` label after the first (`case $1 in start) …;; reboot) …;; esac`), an array element (`x=(sudo reboot)`). Name the label differently, or build the array from a file.
  - A line with a `$(…)` that holds a `case` statement (ended by `esac`, or by a `}` as zsh allows) is `destructive` at least, because shells do not agree on where such a substitution ends and nothing behind it is known to be data. The same holds for a `case` statement anywhere behind a `$(`, a backquote or a process substitution on the line (`echo "$(date)"; case "$1" in …`): whether it stands inside is what cannot be told. `v="$(case "$1" in start) echo up ;; esac)"; echo "$v"` now asks for approval. Assign from a `case` statement instead (`case "$1" in start) v=up ;; esac; echo "$v"`), which keeps its class. The text from the substitution to the line's last `)` is still read by command name with quotes ignored, so `v="$(case $1 in a) echo 1 ;; esac)"; echo "run (sudo make install) first"` is `privileged`.
  - A line nested so deep that the classifier stops reading it (eight levels of substitutions, groups and carriers, counted along every way it reads the line) is `privileged`. This held for the class before; it now holds for the never-allowed scan too, which could stop first.
  - A word that starts with a bracket expression is a glob to a POSIX shell, so a PowerShell cast as the first word (`[xml](Get-Content web.config)`, `[int]"5"`) is now `destructive`. A static member (`[math]::Round(1.5)`) keeps its class.
  - A PowerShell condition or block that starts with a variable, `if ($x -gt 5) { … }` or `if (Test-Path $p) { $c = Get-Content $p }`, is now `destructive`. `if (Test-Path $p) { Remove-Item $p }` keeps its class.

- [`949dc85`](https://github.com/tufantunc/ssh-mcp/commit/949dc85d9679777987918a8505a7d8bcf8a58049) Thanks [@tufantunc](https://github.com/tufantunc)! - `split --filter=COMMAND` (GNU coreutils, also installed as `gsplit`) is now read as a carrier: the command it hands to `sh -c` is classified whatever its shape, in every spelling `split` accepts — attached or detached, under any prefix from `--f` up. The command is at least `destructive`, `privileged` when the filter elevates, and the never-allowed list applies to the filter.
  
  Upgrade note: a `split --filter` command that ran as `safe` is now asked for approval, or refused, depending on the role and tier.

### Security

- Fixed [GHSA-hmrp-r5wm-5mqf](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-hmrp-r5wm-5mqf): a command inside the shell's own grammar (a subshell, a brace group, after a reserved word, behind a redirection) or behind an interpreter's options (`sh -c -- CMD`, `python3 -W ignore -c CODE`) reached class `safe`, with no never-allowed match.
- Fixed [GHSA-gpfp-xjq7-64hv](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-gpfp-xjq7-64hv): `split --filter=COMMAND` reached class `safe` when the filter held no space, with no never-allowed match. Reported by @chrispham-cyber.

## 2.26.0

### Minor Changes

- [#329](https://github.com/tufantunc/ssh-mcp/pull/329) [`2999711`](https://github.com/tufantunc/ssh-mcp/commit/299971186ad8b54483ce7bbf6e5b4beb278f1331) Thanks [@dved123](https://github.com/dved123)! - Add `commandOutputTruncation` so operators can keep the tail of a command's output. `[defaults] commandOutputTruncation = "head" | "tail"` (per-profile `outputTruncation`) chooses which end survives `commandMaxOutputBytes`. `"tail"` keeps the end of the output, starting at the first whole line, so a `grep` over a large log no longer returns only the oldest matches; the default `"head"` keeps today's behaviour unchanged.

## 2.25.1

### Patch Changes

- [#326](https://github.com/tufantunc/ssh-mcp/pull/326) [`a7bfd83`](https://github.com/tufantunc/ssh-mcp/commit/a7bfd8375733007b5b0bb6a310ca8d3aa520aed6) Thanks [@tufantunc](https://github.com/tufantunc)! - `--opaUrl`, `--opaTimeoutMs`, `--opaFailClosed`, `--httpSessionTtl` and `--authFailureLimit` are now checked before the config file is loaded, as `--hostKeyMode` already is. A wrong value in one of them is reported first, instead of after whatever the loader refused, which cost a second restart. The conditions are unchanged: the HTTP flags are still read only with `--transport=http`, and `--opaTimeoutMs` only with `--opaUrl`.

## 2.25.0

### Minor Changes

- [#324](https://github.com/tufantunc/ssh-mcp/pull/324) [`ae9e7a2`](https://github.com/tufantunc/ssh-mcp/commit/ae9e7a2fae116b45f4b545d3d431ac411ac1efdf) Thanks [@tufantunc](https://github.com/tufantunc)! - Unknown command-line flags are now refused at startup instead of being silently ignored, and a likely misspelling gets a suggestion (`Unknown flag: --allowUncheckedConfigAc (did you mean --allowUncheckedConfigAcl?)`). The refusal comes before the config file is read.
  
  **Upgrade note:** a launch command or wrapper script that passes a flag this server does not read — a typo, or a flag from another tool — previously started anyway and now exits with status 2 and names the flag. Remove or correct it; the accepted flags are the "CLI Flags (v2)" table in the README.

### Patch Changes

- [#323](https://github.com/tufantunc/ssh-mcp/pull/323) [`ce50a7e`](https://github.com/tufantunc/ssh-mcp/commit/ce50a7eefccc448543d1766af1d459b920e773e7) Thanks [@tufantunc](https://github.com/tufantunc)! - An invalid `--hostKeyMode` is now reported before the config file is read, instead of after the loader has checked (and possibly refused) it, so a typo no longer costs a second restart. The Windows config-ACL messages now name the directory the server actually reads its config from, rather than the literal `%APPDATA%\ssh-mcp`, which was wrong whenever `APPDATA` is unset.

## 2.24.0

### Minor Changes

- [#320](https://github.com/tufantunc/ssh-mcp/pull/320) [`b6cbe29`](https://github.com/tufantunc/ssh-mcp/commit/b6cbe29605342c9f5de03bb96e74970cf4435786) Thanks [@st4inl3s5](https://github.com/st4inl3s5)! - A session can now be given its own idle timeout, per call, and `0` means "no
  cap" for the session timeouts in the config.
  
  `open-session` accepts `ttlMs`. It may shorten the profile's idle timeout for
  that session. It may lengthen it only up to a ceiling the operator already set:
  `sessionBackgroundMaxMs` for a background session. Where that cap is `0`, the
  ceiling is the profile's own `sessionIdleTimeoutMs`, since turning the absolute
  cap off does not turn the idle timeout off. An interactive session has no
  absolute cap, so its ceiling is always the profile's own `sessionIdleTimeoutMs`. A call
  above the ceiling is refused, and the refusal names the ceiling. A call cannot
  ask for `0`: the timeout is the operator's control, and the agent can narrow
  what the operator allows but not widen it.
  
  `sessionIdleTimeoutMs` / `sessionBackgroundMaxMs` in the config file, and
  `--sessionTtl`, now accept `0` = no cap. This is the spelling
  `commandMaxChars` and `commandQuotaPerDay` already use.
  
  The comparisons behind it were bare `>`, which read a literal 0 as "expire
  immediately" — the opposite of the request — and `parseInt(x) || default` turned
  `--sessionTtl=0` back into the 10-minute default, because 0 is falsy, not
  invalid.

### Patch Changes

- [#319](https://github.com/tufantunc/ssh-mcp/pull/319) [`62fd3bb`](https://github.com/tufantunc/ssh-mcp/commit/62fd3bb693fde1e284943d96223300335653c7d7) Thanks [@st4inl3s5](https://github.com/st4inl3s5)! - Reading a live session now counts as activity.
  
  `lastActivity` only moved when the channel produced a byte, so a background
  command whose output is redirected to a file — the normal way to run a long job
  — froze its idle clock at creation. A caller polling such a session every minute
  was indistinguishable from one that had walked away, and the idle reaper closed
  the session (and signalled the command) at exactly the timeout: measured at
  10m22s and 10m56s against a real host with the default 10-minute TTL, while the
  job was being read every 90 seconds.

## 2.23.1

### Patch Changes

- [#311](https://github.com/tufantunc/ssh-mcp/pull/311) [`517e15b`](https://github.com/tufantunc/ssh-mcp/commit/517e15b0b76c4161d8f7c75d1208e6ea191f8ea7) Thanks [@tufantunc](https://github.com/tufantunc)! - A fatal startup message longer than 64KB now reaches stderr in full on macOS. When stderr was a pipe, which is the case under the stdio transport, the message was cut off at 65,536 bytes. The write now continues until the whole message is out, and retries a full pipe for up to two seconds before it gives up.

- [#316](https://github.com/tufantunc/ssh-mcp/pull/316) [`390b982`](https://github.com/tufantunc/ssh-mcp/commit/390b982598e9d13c0d7b131b9d128ee7b4ece32c) Thanks [@tufantunc](https://github.com/tufantunc)! - A `via` (ProxyJump) profile now connects when both hops are OpenSSH and ssh2's optional native crypto binding is absent. That covers the published Docker image and installs that could not build the binding. Before, the inner handshake hung after its first encrypted packet and then failed with "SSH connection ended during handshake" ([#315](https://github.com/tufantunc/ssh-mcp/issues/315)).
  
  The cause is in ssh2 (mscdex/ssh2#1523). Its JavaScript chacha20-poly1305 cipher corrupts the nonce when one connection is carried inside another that also uses chacha20. Connections over a bastion now offer chacha20-poly1305 last, so any other cipher both sides support is chosen first.
  
  A server behind a bastion that accepts only chacha20-poly1305 is still offered it. Without the native binding it still hangs, as it did before this change. Nothing that connected before stops connecting.

## 2.23.0

### Minor Changes

- [`d930b2f`](https://github.com/tufantunc/ssh-mcp/commit/d930b2ff58e1d05d5fa2b3812fc520e5fdb69bb9) Thanks [@tufantunc](https://github.com/tufantunc)! - `fix(policy)`: the command classifier reads option values and environment assignments that carry a command — `git -c`, `apt -o`, `scp -o`, `rsync --rsync-path=`, `tar --use-compress-program=` and `GIT_SSH_COMMAND`-style prefixes — whether the value is attached with `=`, quoted, or glued to its key. A command that relied on the previous default may now prompt for approval, or be refused outright under a profile that does not grant the class it earns.

### Security

- Fixed [GHSA-5m7x-xwpc-pp79](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-5m7x-xwpc-pp79): twenty spellings reached class `safe` — the one class the default ask-destructive policy never prompts on, and the one an `operator` holds on `prod` — through an option value: `git -c core.pager="sudo id"`, `apt -o Dpkg::Pre-Invoke::=`, `scp -o ProxyCommand=`, `less +"!…"`, `cpan -e`, the attached `--flag=value` spellings of `rsync --rsync-path`/`--rsh` and `tar --use-compress-program`/`--to-command`, and command-bearing environment prefixes (`GIT_SSH_COMMAND="sudo id" git fetch`, `EDITOR=… crontab -e`). Each hands `sudo …` to something that runs it, while the separated spellings of the same options already classified `privileged`. The operand scan now strips a key glued to its payload, reads a value attached with `=` under the same rule as the separated one, and — for the variable names a documented consumer execs — reads the value as the command it names; an assignment under any other name stays data. Reported by @eliteaja11-dev. Affected: `<= 2.22.2`.

## 2.22.2

### Patch Changes

- [`c8040ff`](https://github.com/tufantunc/ssh-mcp/commit/c8040ffec63c363f61f76bb10715168cee7c91ce) Thanks [@tufantunc](https://github.com/tufantunc)! - Mask short, low-entropy credentials in plaintext configuration assignments (`name=value`, UCI `option name 'value'`) during output redaction when the field name indicates a secret.

### Security

- Fixed [GHSA-95pj-qcm9-m3m9](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-95pj-qcm9-m3m9): every redaction layer keyed off the value's shape — known token patterns, the entropy scan, configured literal secrets — so a short, low-entropy credential under a sensitive field name (`webhook_token=abc123`, `password="demo123"`, OpenWrt `option wifi_psk 'sample123'`) passed `redactText()` unchanged into file reads, command output, session output and audit logs. Plaintext assignments whose field name indicates a secret — the last `_`/`-` segment is `password`, `passwd`, `pass`, `passphrase`, `secret`, `token` or `psk`, or the name is a known key compound (`key`, `private_key`, `api-key`, …), covering UCI `option`/`list` lines and the dotted tails of `uci show` — are now masked, while `password_min`, `PasswordAuthentication`, `persist_key` and `smtp_sasl_password_maps` stay untouched. Reported by @jbdaddy04. Affected: `<= 2.22.1`.

## 2.22.1

### Patch Changes

- [#299](https://github.com/tufantunc/ssh-mcp/pull/299) [`42b2214`](https://github.com/tufantunc/ssh-mcp/commit/42b221483f5997f6acb684233748d76c3bc4fc8d) Thanks [@dependabot](https://github.com/apps/dependabot)! - Update OpenTelemetry to 0.300: `@opentelemetry/sdk-node` and `@opentelemetry/exporter-trace-otlp-http` go from `^0.223.0` to `^0.300.0`, and `@opentelemetry/resources` from `^2.9.0` to `^3.0.0` — a coordinated major, since sdk-node 0.300 depends on resources 3.0.0 exactly. These are the parts of this bump that change what `npm i ssh-mcp` resolves, because a caret on a 0.x version does not reach the next minor; the tree resolves `@opentelemetry/api` to 1.10.0 (was 1.9.1). Regenerating the lockfile also carries declared ranges forward: `@modelcontextprotocol/sdk` to 1.32.2, `@napi-rs/keyring` to 2.1.2, `@types/node` to 26.6.6, and the prod tree's transitive dependencies (express 5.3.0, hono 4.13.16, `@hono/node-server` 2.1.5 — past GHSA-rmxm-3fg6-px4f) within ranges this package or its dependencies already declared. `npm audit --omit=dev` reports nothing.

## 2.22.0

### Minor Changes

- [`a66f429`](https://github.com/tufantunc/ssh-mcp/commit/a66f4298983ea366f2b3173ec2baebdcd2864e89) Thanks [@tufantunc](https://github.com/tufantunc)! - `fix(policy)`: the command classifier reads a command word the same way whether it carries a directory part, a Windows executable suffix or a different case, and reads past the words an exec wrapper takes before the command it runs, using each wrapper's own options. Where those words can be read more than one way, the strictest reading decides. A command that relied on the previous defaults may now prompt for approval, or be refused outright under a profile that does not grant the class it earns. `command -v NAME` and `command -V NAME` are read as the lookups they are and no longer take the class of `NAME`.

### Security

- Fixed [GHSA-x567-334m-mr3c](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-x567-334m-mr3c): a privilege prefix or a never-allowed command placed after an exec wrapper's own operands (the lockfile of `flock`, the directory of `chroot`, the cpu mask of `taskset`, a flag value such as `strace -o FILE`), or a command word spelled with a Windows `.exe` suffix or in another case, classified `safe` — the one class the default `ask-destructive` policy never prompts on — so it ran with no approval. The classifier now reads past each wrapper's own words in one shared walk, takes the strictest reading where those words are ambiguous, and folds the directory part, the `.exe` suffix and case before every table lookup. Found internally through property testing. Affected: `<= 2.21.0`.

## 2.21.0

### Minor Changes

- [#290](https://github.com/tufantunc/ssh-mcp/pull/290) [`769b445`](https://github.com/tufantunc/ssh-mcp/commit/769b445beb85f2a2b7b37dc58a7b55a9473befe7) Thanks [@tufantunc](https://github.com/tufantunc)! - **`config.toml` can be reloaded without a restart** ([#288](https://github.com/tufantunc/ssh-mcp/issues/288)). A new tool, `reload-config`, reports the config file's status (path, source, load time and the sha256 of its bytes, never its contents) with `action: "status"`, and re-reads and applies the file with `action: "reload"`. Sending the process `SIGHUP` does the same reload, except on Windows. A reload runs every check startup runs, including the permission and ACL check, and applies the file only if all of them pass; a refused reload changes nothing. It also refuses a changed or removed `defaults.transferRoot` (adding one is allowed) and a server started from `--host`/`--user` flags; both need a restart. Command-line flags are never reloaded. Policy changes apply to open connections from their next command; a removed profile or a changed connection field closes that connection and its sessions, and anything running through it as a bastion. Every applied reload retires the approval grants made before it; an approval answered after a reload is re-checked against the new rules, and so is a decision (an allow, or a grant reuse) that a reload landed in the middle of. A connection still being opened when a reload lands fails only if the reload closes its profile; any other is kept, with the new profile. Reloads run one at a time, and those asked for while one is waiting to start join it. Each reload is audited as one `config:reload` record: applied, refused, or (rule `config-reload-partial`) failed after the swap began. `reload-config` also answers on a server started without a config, so writing the file and reloading configures it. **Behaviour change:** outside Windows, `SIGHUP` no longer stops the server; it triggers a reload. A stdio server still exits when its client closes stdin. An HTTP server started from a terminal is no longer stopped when that terminal closes, since its hangup is now handled; stop it with `SIGTERM` or `SIGINT`, or run it under a supervisor. **Behaviour change:** a config in which two profiles share a name is now refused at startup, and by a reload; before, the server started and used the first of the two.

## 2.20.2

### Patch Changes

- [`b2d0a0e`](https://github.com/tufantunc/ssh-mcp/commit/b2d0a0e1e085cad07648270da9a9f83b8255e219) Thanks [@tufantunc](https://github.com/tufantunc)! - `fix(policy)`: the never-allowed rules read the operation rather than one spelling of it — flag clusters in either order, separated flags and long forms, root targets that resolve to `/`, world-writable modes beyond the literal `777`, the `-t`/subcommand device formatters, the firewall policy spelling, and the same operations behind a wrapper's own operands. A mention of a forbidden phrase is no longer refused as though it were an invocation.

### Security

- Fixed [GHSA-5cjr-rc2p-f66f](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-5cjr-rc2p-f66f): the never-allowed rules matched one spelling of an operation, so `rm -fr /`, `rm -r -f /`, `rm --recursive --force /`, `rm -R -f /` and `mkfs -t ext4 /dev/sda1` classified `safe` — the one class the default `ask-destructive` policy never prompts on — and executed with no approval at all, while the same operation in its canonical spelling was refused outright. The rules now read the operation through the tokeniser: flag clusters in either order, separated flags and long forms, root targets that resolve to `/` (`//`, `/etc/..`), world-writable modes beyond the literal `777`, the `-t`/subcommand device formatters and their siblings, the firewall policy spelling, and the same operations behind a wrapper's own operands (`flock /tmp/lk rm -rf /`). A mention of a forbidden phrase is no longer refused as an invocation. Reported by @wildminder. Affected: `< 2.20.2`.

## 2.20.1

### Patch Changes

- [#275](https://github.com/tufantunc/ssh-mcp/pull/275) [`d47a335`](https://github.com/tufantunc/ssh-mcp/commit/d47a335215bc493667585b54fc11c967dbc6e435) Thanks [@dependabot](https://github.com/apps/dependabot)! - Allow `@napi-rs/keyring` 2 (`^2.1.1`, was `^1.1.0`) for `auth = "keychain"` profiles. Its one breaking change is how a store failure is reported: a locked or inaccessible keychain used to read as "no entry" and now raises an error. This server already caught that error, so the outcome is the same — the lookup fails and the remaining credential sources are tried — except that the failure is now logged (`Keychain lookup failed …`) instead of passing silently.

- [#274](https://github.com/tufantunc/ssh-mcp/pull/274) [`6fd0f53`](https://github.com/tufantunc/ssh-mcp/commit/6fd0f532b907d086f586687d085854980c462c6a) Thanks [@dependabot](https://github.com/apps/dependabot)! - Require `@modelcontextprotocol/sdk` `^1.32.1` (was `^1.31.0`), so an install can no longer keep an SDK affected by GHSA-46jr-4wx8-v453 (one HTTP request could exhaust server memory while it was validated). Over this server's HTTP transport that request is only accepted after the bearer token check, and the body is capped at 1 MiB, so it takes a token holder to send it. The same SDK release also fixes GHSA-rvq5-wwqv-78pq, GHSA-22jm-h49p-29qw and GHSA-6prh-2h8m-c8cw, none of which this server reaches: it checks its own bearer token rather than using the SDK's `requireBearerAuth()`, passes no `taskStore`, and uses no SDK client transport. A dependency scanner still reports all four against any install that resolves an older SDK.

## 2.20.0

### Minor Changes

- [`dd61692`](https://github.com/tufantunc/ssh-mcp/commit/dd61692884d04d661083484a45c74d7b31bcd883) Thanks [@tufantunc](https://github.com/tufantunc)! - `fix(policy)`: the command classifier recognises additional exec carriers and privilege brokers. A command that relied on the previous default may now prompt for approval, or be refused outright under a profile that does not grant the class it earns.

### Security

- Fixed [GHSA-cm4c-4q74-mgmj](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-cm4c-4q74-mgmj): common exec carriers — `sqlite3` `.shell`/`.system`, `tar --checkpoint-action=exec=…`, `gdb -ex`/`--eval-command`, `expect -c`, the vi family's `-c`/`--cmd`, `make`, `ssh host cmd` — and the privilege brokers `docker run --privileged`, `docker exec -u 0`, `systemd-run --uid=0` and `nsenter -t` classified `safe`, the one class that never reaches the approval gate, so a role limited to safe commands could run any of them — root included — with no approval and no role check. Each now classifies `destructive` or `privileged`, across the flag long forms, attached and `user:group` values, subcommand synonyms, option abbreviations, detached values, wrapper prefixes and Windows `.exe`/case spellings the review round measured. Reported by @NotAFlightRisk. Affected: `<= 2.19.2`.

## 2.19.2

### Patch Changes

- [`40315cf`](https://github.com/tufantunc/ssh-mcp/commit/40315cf46ede8bfa93e05c579d70545122d39cbd) Thanks [@tufantunc](https://github.com/tufantunc)! - `privileged-command`: harden how the sudo password reaches sudo, and always scrub the configured sudo password from command output. The wrapped command now runs with stdin at EOF; approval prompts and audit records show `exec 0</dev/null;` inside the wrapped `sudo … sh -c` string.

### Security

- Fixed [GHSA-9m75-x2ch-j4jr](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-9m75-x2ch-j4jr): `privileged-command` could leave the sudo password readable by the wrapped command when sudo did not prompt (e.g. NOPASSWD); the command's stdin is now /dev/null and the configured sudo password is always scrubbed from output. Reported by @shinjiyu. Affected: `<= 2.19.1`.

## 2.19.1

### Patch Changes

- [#262](https://github.com/tufantunc/ssh-mcp/pull/262) [`7126efe`](https://github.com/tufantunc/ssh-mcp/commit/7126efea42494528aba6159534f36f2bf8acdb2f) Thanks [@tufantunc](https://github.com/tufantunc)! - A reader refused `read-only` because its command carries a shell metacharacter now says so ([#224](https://github.com/tufantunc/ssh-mcp/issues/224)). The refusal used to name only the profile ("Clear readOnly on the profile"), so `sftp-list` on a path like `/srv/backup(old)` read as a profile problem; it now names the character, and for `sftp-list` and `sftp-download` says the character is in the remote path. Nothing is refused or allowed that was not before.

- [#266](https://github.com/tufantunc/ssh-mcp/pull/266) [`2446c3e`](https://github.com/tufantunc/ssh-mcp/commit/2446c3e0c727bd3b4f86375259f15043b0bcc6ea) Thanks [@dependabot](https://github.com/apps/dependabot)! - Require `@modelcontextprotocol/sdk` `^1.31.0` (was `^1.30.0`), so an install can no longer keep an SDK affected by GHSA-6qxp-vccf-f47h (the SDK's OAuth client could send credentials to an authorization server the MCP server chose). That SDK also brings `proxy-addr` 2.0.8, past GHSA-jqcg-44mw-7w3h. Neither is reachable through this server — it uses neither the SDK's OAuth client nor express's proxy trust, and its HTTP transport resolves client addresses itself — but a dependency scanner reports both against any install that still resolves the older versions.

## 2.19.0

### Minor Changes

- [`96673d0`](https://github.com/tufantunc/ssh-mcp/commit/96673d0586b62446ff810fb73cefe56f2789e64a) Thanks [@tufantunc](https://github.com/tufantunc)! - fix(policy): harden the built-in never-allowed rules

### Security

- Fixed [GHSA-rrxj-hcj2-vwm6](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-rrxj-hcj2-vwm6): the never-allowed write paths (`/etc/cron`, `/etc/systemd`, any user's `authorized_keys`) are now refused for the SFTP upload tools' remote path, the target of a shell redirect, and the destinations of `tee`, `cp`, `mv`, `install` and `dd of=`, in any spelling the path readings resolve. Affected: `< 2.19.0`.

## 2.18.0

### Minor Changes

- [#257](https://github.com/tufantunc/ssh-mcp/pull/257) [`91cf7be`](https://github.com/tufantunc/ssh-mcp/commit/91cf7be81bca5874bd23ad0a67044c1cf010f0f3) Thanks [@tufantunc](https://github.com/tufantunc)! - `[policy].denylist` patterns are now also tested against the remote path of the five SFTP tools, not only against the command string this server composes for them ([#230](https://github.com/tufantunc/ssh-mcp/issues/230)). A rule written for the path, such as `authorized_keys$`, used to miss `sftp-upload-file` and `sftp-download-file`, whose strings end with the local path, and a spelling like `/root//.ssh/` slipped past a substring rule on every tool. The path is tested three ways: as given; lexically normalized (`//` and `/./` collapsed, `..` resolved, a trailing `/` dropped, `\` read as `/`); and in a Windows reading, tested case-insensitively — on Windows the case variants, a trailing run of dots and spaces, and the `::$DATA` default-stream spelling reach the same file (measured over SFTP on Windows 11), so a rule now catches them all; drive-relative spellings are rooted at their drive and UNC roots are kept. 8.3 short names (`AUTHOR~1`) and symlinks remain unresolved residuals. OPA's input gains `resource.remotePath`, `remotePathNormalized` and `remotePathWindows` for these tools.
  
  **Upgrade note — minor, not patch, because a call that was allowed can now be refused.** A pattern written for commands is now also tested against SFTP paths, so `^rm` refuses an `sftp-download` of `rmlist.txt`; and path rules match case-insensitively through the Windows reading, so on a case-sensitive target a rule on `authorized_keys` now also refuses `AUTHORIZED_KEYS`. The refusal says which reading matched. Nothing is resolved on the target: relative paths stay relative and symlinks are not followed, so anchor a path rule on its trailing segments.

## 2.17.0

### Minor Changes

- [#254](https://github.com/tufantunc/ssh-mcp/pull/254) [`0e895f7`](https://github.com/tufantunc/ssh-mcp/commit/0e895f790c5a5ffa3e402ea73ddc19e86a1412ca) Thanks [@vkazanjian-b4i](https://github.com/vkazanjian-b4i)! - HTTP transport: MCP sessions that clients abandon without a `DELETE` no longer fill the 64-session limit for good ([#253](https://github.com/tufantunc/ssh-mcp/issues/253)). A session with no request in flight and no open SSE stream expires after `--httpSessionTtl` (default 30 minutes), and at the cap a new client is admitted by evicting the least-recently-active such session — one holding its SSE stream only when nothing else is evictable, and never one with a request in flight. The eviction happens only once the new session is admitted, so an `initialize` the server goes on to refuse costs no one their session. Expiry is checked lazily, when the session is next used or a new client initializes, so there is no timer and an expired session keeps its slot until then.
  
  **Upgrade note — minor, not patch, because a client that used to keep its session can now lose it.** A session left idle past the TTL, or evicted at the cap, answers `404 Session not found or expired`, and the client has to re-initialize. A client that cannot do that should keep a request or its SSE stream open, or run with a larger `--httpSessionTtl`.

### Patch Changes

- [#243](https://github.com/tufantunc/ssh-mcp/pull/243) [`bdbb8c1`](https://github.com/tufantunc/ssh-mcp/commit/bdbb8c1a50e93b7ba6bed5b7a209d65bfed15a2a) Thanks [@dependabot](https://github.com/apps/dependabot)! - Update OpenTelemetry to 0.222: `@opentelemetry/sdk-node` and `@opentelemetry/exporter-trace-otlp-http` go from `^0.221.0` to `^0.222.0`, the only part of this bump that changes what `npm i ssh-mcp` resolves, since a caret on a 0.x version does not reach the next minor. The lockfile also moves `@modelcontextprotocol/sdk` to 1.30.1, `@opentelemetry/resources` to 2.11.0, `smol-toml` to 1.9.0 and `zod` to 4.6.5, all inside ranges this package already declared. `npm audit --omit=dev` reports nothing.

- [#254](https://github.com/tufantunc/ssh-mcp/pull/254) [`0e895f7`](https://github.com/tufantunc/ssh-mcp/commit/0e895f790c5a5ffa3e402ea73ddc19e86a1412ca) Thanks [@vkazanjian-b4i](https://github.com/vkazanjian-b4i)! - HTTP transport: an MCP request that fails inside the server, such as when creating the session's server throws, now gets a `500` JSON-RPC internal error and a line on stderr, instead of no answer and an unhandled promise rejection.

## 2.16.0

### Minor Changes

- [#251](https://github.com/tufantunc/ssh-mcp/pull/251) [`dcd51bb`](https://github.com/tufantunc/ssh-mcp/commit/dcd51bbaea0e71713287e11a24f6288a4eeeebea) Thanks [@tufantunc](https://github.com/tufantunc)! - **IPv6 clients are told apart by their /64.** The failed-auth budget (`--authFailureLimit`)
  and the per-client request budget (`--rateLimit`) both keyed a client by its full address.
  An IPv6 client is now keyed by its /64, usually the smallest block a subscriber is handed,
  for a direct connection and for an address read from `X-Forwarded-For` behind a trusted
  proxy. Any spelling of an address — upper case, leading zeros, `::` written out, a zone
  suffix — reaches the same key.
  
  An IPv6 address that carries an IPv4 address is keyed as that IPv4 client: IPv4-mapped in
  any spelling (a forwarded `::FFFF:` or `::ffff:c000:280` used to stay IPv6, or fall back to
  the proxy's key), and the NAT64 prefix `64:ff9b::/96`. IPv4 and loopback keying is
  unchanged, and a trusted proxy is still recognised by its exact address.
  
  **Minor, not patch, because a client that used to be served can now wait.** Hosts that
  share a /64 — a home or office network, or customers a hosting provider places on one /64 —
  now share one failed-auth budget and one request budget, the way hosts behind one IPv4 NAT
  already did.

## 2.15.0

### Minor Changes

- [#247](https://github.com/tufantunc/ssh-mcp/pull/247) [`1471200`](https://github.com/tufantunc/ssh-mcp/commit/1471200008c91dc076c1a6c56569b14bda69777b) Thanks [@tufantunc](https://github.com/tufantunc)! - **`--rateLimit` is now counted per client.** It was one bucket for the whole process: with
  `--rateLimit=3`, one client was served three times and a second client was refused before
  it had sent a single request, both on direct connections and behind a trusted proxy. Each
  client now has its own budget, keyed exactly as the failed-auth budget is: the socket
  address, or the rightmost `X-Forwarded-For` entry when `--trustProxy` is set and the peer
  is the proxy. Closes [#187](https://github.com/tufantunc/ssh-mcp/issues/187).
  
  **Minor, not patch, because a client that used to be served can now get a 429.** The budget
  is charged on every authenticated request, not only the MCP route: `GET /status` and an
  authenticated request to an unknown path spend from it too, and `GET /health` still does
  not. A monitor polling `/status`, or an MCP client and a `/status` poller sharing one
  address, can now exceed `--rateLimit` where before `/status` was unlimited. Behind a
  reverse proxy without `--trustProxy`, every client still shares one budget, as before; the
  server's warning about that now names both budgets and fires with only `--rateLimit` on.
  
  `Retry-After` on both 429s is now the time until that client's next request will be
  accepted, at least one second, rather than a full token interval. The request-limit 429
  body now carries `id: null`, as the other error responses already did.
  
  **Fix to the failed-auth budget.** Its table of tracked clients judged itself "saturated" by
  stored token counts, which never change for a client that stops sending. Once 1024
  addresses had each spent a budget, every later client started with an empty budget for
  good, so a single typo made its correct token wait, even an hour after the attack ended.
  Saturation is now judged by tokens after refill, so the condition ends when those buckets
  refill.

## 2.14.0

### Security

- Fixes [GHSA-972x-g47g-3922](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-972x-g47g-3922) (high): a Windows path written with backslashes hid an interpreter from the command classifier, so the program it carried was not read.

### Minor Changes

- [`2f13e7c`](https://github.com/tufantunc/ssh-mcp/commit/2f13e7c9e647730ad4a229c5702928569e1e1b1b) Thanks [@tufantunc](https://github.com/tufantunc)! - Policy: command classification reads a command under both shell dialects a target host may run — POSIX and cmd.exe — and holds it to the stricter reading when they disagree, instead of assuming the POSIX one. Path stripping now accepts backslash-separated command words, and quote removal inside double quotes follows POSIX byte for byte (a backslash before an ordinary character is kept). Commands without a backslash classify exactly as before. One deliberate change within that: a name written inside quotes with backslashes keeps its bytes now and classifies as the name a shell would actually pass in argv, where before the backslashes were silently removed.

## 2.13.0

### Security

- Fixes [GHSA-mwmj-jr2h-q546](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-mwmj-jr2h-q546) (high): a `readOnly` profile could change system state through commands on the read-only allowlist.

### Minor Changes

- [`54ea189`](https://github.com/tufantunc/ssh-mcp/commit/54ea1899dae0c08c6583fb2064cd7f32b062306c) Thanks [@tufantunc](https://github.com/tufantunc)! - `read-only` now requires every argument of an allowlisted reader (`cat`, `grep`, `journalctl`, `git log`, `sort`, …) to be provable as data under a grammar declared for that binary, rather than granting the class to any invocation of a listed binary name. A spelling outside a reader's grammar — an unlisted option, an abbreviation of one that is listed, a short-option cluster containing an unlisted letter, an argument carrying an unquoted shell glob (`*`, `?`, `[`), or an operand shaped like something the reader would write to rather than read — falls the whole command to `safe` instead of `read-only`.
  
  `read-only` is what a `readOnly` profile is confined to, what the `viewer` role holds on prod and staging (on dev the viewer holds `safe` too), and what `read-command` requires; all of these refuse `safe` except the viewer on dev. So a command that classified `read-only` — and ran — under the old, name-only rule may now be refused under the same profile, role, or tool. The refusal names the rejected word (`` `journalctl` is read-only only with the options and operands its grammar lists; `--foo` is not accepted there. ``), so the caller can see which spelling of the same command still works, instead of concluding the binary is forbidden outright.
  
  Spellings that fell to `safe` in the final-review hardening wave, on top of the grammar's own exclusions: an unquoted glob argument of any grammar-checked reader (`uniq /root/.ssh/id_ed25519*` — the shell expands it into operands the grammar never counted), an option-looking word after the reader's first operand on `uniq` and `ifconfig` (`uniq IN -c` — macOS reads it as the output file), `find -- …` (find keeps evaluating primaries after `--`), `git remote show …` (its operand can name a URL git will run ssh against), and Windows trailing-slash switch forms (`sort /O/`).
  
  No other class moves: `safe`, `destructive` and `privileged` classify exactly as they did.
  
  **Minor**, not patch, for the reason applied since 2.8.0: a command a `readOnly` profile or a `viewer` ran successfully yesterday can be refused today.

## 2.12.0

### Security

- Fixes [GHSA-qmx6-47vm-3vf7](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-qmx6-47vm-3vf7) (high): a binary the classifier did not recognise could carry an elevated command through as `safe`.

### Minor Changes

- [#232](https://github.com/tufantunc/ssh-mcp/pull/232) [`adc0980`](https://github.com/tufantunc/ssh-mcp/commit/adc09808ff19bdec19fcd708210ce88a4491325e) Thanks [@tufantunc](https://github.com/tufantunc)! - A command handed to a binary this classifier does not recognise could carry an elevated command through as `safe` — the one class that runs on `run-command` with no approval prompt, whatever the role or approval policy. That gap is now closed: an operand of an unrecognised binary that nothing more specific has already read is classified as a command in its own right, so an elevation it carries is found and the command classifies `privileged` like any other.
  
  This does mean a command that used to run silently can now prompt for approval or be refused outright under a profile that does not grant `privileged`. The one case worth knowing about ahead of time: classification looks at the *first word* of an operand, so `git commit -m "sudo fix the thing"` now classifies `privileged` and needs approval, where `git commit -m "fix the sudo thing"` still classifies as it always did. If a `run-command` you relied on starts asking for approval, check whether a commit message, comment, or similar free-text argument happens to start with `sudo`, `doas`, `pkexec`, or `su`.
  
  The interpreter table also gains `osascript`, `lua`, `Rscript`, `bun`, `tclsh`, `deno eval`, and `pwsh`/`powershell`, so a program handed to one of them now classifies the same way a program handed to `python3 -c` or `node -e` already did. `pwsh -EncodedCommand`'s base64 payload is decoded so what it carries is classified rather than merely counted as opaque.
  
  `tclsh` carries no `-c` entry: a differential fuzz run against this branch found that `tclsh -c 'exec systemctl stop nginx'` had been classifying `destructive` on the strength of a `-c` flag real `tclsh` does not have — it takes a script file or reads one from stdin, the same as every other interpreter in the table without an inline-program flag. That invocation now classifies `safe`, correctly: `tclsh` is still a recognised, unreadable interpreter, so `echo … | tclsh` (the genuine carrier, a program on stdin) still classifies `destructive`.
  
  One gap this does not close, so you know where the edge is: an interpreter's own
  value-taking option can still sit between it and its program flag —
  `bash -o pipefail -c 'shutdown -h now'`, `python3 -W ignore -c '…'` — and that payload
  reaches the unconditional denylist scan only for the canonical `sh -c '…'` spelling. Such a
  command still classifies `destructive`, so it is refused for any role that does not hold
  that class and prompts for one that does; what it does not get is the never-allowed
  treatment. This is unchanged from previous releases.
  
  Reported by @MartOcd1709.

- [#232](https://github.com/tufantunc/ssh-mcp/pull/232) [`adc0980`](https://github.com/tufantunc/ssh-mcp/commit/adc09808ff19bdec19fcd708210ce88a4491325e) Thanks [@tufantunc](https://github.com/tufantunc)! - `sort --compress-program=<path>` no longer classifies `read-only`.
  
  GNU sort runs that program for every temporary file it spills, so a reader becomes a launcher. `sort` is on the read-only allowlist, so the whole command classified `read-only` — the one class a `readOnly` profile permits — and a viewer could run an arbitrary program through `read-command` while running that same program directly was refused.
  
  It now classifies `destructive`, through `DISQUALIFYING_ARGS`, the table that already held `find`'s `-exec` family for the same reason. Ordinary sorting is unaffected: `sort -u`, `sort -k2 -n`, `sort --reverse` and a filename that merely contains the word all stay `read-only`.
  
  The first version of this fix closed the four exact spellings it was written against (`-o`, `--output` and `--compress-program`, joined and separate) and left GNU sort's own option grammar open around them. Two escapes, both closed now:
  
  - A short-option cluster is scanned left to right, and GNU sort lets any of its own *argument-less* short flags sit ahead of `-o` without consuming it — `sort -mo out in` writes `out` exactly as `sort -o out in` does. `-m` (merge) was the one argument-less flag missing from that set.
  - `getopt_long` resolves a `--` word by unambiguous-prefix matching, not exact spelling: `--o`, `--ou`, `--out`, `--outp` and `--outpu` all mean `--output`, and `--co` through `--compress-progra` all mean `--compress-program`. `--c` alone is excluded on purpose — it names both `--check` and `--compress-program`, so real `sort` refuses to run rather than guess.
  
  Every short flag and every long-option prefix is derived from `sort --help` and measured against the real binary. `sort -tofile`, `sort -t: -k2,2n`, `sort -ko`/`-So`/`-To` and `sort --c=…` are unaffected: each hands its value to a flag other than `-o`, or (for the ambiguous `--c`) never runs at all.

## 2.11.0

### Minor Changes

- [#229](https://github.com/tufantunc/ssh-mcp/pull/229) [`87817a0`](https://github.com/tufantunc/ssh-mcp/commit/87817a09bf0564ef734eaf5c45fbf0e14969a473) Thanks [@tufantunc](https://github.com/tufantunc)! - `sftp-upload`'s approval prompt and audit record now describe what it does, not only where it does it: `sftp:upload --overwrite --bytes=142 --sha256=<32 hex> /etc/crontab`.
  
  The tool has always replaced an existing file at that path unconditionally, while its sibling `sftp-upload-file` refuses unless you pass `overwrite: true` and spells `--overwrite` into its own string. `sftp-upload` named a destination and no effect, and said nothing at all about the bytes — it takes its content as an argument rather than naming a local file — so two different uploads to one path produced one string. One thing for the approver to decide, one entry for an approval grant to key on, one indistinguishable audit record.
  
  No behaviour change: the same uploads still succeed and still replace.
  
  **If you write your own `[policy].denylist`, check it.** Patterns are matched against the whole approved string, and that string changed. A rule anchored on the path still works — the path deliberately comes last — but a rule anchored on the whole string, such as `^sftp:upload /root/.*$`, silently stops matching and the refusal degrades to an approval prompt with no warning. Anchor on the path segment instead. The same applies to a Rego rule matching the full `input.resource.command`. Minor rather than patch for this reason: a denylist that refused yesterday can prompt today.
  
  Approval grants are per-process and in-memory, so an upgrade clears them regardless; there is nothing to re-approve that a restart would not have re-asked anyway.

- [#227](https://github.com/tufantunc/ssh-mcp/pull/227) [`0d56e9a`](https://github.com/tufantunc/ssh-mcp/commit/0d56e9a8da6d4b33ec1bb041f1ca77734a1935c0) Thanks [@mthamil107](https://github.com/mthamil107)! - `run-command`, `read-command`, `privileged-command` and both session types now send `AI_AGENT=ssh-mcp` to the host, so an operator can tell an agent's session from a person's. The variable appears in the session only on a host whose `sshd_config` has `AcceptEnv AI_AGENT`; everywhere else the session is unchanged.
  
  The request itself goes to every host regardless, so a host you do not control learns that an agent is driving. The new profile field `announceAgent = false` turns it off per host. Minor rather than patch because of that field: it is new configuration, and a release that adds one is not a fix.

## 2.10.0

### Minor Changes

- [#225](https://github.com/tufantunc/ssh-mcp/pull/225) [`2ab9ccf`](https://github.com/tufantunc/ssh-mcp/commit/2ab9ccf2b0facae35b0b77520be8e1c1fcb857a0) Thanks [@tufantunc](https://github.com/tufantunc)! - **Fix:** `sftp-list` and `sftp-download` are usable on a `readOnly` profile, which is what they already advertised ([#217](https://github.com/tufantunc/ssh-mcp/issues/217)).
  
  Both carry `readOnlyHint: true` and the README marks both read-only, but neither classified `read-only`, so both fell through to `safe`. A profile with `readOnly = true` refuses `safe` outright, so the one tool whose annotation targets that profile class was the one tool that profile class could not run. A `viewer` role bound to `read-only` hit the same wall. It failed safe, never open — but an operator reading the docs got a refusal the docs do not explain.
  
  Lowering a class is a widening, so it needs an argument: **this grants a `readOnly` profile nothing it did not already hold.** `cat /etc/shadow` and `ls /root` classify `read-only` today, so the authority to read any file the SSH user can read is already granted.
  
  **Minor rather than patch**, because three things now refuse input that 2.9.1 accepted.
  
  ### `sftp:` and `session:` are now a reserved command namespace
  
  `run-command` and `read-command` refuse a command whose first word begins `sftp:` or `session:`, in any quoting. The classifier cannot tell a string this server synthesises from one a caller typed, so giving `sftp:list` a read-only class also taught `read-command` to accept it — a `readOnly` viewer could send `read-command "sftp:list /tmp sudo id"` and it ran. Reserving the namespace also makes an `sftp:*` audit record provably tool-generated, where before a forged one was identical in every field.
  
  ### `sftp-upload` and `sftp-download` validate their remote path
  
  Both interpolated the caller's raw path into the string policy classifies, a human approves, and the hash-chained audit record stores; `synthetic: true` skips `sanitizeCommand`, so nothing refused a bidirectional override or a zero-width space. They now hold the streaming tools' bar: `sanitizeRemotePath` as a `preCheck`, inside the pipeline, so a refused call still leaves an audit record.
  
  Newly refused on these two tools: an empty path, a path over 4096 characters, a path that begins or ends with whitespace, and a path carrying a control, bidirectional or zero-width character. The `sftp-download` half follows from the lowering — that is what would have opened the sink to every `readOnly` profile. The `sftp-upload` half does not: it keeps its `destructive` floor, so no new profile class reaches it. It was hardened alongside for parity, not because [#217](https://github.com/tufantunc/ssh-mcp/issues/217) exposed it.
  
  ### Zero-width joiners are no longer refused
  
  `sanitizeRemotePath` swept up U+200C and U+200D with the rest of the zero-width block when it shipped in 2.9.0, which refused real filenames — ZWNJ and ZWJ are orthographically required in Persian and the Indic scripts and structural inside an emoji sequence. They are accepted now. U+200B, the BOM and the bidi controls stay refused: those are invisible *and* meaningless, which is what makes two different paths render identically.
  
  ### Under the hood
  
  The lowering is expressed as its own set rather than as two more entries in the read-only allowlist, because that allowlist is dual-purpose: `operandsAreData` reads it too, and putting the verbs there switched the interpreter-carrier scan off for them — measured, `sftp:list /tmp sh -c 'sudo id'` fell from `privileged` to `read-only`, `sh -c` being the one carrier form that carries no shell metacharacter.
  
  Still true and unchanged: a path carrying a shell metacharacter drops back to `safe`, a path carrying a command is raised by what it carries, and `sftp-upload`, `sftp-upload-file` and `sftp-download-file` remain `destructive`.
  
  That first rule leaves [#217](https://github.com/tufantunc/ssh-mcp/issues/217) unfixed for one case worth naming: a remote path containing `( ) { } ; & | < > $` or a backtick still drops to `safe`, so `sftp-list` on `/srv/backup(old)` is refused for a `readOnly` profile — and the refusal names the profile rather than the parenthesis. The guard is kept because it is what stops a path from carrying a command; the poor message is tracked as [#224](https://github.com/tufantunc/ssh-mcp/issues/224).

## 2.9.1

### Patch Changes

- [#220](https://github.com/tufantunc/ssh-mcp/pull/220) [`f233fee`](https://github.com/tufantunc/ssh-mcp/commit/f233fee886439689640947d3802510299eaa240f) Thanks [@tufantunc](https://github.com/tufantunc)! - **Fix:** an awk program that starts a process or writes a file is no longer classified `safe` ([#184](https://github.com/tufantunc/ssh-mcp/issues/184)).
  
  Split out of GHSA-qvx5-rxrj-9vfh, whose fix shipped in 2.6.0 and deliberately left awk out. Until now `awk 'BEGIN{system("sudo id")}'` ran with no approval prompt for any role holding `safe`, and `awk 'BEGIN{print "…" > "/root/.ssh/authorized_keys"}'` reached `authorized_keys` without a shell or a `system()` call at all.
  
  Five forms are closed: `system()`, a command piped out of `print`, a command piped into `getline`, output redirection, and a program that pipes its output *into* an interpreter — the awk spelling of `echo "sudo id" | sh`, which this repo already gated at the shell level. The first three are handed to the classifier and come out as *what they actually run* — `awk 'BEGIN{system("sudo id")}'` is `privileged` and its audit record names `id`, rather than being flattened to "an awk program did something". Redirection is `destructive`, except to `/dev/stdout`, `/dev/stderr` and `/dev/null`, which scripts write to routinely.
  
  Two review rounds had produced five attempts at this, each holed by the next, and both root causes were structural:
  
  - **awk's program is a positional operand, not a flag's value.** There is no `-c` to prove awk was invoked rather than named, so keying on any word that said "awk" made `readlink -f /usr/bin/awk` and `man awk` destructive. The evidence is now that awk is the segment's *command word*.
  - **The four implementations disagree about which flags consume a value.** gawk consumes for `-i` and `-W`, mawk rejects `-i`, and BWK awk — `awk` on macOS, the BSDs and Debian's `original-awk` — ignores an unknown option *without* consuming it and runs the next operand as the program. Only the three flags all four agree on are skipped; any other flag makes the program's position unknowable, and that is reported rather than guessed. `-f progfile` is unreadable for the same reason `python3 -c` is.
  
  String escapes are decoded the way awk decodes them, including `\ddd` and `\xhh`, because those change which bytes reach the shell: `system("\163udo id")` runs `sudo id`, and the raw spelling also slips past the never-allowed list, which matches on the text as sent. A command assembled from concatenated literals, or from anything that is not a single literal, is reported as unreadable rather than classified from the half that can be read.
  
  The escapes are found by reading the program under awk's own grammar rather than by pattern. That is what separates `awk 'NR>1'` from `awk '{print $1 > $2}'` — the `>` is a redirection only while an unparenthesised output statement is open, which is awk's rule and why `print (a>b)` needs its parentheses. Three of the five earlier holes were in a regex approximating that, and a fourth was the quadratic backtracking the approximation needed: 192KB of `print` tokens cost 8.7s inside the policy gate. The reader is a single pass with no backtracking, and the same seed is now a test.
  
  One shared fix came with it: the shell tokenizer dropped a quoted empty word, so `awk -F '' 'program'` arrived one argument short. Any reader that works by position — this one does — then consumes the program as the flag's value. A quoted empty word is now preserved.
  
  Ordinary awk is unaffected: `awk '{print $1}'`, `awk -F: '{print $1}'`, `awk 'NR>1'`, `awk '$1 == "root"'`, `df -h | awk '{print $5}'` and the rest of the set that broke the earlier attempts all stay `safe`.

## 2.9.0

### Minor Changes

- [#218](https://github.com/tufantunc/ssh-mcp/pull/218) [`95306f6`](https://github.com/tufantunc/ssh-mcp/commit/95306f6c075b24f3e102e29f73c335d8abd05e2a) Thanks [@tufantunc](https://github.com/tufantunc)! - **Feature:** three streaming SFTP tools — `sftp-list`, `sftp-upload-file` and `sftp-download-file` ([#185](https://github.com/tufantunc/ssh-mcp/issues/185)).
  
  `sftp-upload`/`sftp-download` carry file contents as a tool argument and a tool response, which is right for a config snippet and wrong for anything binary or large. The two new transfer tools stream between the remote host and local disk instead: the response is a byte count and two paths, and the contents never enter model context. `sftp-list` returns a bounded directory listing.
  
  The two **transfer** tools are off until `defaults.transferRoot` names a directory, and refuse with an explanation until then — there is no spelling that means "anywhere". That directory is the whole of their local reach, and it is verified on every call rather than at startup: `0700`, owned by this account, no group- or world-writable parent, and not overlapping the installation, the config directory, the audit log directory or `~/.ssh`. Caller paths are confined to it, symlinks are refused rather than followed, and a download is staged as a sibling `.part` and published atomically. On Windows the root cannot yet be verified private, so those two refuse there. `sftp-list` has no local side and needs none of this — it works wherever the other SFTP tools do.
  
  Two new settings come with them, in `[defaults]` and per profile: `transferMaxBytes` (default 256 MiB) and `transferTimeoutMs` (default 5 minutes). The timeout is an **idle** budget, re-armed on progress, not a total one — so a slow transfer of a large file survives it while a stalled channel still fails within one window, and the byte cap does not have to be divided by it ([#206](https://github.com/tufantunc/ssh-mcp/issues/206)). Both are separate from `commandTimeoutMs`, so buying a transfer window no longer buys a hang budget for every shell command on the same profile.
  
  Nothing on local disk happens before the call is authorized ([#207](https://github.com/tufantunc/ssh-mcp/issues/207)). The string policy classifies is built from the caller's own spelling of both paths, validated without touching a filesystem; the staged file, the existence check and the errors that quote the operator's configuration all live after the approval. It also names the arguments that change what the call does — `--overwrite` and `--mode` — so a human approving one sees them and an approval grant cannot be replayed with different ones. What the path resolved to is appended to the audit record afterwards, and the pipeline enforces that such an append can only elaborate what was approved, never replace it.
  
  **Fix:** an upload that replaces an existing remote file no longer carries that file's setuid, setgid or sticky bit onto the new contents. `uploadFile` re-applied the destination's whole mode, so `overwrite: true` with no explicit `mode` — the one argument a caller can omit — turned "may replace this file" into "may run code as its owner". Only the permission bits are inherited now. The path was unreachable before this release, because nothing called `uploadFile`.

## 2.8.3

### Patch Changes

- [#215](https://github.com/tufantunc/ssh-mcp/pull/215) [`13fde96`](https://github.com/tufantunc/ssh-mcp/commit/13fde96aaa33d45cc3c578fa2e93b742d3f4e157) Thanks [@tufantunc](https://github.com/tufantunc)! - **Test:** the text of every tool description is now asserted against what a client actually receives, so a reword cannot ship unnoticed.
  
  A description is what the model reads when deciding whether and how to call a tool, and `run-command` and `privileged-command` execute on a remote host — their wording is part of the approval surface rather than documentation about it. MCP clients ask a user to approve a server once and never re-check, so a reword changes how a remote shell gets driven for someone who approved months ago.
  
  The tool *count* was already pinned in two places. The text was pinned nowhere that runs: the one test for it drives a tool named `exec`, the v1 name, and lives under `test/legacy/`, which vitest excludes.
  
  No behaviour change.

- [#215](https://github.com/tufantunc/ssh-mcp/pull/215) [`13fde96`](https://github.com/tufantunc/ssh-mcp/commit/13fde96aaa33d45cc3c578fa2e93b742d3f4e157) Thanks [@tufantunc](https://github.com/tufantunc)! - **Fix:** a profile whose handshake was cut short can reconnect, instead of failing every later call until the server is restarted ([#197](https://github.com/tufantunc/ssh-mcp/issues/197)).
  
  If a connection dropped mid-handshake — an `sshd` restarting under a running command is the usual way — the failed attempt stayed cached. `ensureConnected()` returned that same rejected promise to every later call on the profile, so every tool call failed instantly with a stale message, including read-only ones, and the profile stayed broken even after the server came back. Restarting the MCP server was the only way out.
  
  The cause was a conflation: clearing the cached attempt was gated on the connection still owning the current client, and the disconnect handler clears that client first. Ownership of the cached attempt is now tracked on its own, so a failed handshake leaves nothing behind and the next call tries again.

- [#215](https://github.com/tufantunc/ssh-mcp/pull/215) [`13fde96`](https://github.com/tufantunc/ssh-mcp/commit/13fde96aaa33d45cc3c578fa2e93b742d3f4e157) Thanks [@tufantunc](https://github.com/tufantunc)! - **Fix:** a `command` containing a line break is now refused instead of being silently joined into one line ([#198](https://github.com/tufantunc/ssh-mcp/issues/198)).
  
  The constraint itself does not change — a newline inside `command` would let a second command ride along past a classifier that only parsed the first — but the enforcement does. Replacing the break with a space returned no error and ran something the caller never asked for: two lines joined, so `ls\necho x` ran `ls echo x`; or a `#` comment in a `python3 -c` body pulled onto the same line, commenting out the rest. Sometimes that raises. Sometimes it runs and quietly does half the work.
  
  An embedded null byte is likewise named rather than turned into a space — and a command that was *only* a null byte used to be reported as empty, which was a lie about what was sent.
  
  Leading and trailing breaks are still trimmed, so a client that appends a newline keeps working; only a break between two pieces of a command is refused. The error names `sftp-upload` as the way to run a multi-line script, and `read-command`, `run-command` and `privileged-command` now say so in their descriptions.

## 2.8.2

### Patch Changes

- [#213](https://github.com/tufantunc/ssh-mcp/pull/213) [`7b1c6cb`](https://github.com/tufantunc/ssh-mcp/commit/7b1c6cb3a05f5b92b759ab782f3a3029f7690cef) Thanks [@tufantunc](https://github.com/tufantunc)! - **Fix:** `sftp-download` can no longer hang forever on a server that accepts its size probe and never answers.
  
  Before downloading, the tool asks the server how big the file is, so it can refuse an oversized one without transferring it. That probe was an unbounded promise with no reject path and no timeout: a server that accepted `SSH_FXP_STAT` and never replied left the tool call suspended for the life of the connection — no error, no progress, and nothing for the caller to act on. It is the same shape as the `exec` hang reported in [#197](https://github.com/tufantunc/ssh-mcp/issues/197), on the SFTP side.
  
  The probe is now bounded by the profile's command timeout, which is what every other step of a tool call already answers to. A probe that expires is treated exactly as an unavailable one always was: the size is unknown, and the byte cap is enforced on the stream as it flows.

- [#212](https://github.com/tufantunc/ssh-mcp/pull/212) [`f14ec6e`](https://github.com/tufantunc/ssh-mcp/commit/f14ec6e01d0e84eb359073fc63b2622a6c1ae460) Thanks [@tufantunc](https://github.com/tufantunc)! - **Policy:** `sftp:upload-file` and `sftp:download-file` now carry a `destructive` floor.
  
  Each writes a file — the first on the remote host, the second inside the operator's transfer root — but from the verb alone both classified `safe`, which is the class an `operator` binding already allows. The floor is added ahead of the tools that emit these verbs, so the authorization decision is reviewable on its own rather than arriving inside a larger change.
  
  `sftp:list` deliberately keeps `safe`, for the same reason `sftp:download` does: a `read-only` entry would be a lowering, and lowering a class is a widening. It would also be inert, since the synthetic class can only raise.

- [#213](https://github.com/tufantunc/ssh-mcp/pull/213) [`7b1c6cb`](https://github.com/tufantunc/ssh-mcp/commit/7b1c6cb3a05f5b92b759ab782f3a3029f7690cef) Thanks [@tufantunc](https://github.com/tufantunc)! - **Security:** require `smol-toml` 1.7.1 or newer, which fixes a denial of service via malformed TOML documents ([GHSA-7w5x-hrqm-74c2](https://github.com/advisories/GHSA-7w5x-hrqm-74c2), high).
  
  `smol-toml` is what parses `config.toml`, so the parser sits directly in front of operator-supplied input. The declared range was `^1.7.0`, which still permits the affected version: a fresh install resolves to a fixed one, but anything holding an existing lockfile entry at 1.7.0 would keep it. Raising the floor is the only part of that we control.
  
  The transitive `hono` bump that landed alongside it (moderate, reachable only through the HTTP transport, which pulls it via `@hono/node-server` inside the MCP SDK) is a lockfile update: the range belongs to the SDK, not to this package.

- [#208](https://github.com/tufantunc/ssh-mcp/pull/208) [`5b96290`](https://github.com/tufantunc/ssh-mcp/commit/5b962901b999354cce2af16c2ad7742d4b6d9e8f) Thanks [@tufantunc](https://github.com/tufantunc)! - **Fix (Windows):** a directory whose name begins with `..` is no longer mistaken for an escape when deciding whether a config file sits inside the user profile.
  
  `isTightenable` compared paths with `!rel.startsWith('..')`, which rejects a legitimately named child such as `..cache` as if it were `../cache`. The remediation printed for a config-ACL problem in such a directory was therefore the wrong one. Containment now goes through a single shared helper that tests the `..` path segment instead of the string prefix.
  
  No other behaviour changes: the local-path gate added alongside it is not yet wired to any tool.

## 2.8.1

### Patch Changes

- [#199](https://github.com/tufantunc/ssh-mcp/pull/199) [`fc8a7d0`](https://github.com/tufantunc/ssh-mcp/commit/fc8a7d0faf0b9fe7074eb212c9883b2bf54607dc) Thanks [@i3laze](https://github.com/i3laze)! - **Fix:** `sftp-upload` reports the number of bytes it wrote, not the string's UTF-16 length.
  
  `content` is a JS string, so `content.length` counts UTF-16 code units. Every character that
  takes more than one byte in UTF-8 was counted once instead of two or three, so the reported
  size was systematically low for any non-ASCII upload — measured as `Uploaded 26501 bytes` for
  a file that is 34138 bytes on disk, 22% under.
  
  The transfer itself was never affected. `SftpClient.upload` writes `Buffer.from(content)`,
  which is utf8, and the md5 of the uploaded file matched the source byte for byte. Only the
  number in the reply was wrong.
  
  That number is the only confirmation a caller gets that an upload succeeded, so a systematic
  mismatch means checking a transfer takes a second `md5sum` round-trip — the report is least
  trustworthy exactly where it is relied on. `Buffer.byteLength(content, 'utf8')` is by
  definition the length of the buffer `Buffer.from(content)` produces, so the count now
  describes what reached the remote side.

## 2.8.0

### Minor Changes

- [#200](https://github.com/tufantunc/ssh-mcp/pull/200) [`c4d0e72`](https://github.com/tufantunc/ssh-mcp/commit/c4d0e725b56a995a3e32bbe18b674965b557ba3e) Thanks [@tufantunc](https://github.com/tufantunc)! - Make `--hostKeyMode=strict` work, and make `trustedHostKey` able to satisfy it.
  
  `minor` rather than `patch` because a config that started yesterday can refuse to
  start today — see **Behaviour changes** — and because one combination that
  previously refused now connects.
  
  `strict` refused every host on every connection, and had since the mode was
  introduced. The store it consults is an in-memory `Map` shared by every profile,
  and the only write to it is the trust-on-first-use accept at the bottom of
  `verifyHostKey` — below the strict branch, so strict never reached it. Measured on
  2.7.0: two consecutive calls both threw `HOST_KEY_UNKNOWN` with the store still at
  zero entries, while `tofu` populated it on the first call. Since the mode is fixed
  at startup, no earlier `tofu` connection could seed it either.
  
  A pin did not rescue it. `trustedHostKey` was a reject-only gate in
  `connection.ts`: it could refuse a wrong key, but a *matching* pin fell through to
  `verifyHostKey` and was refused anyway for the empty store. So `strict` plus a
  correct pin — the combination that reads like the secure configuration — connected
  to nothing, and the refusal's own advice, "pin the key with trustedHostKey", was
  the advice that did not work.
  
  The pin is now answered in `verifyHostKey` ahead of every other branch, and it
  never *reads* the store. That is the point rather than an omission:
  `knownHostsStore` is one `Map` for all profiles, so consulting it for a pinned host
  means two profiles pinning different keys for the same `host:port` collide with a
  false `HOST_KEY_MISMATCH` — once the host presents each of them its own key, which
  is the only way that state arises.
  
  It does still *write*, under `tofu`, and only into an empty slot. Both halves of
  that were found by measurement rather than reasoning, in two passes.
  
  Dropping the write entirely was a draft of this fix and it cost a real refusal: on
  2.7.0 a matching pin fell through into the trust-on-first-use accept, so a pinned
  profile seeded the shared store and an unpinned profile on the same `host:port` was
  compared against a pin-verified fingerprint. Without the write that profile
  trust-on-first-uses whatever it is served, and the store then holds the attacker's
  key — so the next connection served the genuine one is refused, with the diagnostic
  naming the real server as the impostor.
  
  Restoring it as an unconditional `set` then broke a different profile. 2.7.0's write
  lived in the else-branch of `if (stored)`, so it only ever filled; overwriting made
  the entry order-dependent, and with two profiles pinning different keys for one
  `host:port` whichever connected last decided what an *unpinned* profile was compared
  against — giving that profile a false `HOST_KEY_MISMATCH` for a key the other pin had
  authorised. Only a three-connection sequence shows it; the single-call matrix does
  not. It is `!knownHosts.has(key)` now, matching what it replaced.
  
  Not written under `strict` at all, because there the store is the only thing that can
  admit an *unpinned* profile and seeding it would mean pinning one profile silently
  admitted every other; nor under `insecure`, where 2.7.0 returned before reaching the
  write.
  
  The net effect is worth stating plainly, because it is simpler than the reasoning
  behind it: **nothing an unpinned profile experiences differs from 2.7.0.** Every
  behaviour change below is about a profile that carries a pin.
  
  `strict` therefore means "every host must be pinned". That is the honest
  description of what it can do while the store lives only for the process, and it is
  still worth setting: it turns a missing pin into a refusal instead of a first-use
  accept.
  
  ### Behaviour changes
  
  - **A key that contradicts a pin now raises `HOST_KEY_PIN_MISMATCH`.** It was
    already refused — the old gate returned `false` — but ssh2 turned that into a
    generic handshake failure that named nothing. The refusal now names the pin as
    what decided, prints both fingerprints, and deliberately offers no mode as a way
    out, because none overrides a pin. The check still runs before the mode is
    consulted, so `insecure` does not bypass it; that ordering is preserved from the
    old gate rather than newly chosen, and losing it would have been a regression
    dressed as a cleanup.
  - **A matching pin now wins over a store entry for the same `host:port`.**
    Previously it threw `HOST_KEY_MISMATCH`. It needs the entry to be stale relative
    to the key the host presents now — an earlier `tofu` connection learned a key the
    host has since rotated away from, or learned one from an interceptor. (Two
    profiles merely pinning different keys does not reach it: whichever pin disagrees
    with the served key is stopped before the store is consulted.) This is a widening
    — a case that refused now connects — and it is intended: an explicit pin is
    operator configuration, a store entry is unauthenticated first-use memory. If you
    were relying on the old refusal, you were relying on a store entry that no longer
    matches the host.
  
  - **A blank `trustedHostKey` is now a startup error.** `z.string().optional()`
    accepted `trustedHostKey = ""`, and the gate that read it tested truthiness — so
    the line was inert and the operator who wrote it believed the profile was
    pinned. That is the worst outcome this field has, and it is now refused at load
    time with `trustedHostKey cannot be empty`. Surrounding whitespace is trimmed
    rather than refused, for the mirror-image reason: the comparison against the
    presented fingerprint is exact, so a trailing newline from a heredoc refused
    every key with nothing in the message pointing at the stray character. A config
    carrying a blank pin previously started and now does not.
  
    This one exists because the first draft of this change used `!== undefined`
    where the old gate used truthiness, which would have turned `trustedHostKey = ""`
    from inert into "refuse every host on every connection". Measured both ways.
    The runtime predicate is truthiness again, and the schema is the primary guard.
  
  Unchanged: `strict` without a pin still refuses with `HOST_KEY_UNKNOWN`; `tofu`
  without a pin learns and compares exactly as before; `insecure` without a pin still
  accepts anything; a key contradicting a pin is still refused in every mode; and the
  store still does not persist across a restart, which
  [SECURITY.md](./SECURITY.md#host-key-trust-does-not-survive-a-restart) covers.
  
  Note what `--insecureHostKey` does *not* do: it has never lifted a pin, and now
  that the pin is a documented guarantee rather than an accident, that is worth
  stating. A profile with `trustedHostKey` set verifies its host under every mode.

## 2.7.0

### Minor Changes

- [#189](https://github.com/tufantunc/ssh-mcp/pull/189) [`d525eed`](https://github.com/tufantunc/ssh-mcp/commit/d525eedc2c29ca53a30f06767ede18e6bca3da69) Thanks [@tufantunc](https://github.com/tufantunc)! - The remaining findings from the source review behind GHSA-qvx5-rxrj-9vfh, none of them
  exploitable on their own.
  
  **The fork-bomb rule tolerates the spacing bash tolerates.** The pattern allowed whitespace
  around the braces but not at the five positions bash also allows it — before the parentheses,
  inside them, either side of the pipe, and before the ampersand — so `: () { : | : & } ; :`
  ran and classified `safe` while `:(){ :|:& };:` was refused.
  
  Three spellings still escape, named here rather than implied away: the same bomb under
  another name (`f(){ f|f& };f`), a body separating the two calls with `&` or `;` instead of
  `|` (`:(){ :&:& };:`), and a comment between the tokens. The first needs a backreference
  over an unbounded body and this file has already shipped one ReDoS; the others would widen
  a list no role, tier or approval mode can override. The impact is a denial of service
  against the target host rather than against this server, which is why neither trade is
  worth making — but this is a narrower hole, not a closed door.
  
  **`--opaFailClosed`.** When `--opaUrl` is set and the sidecar is unreachable, evaluation
  falls back to the local decision and logs one warning per minute. That stays the default —
  OPA is an additional deny layer, and an outage that stopped all work would be a worse
  failure than one that narrows the policy. But an operator who deployed OPA *as* the
  authorization gate loses it during an outage, with the only signal on a stderr stream MCP
  clients usually discard. The new flag makes the gate being down mean no. The refusal
  carries `ruleId: "opa-unavailable"` rather than `"opa"`, so an audit record says the gate
  was down instead of implying a policy refused the command.
  
  A 200 that carries no boolean `result` counts as unavailable, in both modes. That is what
  OPA answers for an undefined document, so a misnamed package or an unactivated bundle is
  the ordinary way an OPA gate is down while the process is still listening — and reading it
  as consent meant the flag missed exactly the case operators buy it for. The default mode
  warns there too now, where a permanently broken bundle used to log nothing at all. The
  request is bounded, where a sidecar that accepts the connection and never answers used to
  hold every tool call for undici's five-minute timeout. Ten seconds by default, and
  `--opaTimeoutMs` moves it — the budget is also the price of turning an explicit OPA *deny*
  into an allow, because a timeout falls back to the local decision, so too low is its own
  bypass and too high brings the hang back. `--opaUrl` written with a
  space, and `--opaFailClosed` given without a URL, are refused at startup rather than
  silently dropping the flag — and so is a `--opaUrl` value `fetch` cannot use, which is the
  same hole one flag-value away: `--opaUrl=localhost:8181` without a scheme printed
  `OPA sidecar enabled` and was never consulted. And the refusal text is a fixed string — it carried the sidecar
  URL, and any credential embedded in it, out to the MCP client.
  
  **Interactive sessions are outside name-based classification, and that is now written
  down.** `run-command` classifies each input on its own, but an interactive session keeps
  the remote shell's state, so `alias ls='sudo id'` classifies `safe` and the following `ls`
  classifies `read-only` and runs it. The same holds for a shell function and for a prepended
  `PATH` entry. The classifier already refuses a command word containing `$` — `S=sudo` then
  `$S id` — but an alias is an ordinary name and nothing about it looks wrong.
  
  No fix is offered for that last one, because classifying harder cannot reach it: the state
  is in the remote shell, not in this server. What changed instead is its reachability —
  opening an interactive session became `destructive` in 2.6.0, so under the default rules
  `operator` cannot open one on `prod` at all where before it was `safe`. SECURITY.md now says
  so, and says that `ask-all` is the control that covers the second call as well as the first.

- [#188](https://github.com/tufantunc/ssh-mcp/pull/188) [`a7625c8`](https://github.com/tufantunc/ssh-mcp/commit/a7625c8236894fdab00893fa957824fcc7da5cc0) Thanks [@tufantunc](https://github.com/tufantunc)! - **Security:** throttle failed bearer authentication on the HTTP transport ([#187](https://github.com/tufantunc/ssh-mcp/issues/187)).
  
  `--rateLimit` never saw a wrong token. The auth check answers before the limiter is
  reached, so a failed attempt consumed nothing — measured as twelve 401s and zero 429s
  against `--rateLimit=3`, with the bucket still full afterwards. A bearer token is the only
  thing in front of a tool that runs commands over SSH, and guessing it ran at network speed
  with no backoff.
  
  `--authFailureLimit` (default 10 per client per minute, 0 disables) is a separate budget,
  spent only on a 401. A correct token never consumes from it, so a working client never
  throttles itself, which is why the default is on. Moving the request limiter above the auth
  check instead would have closed this and opened something worse: that bucket is global, so
  unauthenticated traffic could then starve every legitimate client.
  
  Two things worth knowing before upgrading:
  
  - **Once an address has spent its budget, every request from it waits — including one with
    the right token.** That is deliberate. Gating only the 401 path would still evaluate the
    guess and still serve a correct token, so the status code would tell an attacker which
    token was right and the limit would slow nothing down. A client with a correct token in
    its config never spends any of the budget, so it never throttles *itself* — but it does
    wait if it shares a source address with something that is failing. Behind a reverse
    proxy that is every client at once, so **set `--trustProxy` when the proxy is yours**;
    without it the server keys on the proxy's address and one failing client can lock out the
    rest. The server says so on stderr the first time it sees `X-Forwarded-For` without
    `--trustProxy`.
  - **Clients are told apart by socket address.** `--trustProxy` reads `X-Forwarded-For`
    instead, and is off by default because a client that can set that header could otherwise
    pick its own budget. When it is on, the **rightmost** entry is used — a proxy appends the
    address it saw, so everything left of the last entry came from the client. Reading the
    leftmost would be worse than having no limit: a client could mint a fresh budget per
    request, or name a victim's address and spend theirs. This assumes one trusted proxy hop.
  - **The budget is tracked for at most 1024 addresses**, and a fresh address evicts the
    emptiest tracked one rather than the oldest, so cycling addresses cannot refund a spent
    budget. While all 1024 are spent — which needs 1024 addresses that have each burned a
    full budget — an arriving client has one attempt rather than the full ten. That is the
    price of not refunding, and it is the one place this control is worse than no control.
  - **`X-Forwarded-For` is read only when the peer is the proxy.** Bare `--trustProxy` means
    a loopback peer, which is the deployment the README describes; `--trustedProxies` names
    one elsewhere. Trusting whoever connected would have left the header forgeable by anyone
    reaching the listener directly, which is the hole the rightmost-entry rule was meant to
    close.
  - **A malformed `--authFailureLimit` is now refused at startup** rather than silently
    disabling the check. Only `0` turns it off.
  
  The request limiter itself is unchanged, and is still one global bucket rather than one per
  client — a separate question, tracked in [#187](https://github.com/tufantunc/ssh-mcp/issues/187).

## 2.6.0

### Minor Changes

- [#183](https://github.com/tufantunc/ssh-mcp/pull/183) [`6f899a3`](https://github.com/tufantunc/ssh-mcp/commit/6f899a3e4d2f12fe309d473a936e202bf68010ee) Thanks [@tufantunc](https://github.com/tufantunc)! - **Security:** classify the command a shell would actually run ([GHSA-qvx5-rxrj-9vfh](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-qvx5-rxrj-9vfh), CVSS 9.9). Affects 2.0.0 through 2.5.1.

  `minor` rather than `patch` for the reason 2.3.0 and 2.5.0 used it: the version reflects what
  upgrading can do to you, not how large the change is. Two shipped tools stop working for two
  role/tier pairs — see **Behaviour changes** below.

  Quoting is removed by the transport before the command runs, but the classifier's regexes
  were written against the text as sent. `rm -rf "/etc"` therefore matched nothing, came back
  `safe`, and ran without approval on a `prod` profile where `safe` is granted to `operator`.
  `"rm" -rf /etc` and `s"u"do id` are the same bug spelled two more ways. This is the fourth
  advisory in this area, and the previous three each taught the classifier one more carrier;
  the shape of the mistake was reading the string instead of the tokens.

  One tokeniser now resolves quoting and splits on `;`, `&`, `|` and newline outside quotes,
  and the seven consumers that used to split on whitespace read it. Regex rules are tried
  against both the written and the tokenised form, because neither is a superset of the other —
  the tokenised form loses the separators the fork bomb's `:|:&` needs, the written form loses
  the quote removal. The word-based rules deliberately keep the written form only: handing them
  the tokenised one turns a separator that was safely inside a quoted argument into a real one,
  which put `grep -E "warn|reboot" syslog` on the never-allowed list.

  Three narrower holes travelled with it:

  - A command's class was decided from its outer command alone, and the scan for carried
    commands _replaced_ it rather than raising it. `sudo sh -c 'rm -rf /etc'` reported the
    inner `destructive` and lost the outer `privileged`. The class is now the maximum over the
    command and everything it carries.
  - `sftp:upload` and `session:open` are built by this server rather than typed by a user, and
    no rule named them, so both fell through to `safe`. Writing an arbitrary file to the target
    is the same authority as `rm` spelled through a different tool, and it reaches
    `~/.ssh/authorized_keys` without touching a shell. Both are `destructive` now.
  - An interpreter laundered the class of what it was handed. `python3 -c`, `perl -e`,
    `node -e`, `node -p`, `php -r` and `echo … | bash` all reached root classified `safe`, and
    `runuser` and `setpriv` were missing from the elevation prefixes. Where the program is
    shell it is classified as shell; where it is not, this server cannot read what will run and
    says so with `destructive`. The carrier is found wherever it sits, so
    `xargs -I {} sh -c 'sudo id'` and `flock /tmp/l sh -c 'sudo id'` are read too, and a
    program-bearing flag must be present, which keeps `python3 manage.py migrate` and
    `cat /usr/bin/python3` where they were.

    **`awk` is deliberately not covered.** Its program is a positional operand rather than a
    flag's value, so nothing distinguishes running awk from naming it, and its four
    implementations disagree about which flags consume a value — BWK awk, which is `awk` on
    macOS and the BSDs, ignores an unknown option without consuming it. Two review rounds
    found five separate holes in modelling that. `awk` keeps the class it has on 2.5.1 and is
    tracked separately, so `awk 'BEGIN{system("...")}'` is still `safe` after this release.

  `find -exec` was already `destructive` before this release and stays gated; reading the
  carrier is what raises `find / -name x -exec sudo id +` to `privileged`.

  ## Behaviour changes

  **`sftp-upload` and interactive `open-session` become `destructive`.** Measured against the
  default rules, that changes the decision for these:

  | role / tier                                            | before         | after           |
  | ------------------------------------------------------ | -------------- | --------------- |
  | `operator` / `prod`                                    | allow          | **deny**        |
  | `viewer` / `dev`                                       | allow          | **deny**        |
  | `operator` / `staging`, `operator` / `dev`             | allow          | approval prompt |
  | `admin` / `prod`, `admin` / `staging`, `admin` / `dev` | allow          | approval prompt |
  | `viewer` / `prod`, `viewer` / `staging`                | already denied | already denied  |

  The two `deny` rows are the reason for the `minor`: those roles hold `['read-only','safe']`
  on that tier, so there is no prompt to click through. Grant `destructive` on the tier to
  restore them. `viewer` never held `safe` on `prod` or `staging`, so nothing moves there.

  `sftp:download` and `session:close` deliberately keep the class they have today. Both would
  move _down_ from `safe`, and a security release is the wrong place for a widening.

  **Newly gated interpreter forms.** Beyond the six named above, `ruby -e`, `python -c`,
  `python2 -c`, `perl -E`, `node --eval` and `node --print` are gated for the same reason, and
  so are the flag-cluster spellings of all of them — `bash -xc`, `python3 -Ic`, `perl -wE` run
  exactly what `bash -cx` runs. A program arriving on standard input is gated however the
  interpreter is told to read it (`| bash`, `| bash -s`, `| bash -s -- arg`,
  `| bash /dev/stdin`), while a pipe carrying data to a named script (`cat data | bash
process.sh`) is not.

  Measured against 90 ordinary read and maintenance commands — quoted arguments that are not
  commands, commands that merely name an interpreter (`which python3`, `ls -l /usr/bin/node`,
  `ps aux | grep python3`, `man awk`), awk one-liners, download-then-run-a-script pairs, and
  scripts run by name — **two changed class**:

  - `sed -n perl -e p file` moves `safe` → `destructive`. `-e` is both sed's expression flag
    and perl's program flag, and nothing here can know an arbitrary tool's grammar. An
    allowlisted command's operands are exempt, which covers `grep -e perl -e python`; `sed` is
    not allowlisted, and this spelling is not one anyone writes.
  - `toString arg` moves from a `TypeError` inside the policy gate to `safe`. The lookup tables
    were plain objects indexed by the command word, so a command named after an
    `Object.prototype` member resolved to a function. That is a fix, not a regression.

  Of 25 attack forms, 16 moved from ungated to gated and 5 were already gated. The remaining
  four are all awk, which this release deliberately does not cover — see the interpreter
  bullet above.

### Patch Changes

- [#181](https://github.com/tufantunc/ssh-mcp/pull/181) [`b1ce0f7`](https://github.com/tufantunc/ssh-mcp/commit/b1ce0f7619ad86a3b4b90c93d117e4eab8438f2f) Thanks [@tufantunc](https://github.com/tufantunc)! - Correct three places where the documentation promised more than the code delivers, and two tool descriptions with it.

  From an unsolicited source review by [Can Yildirim](https://github.com/canyildirim) against v2.5.0. Each was reproduced against the shipped build before being written up here; nothing in this release changes behaviour.

  **Host key trust does not survive a restart.** `SECURITY.md` listed "TOFU host key verification by default" as the mitigation for MITM. The store behind it is a `Map` created per `ConnectionRegistry` — nothing reads or writes it to disk and nothing consults `~/.ssh/known_hosts` — so "verify after" means verify within one process. For a stdio server that starts and exits with its client, a fresh accept happens every session, and an attacker positioned to intercept has to win once per start rather than once ever. A new section says so, and names the one setting that does outlive a restart: `trustedHostKey` on the profile. It also records that `--hostKeyMode=strict` is currently unusable — the only write to the store sits below the strict throw, so the store never fills and every host is refused, with or without a pin.

  **`ask-destructive` gates less than the name suggests.** Outside the never-allowed list, the `destructive` class comes from one `rm -rf /path` pattern, a `find` carrying a write/exec flag, and an unresolvable command word; elevation classifies `privileged`, which the mode also gates. `SECURITY.md` disclosed this for `kill`, which read as a single carve-out rather than the general rule. It is now stated as the rule, with the measured list: `rm -f /etc/passwd`, `rm -r -f /`, `rm --recursive --force /`, `mv`, `truncate`, `shred`, `systemctl stop`, `sftp-upload` and a reverse shell all classify `safe` and raise no prompt in this mode. `ask-all` is named as the mode that gates writes.

  **Two tool descriptions overstated the approval gate.** `privileged-command` said approval is "ALWAYS" required; `approvalPolicy = "auto"` removes it. `run-command` had the same defect in the same sentence. Both now say the command goes through the approval gate and that `approvalPolicy` decides whether that is a prompt, an allow, or a refusal — which is true of all four modes, where naming `auto` alone was not: `ask-all` prompts for every class, and `deny` refuses instead of prompting.

  That last change moves two `--dumpToolHashes` values: `run-command` 69b38cb4f45d7bc8 to 87a68e83fe483d53, and `privileged-command` e71bf56a334cf488 to dda5722295cb704b. The other nine are unchanged. An operator pinning tool-description hashes will see those two move, and that is expected here rather than a sign of tampering, as it was for `close-session` in 2.3.3.

## 2.5.1

### Patch Changes

- [#176](https://github.com/tufantunc/ssh-mcp/pull/176) [`d512166`](https://github.com/tufantunc/ssh-mcp/commit/d51216651144b011c9f05fa6a568789baecd1456) Thanks [@tufantunc](https://github.com/tufantunc)! - Update OpenTelemetry to 0.221, and cover the path that made the bump worth checking.

  `@opentelemetry/sdk-node` and `@opentelemetry/exporter-trace-otlp-http` go from `^0.220.0` to `^0.221.0`. **`@opentelemetry/resources` follows to 2.10.0** — it is a direct dependency under an unpinned `^2.9.0`, and `resourceFromAttributes` comes from it, so it is on the path this change is about. `@opentelemetry/core`, `context-async-hooks`, `sdk-trace-base` and `api-logs` move to 2.10.0/0.221.0 alongside. The lockfile churn is larger than the version numbers suggest because 0.221 restructured its own dependency declarations; no package name is new, every entry still resolves to `registry.npmjs.org` with a `sha512` integrity, and `npm audit --omit=dev` reports nothing.

  `patch` because nothing a consumer can observe changes. Tracing is off unless `--otelEndpoint` is set, and the package exposes no importable surface at all — `package.json` declares `bin` and `files` with no `main`, `exports` or `types` — so no OpenTelemetry type can reach a dependent.

  **What made this worth checking.** `initTracing` loads all four packages with dynamic `import()` and wraps the body in a `try/catch` that only calls `console.error`. A renamed export is therefore invisible to `tsc`, and the failure is not a crash: tracing goes off, the server keeps serving, and CI stays green.

  That path is now covered rather than described. A unit test calls `initTracing` against a discard port — no collector and no timers are needed, since `sdk.start()` does not connect — and asserts it reaches the success log, that a missing package still resolves through the catch without rejecting, and that it initialises once. Renaming `NodeSDK` in the source fails it. The existing strict-resolution probe in `test/e2e/packaging.e2e.test.ts` already guarded named exports for `resources` and `semantic-conventions`; it now guards `NodeSDK` and `OTLPTraceExporter` too, which were the two packages this bump actually moved.

  Behaviour is unchanged where tracing is on. The decoded OTLP body is structurally identical across the two versions — same resource attribute keys, scope name, span fields and attribute value types — and the only difference on the wire is the exporter's own `User-Agent` version string. `NodeSDK` loads no default instrumentation on either version, so nothing new is collected or sent.

- [#174](https://github.com/tufantunc/ssh-mcp/pull/174) [`70a708b`](https://github.com/tufantunc/ssh-mcp/commit/70a708bce860339ce2eadccc1031f185c8cffc35) Thanks [@tufantunc](https://github.com/tufantunc)! - Index `roleBindings` on a null-prototype object ([#172](https://github.com/tufantunc/ssh-mcp/issues/172)).

  A role name is a free string, and `mergePolicyRules` assigns `roleBindings[role]`. On a plain object that assignment is not always a key: for `__proto__` it invokes the prototype setter instead. Measured, the effect was not global — `Object.prototype` stayed clean — but the object's own prototype became the operator's tier map, after which `roleBindings.prod` resolved through the chain as though `prod` were a role.

  Not reachable: the config schema rejects `__proto__`, `constructor` and `prototype` as role or tier names before the engine sees a config, and the policy engine's own coherence check refuses a role no profile uses. What makes it worth closing anyway is that the first of those guards is the one zod 4 silently disabled, rebuilt in 2.5.0 — the authorization engine should not depend on a check that has already regressed once.

  `DEFAULT_RULES.roleBindings` gets the same treatment, because `mergePolicyRules` returns it unchanged when there is no `[policy]` section, which is the commonest path. That also removes a second case needing no config at all: on a plain object `roleBindings['toString']` returned a function, so a profile whose role was named after an `Object.prototype` member found a truthy binding. It failed closed — the coherence check still refused it and evaluation floored at read-only — but by a different route than an unknown role, for no reason a reader could see.

  No behaviour change for any valid configuration. Reported by [@allenwu-blip](https://github.com/allenwu-blip) using [mcpaudit](https://github.com/allenwu-blip/mcpaudit).

## 2.5.0

### Minor Changes

- [#170](https://github.com/tufantunc/ssh-mcp/pull/170) [`b7dc15d`](https://github.com/tufantunc/ssh-mcp/commit/b7dc15d522a4c1951b3d76acf425007806964c10) Thanks [@tufantunc](https://github.com/tufantunc)! - Upgrade zod to 4.x.

  `minor` rather than `patch` for the reason 2.3.0 used it: the version reflects what upgrading can do to you, not how large the change is. Nothing that started on 2.4.2 refuses to start here and no config that loaded then fails now — but `tools/list` changes on ten of the eleven tools, and every config validation message is reworded. A client or a wrapper can observe this release.

  **What made it more than a version bump.** Our `overrides` block pinned `zod-to-json-schema` to `3.24.6`, added to fix a startup crash under zod 3 ([#47](https://github.com/tufantunc/ssh-mcp/issues/47)). That pin needs zod `^3.24.1`, so npm satisfied the MCP SDK with a _nested_ zod 3 while our own code used zod 4 — two copies in one tree, which is why a bare bump reports `Type 'ZodString' is not assignable to type 'AnySchema'` at every tool definition. Dropping the override lets `zod-to-json-schema` reach 3.25.2, which accepts zod 4, and the tree dedupes onto a single `zod@4.4.3`. The SDK needed nothing: it ships its own version-compat layer. Note the override only ever governed _our_ install — npm honours overrides in the root project only, so anyone who installed `ssh-mcp` was already resolving `zod-to-json-schema` from the SDK's own range.

  `defaults: defaultsSchema.default({})` became `.prefault({})`. zod 4 wants the parsed output from `.default()`, and `.prefault()` is the input-side behaviour zod 3 had — with `.default({})` the inner defaults are skipped and `commandMaxChars` arrives `undefined`.

  **A config guard had to be rebuilt.** `[policy.roleBindings."__proto__"]` was rejected under zod 3 by the key schema. zod 4's `z.record` never hands `__proto__` to the key schema — it drops the key and returns an object without it, so the block parsed cleanly and vanished. Not prototype pollution: zod 4 declines to write the key, which is the safe half. What was lost is the refusal, and downstream only notices when a profile actually uses that role, so a binding block nothing referenced disappeared in silence. zod 4 also replaces key-schema messages with its own `Invalid key in record`, so the reserved-name text and the empty-name text both stopped reaching the operator. The check now runs against the raw object before `z.record` sees it and owns both rules; the unreachable `refine` came off the key schema at the same time. Reserved-name diagnostics also name the role a bad tier sits under rather than only the tier.

  Against the released 2.4.2 this changes no verdict — zod 3 refused all three reserved names too. It matters to anyone bisecting the two commits in this release, and it is what keeps the refusal working now.

  ### Client- and operator-visible changes

  - **`tools/list` no longer advertises `additionalProperties: false`** on the nine tools that take arguments. Runtime behaviour is unchanged: an extra argument is accepted and stripped before the handler sees it, on both versions. zod 3's advertisement was the inaccurate one — it told clients extra properties were rejected while they were silently dropped. A client that validated locally loses a guard that used to catch invented arguments early; the server behaves as it always did.
  - **`signal-process.pid` gained `maximum: 9007199254740991`**, advertised and enforced. zod 4's `.int()` carries a safe-integer bound where zod 3's only tested `Number.isInteger`. A pid above 2^53−1 is now refused; no operating system issues one — Linux caps `pid_max` at 2^22.
  - **Every config validation message is reworded.** `Unrecognized key(s) in object: 'x'` becomes `Unrecognized key: "x"`; `Array must contain at least 1 element(s)` becomes `Too small: expected array to have >=1 items`. Refusals and exit codes are unchanged; a wrapper matching on message text is not. Enum failures no longer echo the rejected value, which was the useful half for a typo like `priviledged`.
  - **Key order inside emitted schemas differs**, and `additionalProperties` no longer precedes `$schema`. Not semantic.

  Config parsing, every policy decision, and the runtime validation of every argument a client can realistically send are unchanged.

## 2.4.2

### Patch Changes

- [#167](https://github.com/tufantunc/ssh-mcp/pull/167) [`cefc812`](https://github.com/tufantunc/ssh-mcp/commit/cefc812da4b8018fa33915113298aff6a8441cbf) Thanks [@tufantunc](https://github.com/tufantunc)! - Require approval for a command this server cannot name ([GHSA-fj9r-f47j-c73x](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-fj9r-f47j-c73x)).

  `classifyCommand` decides the class — and with it whether the approval gate fires — from the literal text of the command word. When that word is a shell variable expansion, what will actually run is not knowable here, and the unresolvable word was treated as an ordinary binary: `safe`. The remote shell then expanded it and ran whatever it named.

  ```
  S=sudo; $S id    ->  safe   (allowed, no prompt)
  $S id            ->  safe
  xargs $S         ->  safe
  ```

  Measured against the compiled-in defaults on the `prod` tier — where `privileged` is granted to no role at all and `safe` to both `operator` and `admin` — that reached root with no prompt and an audit record reading `safe`.

  Distinct from [GHSA-v8jh-gv7v-3gvq](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-v8jh-gv7v-3gvq), fixed in 2.4.1, and **not** fixed by it: that one hid elevation inside a carrier — `$(...)`, backticks, `sh -c` — which is statically readable and is now read. This hides it behind a name, which is not readable at all. Resolving the variable is not available as a fix: a session run keeps the caller's shell state, so `S=sudo` and `$S id` can arrive as two separate calls, and a variable exported in the target's own profile is never visible to this process.

  So the classifier now says what it knows. A segment whose command word carries `$` or a backtick is classified `destructive` — not `privileged`, because this is "cannot tell" rather than "this is root". It requires approval instead of refusing outright, which keeps `$PREFIX/bin/tool` usable.

  **One behaviour change worth planning for.** Only the command word counts, never the arguments, so `echo $HOME` and `grep $PATTERN file` are untouched. But a command whose _name_ comes from a variable now needs the `destructive` class on the tier. Under the default rules that means such a command is refused for `operator` on `prod` where it previously ran, and prompts for `admin`. If a deployment runs `$PREFIX/bin/...` on production under an operator role, grant that role `destructive` on the tier or spell the path literally.

## 2.4.1

### Patch Changes

- [#164](https://github.com/tufantunc/ssh-mcp/pull/164) [`4fb9310`](https://github.com/tufantunc/ssh-mcp/commit/4fb931007167644b45e0ae27aa99527c56d76a56) Thanks [@tufantunc](https://github.com/tufantunc)! - Classify commands hidden inside a command ([GHSA-v8jh-gv7v-3gvq](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-v8jh-gv7v-3gvq)).

  `classifyCommand` decides two things at once: whether the caller's role may run the command, and whether the human approval gate fires — only `destructive` and `privileged` raise a prompt. The elevation scan reached that decision through tokens produced by splitting on `;`, `&`, `|` and whitespace, so it only ever saw the outer command. `echo $(sudo id)` tokenised to `["echo", "$(sudo", "id)"]`, `echo` was taken to be the real command, and no elevation was found — while the remote shell expanded the substitution and ran `sudo id` for real.

  Measured against the compiled-in default rules, that mattered most exactly where the matrix is strictest: on the `prod` tier `privileged` is granted to **no role at all**, not even `admin`, while `safe` is granted to both `operator` and `admin`. So the bypass handed out the one class that tier withholds, with no approval prompt, and the audit record said `safe`.

  The asymmetry that caused it was visible all along — `echo $(rm -rf /)` classified correctly, because the destructive scan reads the raw command text while the elevation scan read tokens.

  Commands that carry other commands are now classified as the higher of the two, and the class names the inner binary so the audit record points at the process that actually runs. Four carriers are read: `$(...)`, backticks, process substitution `<(...)` / `>(...)`, and a shell invoked with `-c`.

  The last of those was not in the report and does not involve substitution at all: `sh -c "sudo id"` classified `safe` for the same reason, and a fix that only parsed `$(...)` would have left it open.

  Substitutions that carry nothing elevated or destructive are unchanged — `echo $(date)` stays `safe`, and arithmetic expansion is not treated as a command, so `echo $((1 + 1))` does not start raising prompts.

  The same carriers were also laundering the forbidden-invocation list — `shutdown`, `reboot`, `halt`, `poweroff`, `eval` — which is the one rule in the policy that holds regardless of role, tier or approval. It was decided from the outer command alone, so `sh -c "shutdown -h now"` and `echo $(shutdown -h now)` were not forbidden: they classified `destructive`, which on the `prod` tier turns an absolute `deny` into a prompt a human can accept. The forbidden scan now reads the carriers too.

  Not found by the report, but by working outward from it.

## 2.4.0

### Minor Changes

- [#157](https://github.com/tufantunc/ssh-mcp/pull/157) [`0bff5f8`](https://github.com/tufantunc/ssh-mcp/commit/0bff5f841a22d5ddcdc7d32d63db4c1830051292) Thanks [@tufantunc](https://github.com/tufantunc)! - Start without a config, so the server can be introspected before it is configured.

  Starting with nothing configured used to be fatal. Measured against the published image, `initialize` and `tools/list` drew **no JSON-RPC response at all** — the process exited on the config check before the handshake — so an MCP directory or a client's "add this server" flow saw a crash rather than a tool list. Glama lists ssh-mcp as a server that "cannot be installed" and leaves its quality score ungraded; a directory that never reaches `tools/list` has nothing to grade, which is the likely link, though how Glama scores is theirs to say and not something measured here.

  Tool definitions are static metadata; the config decides what those tools may _reach_. Coupling "no config" to "no server" bought no safety and cost every introspection, so the refusal moved rather than disappeared:

  - with nothing configured, the server starts, answers the handshake, and lists all eleven tools;
  - **every tool call is refused** with the same message the startup refusal used to give, naming the platform config path;
  - startup prints that message to stderr as a warning, so an operator who mistyped a flag gets a server that says it is unconfigured instead of one that looks healthy and fails once per call.

  Only "configured nothing" softens. `--config <path>` naming a file that is not there still refuses, and so does a half-given quick start — including `--host example.com --user root` written with spaces instead of `=`, a bare `--host`, and `--host= --user=` from a wrapper whose env vars are unset. Those all parse to falsy values while the flags were plainly given, so the soft path keys on the flags being _absent_ rather than on their values being truthy.

  **No command reaches a host without a profile.** The only construction site for an SSH connection is inside `getOrCreate`, whose first act is to resolve a profile, and that now refuses. Two things did change and are worth an operator's attention: the process no longer exits `2` when nothing is configured, so a supervisor watching for that should watch stderr for `starting unconfigured` instead; and an HTTP deployment now binds its port while unconfigured, so `GET /health` gained a `configured` field to say so — it is the case of a config bind mount that silently did not attach.

  Refusals are audited. The profile was previously resolved _above_ the audit pipeline's `try`, so a tool call refused for want of a profile left no record at all — an operator whose config went missing saw an empty log, which reads as "nobody used this server" rather than "this server was probed". Resolution moved inside, and the audit writer stopped re-deriving the profile it was auditing, which would have thrown for the very reason the call was being recorded and silently dropped the write.

  The refusal is raised by `ConnectionRegistry` rather than by the config loader's `getProfile`. That lookup can only check the branch where no profile was named, so a client with a profile name baked into its MCP config — a common setup — got `Profile "prod" not found`: a message telling the operator they mistyped a name when in fact they had no config at all. The registry is the sole caller of that lookup, so checking there covers both branches.

  The refusal names the config path, which reaches the MCP client rather than only the operator's terminal. That is deliberate: on stdio the recipient is local, on HTTP it holds a bearer token to a server whose purpose is remote command execution, and a directory or hosted client that cannot read stderr has no other way to learn the remedy.

  One note for anyone reading the types: `AppConfig.profiles` was effectively a non-empty list before this, since `configSchema` requires at least one entry and the quick-start path always built exactly one. This change introduces the empty case, and `getProfile` had fallen through to `profiles[0]` — `undefined` typed as `Profile` — which would have become a TypeError rather than an explanation. It now refuses.

## 2.3.4

### Patch Changes

- [#154](https://github.com/tufantunc/ssh-mcp/pull/154) [`bbc786b`](https://github.com/tufantunc/ssh-mcp/commit/bbc786b1356fc7b550138b30cf285de6d506aa74) Thanks [@tufantunc](https://github.com/tufantunc)! - List ssh-mcp on the official MCP registry, and keep the listing current from the release that produces it.

  `registry.modelcontextprotocol.io` verifies that whoever registers `io.github.tufantunc/ssh-mcp` also owns the npm package it points at, and it does that by fetching `registry.npmjs.org/ssh-mcp/<version>` — the manifest of one exact version, not the package — and requiring an `mcpName` field in it that matches the server name. npm versions are immutable, so no version already published can ever gain that field: the listing is only reachable through a release, and this is it. There is no behaviour change in the server; the only thing this version adds over 2.3.3 is a manifest the registry will accept.

  `server.json` carries the version twice — the listing's own, and the npm version it resolves — and both have to name what actually shipped. `scripts/sync-server-json.mjs` writes them from `package.json` and is wired to the `version` npm script, which is what the changesets action runs when it opens the "Version Packages" pull request; the rewrite is committed there alongside the version bump, so main is already correct by the time anything publishes. The script also refuses a `mcpName`/`server.json` name mismatch, and refuses a `packages[].identifier` that is not the npm package name — the registry reports both as ownership failures _after_ npm has published, at the single step of a release that a re-run cannot undo.

  Publishing to the registry is a second job in the Changesets workflow, gated on the action's `published` output, and not the tag-triggered workflow that shape usually takes: the `v*` tag is pushed with `GITHUB_TOKEN`, and GitHub starts no workflows for those pushes — the same loop-breaker that already keeps `ci.yml` off `changeset-release/main`. A workflow listening for that tag would simply never run. It is a separate job rather than more steps on the release job because a registry failure has to be retryable without re-attempting the npm publish, which would fail first and hide it.

  Both credentials are OIDC, so the registry step adds no secret: `mcp-publisher login github-oidc` exchanges the workflow's identity for a registry token, and the `io.github.tufantunc/*` namespace is authorised from the repository owner in its claims.

  ## What review changed

  The first version of this was reviewed before merging, and five things it got wrong are worth recording, because each one is a mistake the shape of the change invites.

  **The publisher binary was executed unverified.** Pinning `v1.8.1` in the download URL pins a _release_, not its bytes — GitHub release assets can be replaced in place. That is a weaker pin than any other reference in this workflow, and it lands in the worst possible job: npm's trusted publisher is bound to a workflow _filename_, and the registry job lives in the same `changesets.yml`, so anything executing there can mint a token npm accepts for ssh-mcp. The install step now checks the sha256 published in `registry_1.8.1_checksums.txt` before extracting, and a version bump means bumping both lines.

  **Two schema rules were copied into the script, on a false premise.** A hand-rolled 100-character cap on `title` and `description` was defended by a comment claiming mcp-publisher only reports such things at publish time. It does not: `mcp-publisher validate` checks the whole schema — required fields, the name pattern, the enums, every cap — against an endpoint that needs no credentials. The workflow runs it before the npm wait, the copied constant is gone, and the caps that a person can actually get wrong by hand are asserted on the real file in `test/unit/sync-server-json.test.ts`, which fails on the pull request that writes them rather than on the release two merges later.

  **`needs: release` could strand a published version permanently.** `needs` means "only if that job succeeded", and the action pushes the git tag and creates the GitHub release _after_ `changeset publish` returns — so npm can have the version while the release job fails. The registry job would skip, and no re-run could reach it: `changeset publish` finds the version already on npm, releases nothing, and reports `published: false` forever. The gate is now `!cancelled() && …`, and a `list_only` dispatch input lists the current version without going near the publish path, for the one state the output cannot describe.

  **The npm-visibility wait could not do its job.** `npm view pkg@version` fetches the whole packument and resolves locally; npm serves packuments with `max-age=300` and defaults `prefer-online` to false. The loop checked for 290 seconds, entirely inside that window, so in the only scenario it exists for — the version not yet visible on the first attempt — every later attempt could be answered from the same stale cached document, failing while npm was serving the version. It now GETs `registry.npmjs.org/<identifier>/<version>`, which is the exact URL the registry's own validator builds, with the identifier read from `server.json` rather than hardcoded, and it keeps curl's error rather than reporting every failure as propagation lag.

  **The admin-merge checklist went stale.** The comment describing what a "Version Packages" pull request is allowed to touch now has to include `server.json`, or every future release PR looks wider than the rule allows. `CONTRIBUTING.md` says what `server.json` is and which of its fields are generated.

  ## Two deliberate deviations

  `--check` and the `server.json` assertions were not in the plan this change was written against; they are additions, kept because the script's guards are otherwise unobservable — on a healthy repo every guard branch is false, and `scripts/` sits outside Sonar, the coverage report and both tsconfigs, so a guard that stopped firing would look exactly like one that passed.

  `SSH_MCP_KEY` is declared with `format: "filepath"` and _not_ `isSecret`, unlike the three password variables. It names a path, not key material; marking it secret would have clients mask a filename while telling the reader something untrue about what the variable holds.

## 2.3.3

### Patch Changes

- [#149](https://github.com/tufantunc/ssh-mcp/pull/149) [`76eaf66`](https://github.com/tufantunc/ssh-mcp/commit/76eaf66ce672ec75121078ab9708fec8206a8c16) Thanks [@tufantunc](https://github.com/tufantunc)! - Verify the stop instead of assuming it — and audit the one path that signals a host without a record.

  Follow-up to the [#146](https://github.com/tufantunc/ssh-mcp/issues/146) fix, from two review rounds on it. Every item is the same shape as the bug it follows: a stop that reports success without having happened.

  **A signal could be reported as delivered through a socket ssh2 will not write to.** ssh2 hands every packet to `onWrite`, which is `if (isWritable(sock)) sock.write(data)` — a socket that fails that check drops the packet with no error and no return value. The transport is now checked before either path claims dispatch, using all three of `isWritable`'s conjuncts rather than only `sock.writable`: measured, a half-open socket sits at `writable = true` while `isWritable()` is false, indefinitely, and a ProxyJump connection's transport is exactly that case because ssh2's channels default to `allowHalfOpen`. An unreadable transport now fails closed.

  **A timeout that fired before the exec channel existed left the command running.** ssh2 invokes the exec callback on `CHANNEL_SUCCESS`, which OpenSSH sends _after_ forking the command, and the channel open is retried up to three times before that. The caller was told the command timed out; the command then started, ran to completion, held a channel and had its output discarded. A late channel is now stopped on arrival, and the outcome is recorded on its own span — the exec span has already ended by then, and an attribute set on an ended span is silently dropped.

  **`close-session` signalled a remote process with no audit record.** Closing a background session now stops its command (INT, then TERM, then KILL) instead of only dropping the channel — which was measured to stop nothing. That turned a call that did nothing on the host into one that delivers `SIGKILL`, so it now writes an audit record naming the session's kind, and its tool description says what it does.

  It is audited but deliberately **not** policy-gated. Routing it through the policy engine — the first shape of this fix — made the stop refusable: `session:close <name>` classifies as `safe`, so a `readOnly` profile, which _can_ open a background session because a `tail -f` classifies `read-only`, was denied permission to close it and had no other way to stop the command until the session's 1-hour cap expired. `ask-all` prompted on every close and an exhausted `commandQuotaPerDay` wedged the profile outright. A control whose refusal mode is "the thing you asked me to stop keeps running" is worse than the unaudited stop it replaced, so the record is kept and the veto is not. The record carries `ruleId: session-release` to distinguish it from an engine decision, and its exit code distinguishes a confirmed close from one that could not be dispatched.

  Two more paths reach the same escalation without a tool call — the session reaper and connection teardown — and neither is policy-checked or audited. `SECURITY.md` now lists all six triggers with what each does and does not record.

  **The escalation was abandoned mid-ladder.** The rungs after the first are timers, and `SSHConnection.close()` tears the transport down as soon as its sessions are closed — so a background command that ignored `SIGINT` received nothing further and survived, which is the case `SIGKILL` was added for. Closing a background session now waits for the escalation, bounded by the ladder's own length, and skips the wait entirely when nothing was dispatched (measured: 3.5s of dead time, since no later rung can reach a transport that refused the first).

  Sessions and connections now close **concurrently**. Awaiting them one at a time was measured at 10.0s for five commands that ignore `INT` and `TERM` — past Docker's 10s default stop grace, so the container was killed mid-teardown and the later sessions got no escalation at all, which is worse than before the wait existed. Shutdown also flushes the audit log first and bounds the teardown at 5s, and the compose service sets an explicit `stop_grace_period`. The session reaper now awaits its closes before the idle-connection reaper runs; firing them without awaiting tore the transport down microseconds after the first signal, discarding `TERM` and `KILL`.

  ## Corrections

  **The process-group claim in the previous release note was wrong.** It said a signal reaches the command's session leader and orphans its children. OpenSSH answers a `signal` channel request with `killpg()` on the process group (`session.c`, `session_signal_req`), so an ordinary process tree does die — measured against 10.3p1, a shell and its child share one process group and both are gone after a single `SIGKILL` request. The "orphan" cited as evidence was debris leaked by an earlier experiment, and the test built on it was red on a clean container and green only on its second run. `SECURITY.md` states the corrected behaviour, along with the caveats that make it a server property rather than a guarantee: RFC 4254 does not specify delivery semantics, sshd refuses signal requests for forced-command and subsystem sessions, and other servers may differ.

  **`SECURITY.md` also claimed `signal-process` classifies its signals as destructive.** It does not: `kill -KILL <pid>` classifies as `safe`, so `approvalPolicy = "ask-destructive"` never prompted for it. The document now says so and names the settings that do gate it. The classifier itself is unchanged in this release.

  `ssh.unstopped` is set on every settle path (both cancellation paths computed it and dropped it before the span, so it could never be true for a cancelled command), the deferred case is marked `ssh.stopDeferred` rather than asserting a clean stop it cannot know about, and the signal name is a union type so a name ssh2 would reject is a compile error rather than a runtime warning that blames the wire.

  `close-session`'s tool description changed, so its `--dump-tool-hashes` value changes with it — the first such change since that flag shipped. An operator pinning tool-description hashes will see `close-session` move, and that is expected here rather than a sign of tampering.

- [#147](https://github.com/tufantunc/ssh-mcp/pull/147) [`17ab27d`](https://github.com/tufantunc/ssh-mcp/commit/17ab27dd64f0c7905393c369a318e92ec1c09a64) Thanks [@tufantunc](https://github.com/tufantunc)! - Stop a timed-out or cancelled command on the host, instead of only reporting that we did.

  Reported as [#146](https://github.com/tufantunc/ssh-mcp/issues/146). `exec` closes stdin as soon as the command is dispatched, because a command that reads stdin would otherwise wait for input nobody will send. ssh2's `Channel.signal()` writes the request only while the channel is `writable` and its outgoing state is `open`, and closing stdin clears both — without throwing or reporting anything. So every signal sent to stop a command was discarded inside ssh2, and the command ran to completion on the host while the caller was told it had timed out.

  Measured against OpenSSH 10.3p1, one channel per row, a 30-second `sleep` as the victim:

  | what the client did                                          | at +4s | at +9s |
  | ------------------------------------------------------------ | ------ | ------ |
  | `end()`, then INT / TERM / `close()` — the shipped behaviour | alive  | alive  |
  | INT / TERM without closing stdin first                       | gone   | gone   |
  | `end()`, then `close()` and no signal                        | alive  | alive  |
  | `end()`, then the signal sent past ssh2's check              | gone   | gone   |

  Two things follow. A delivered signal is the only thing that stops a non-tty command — closing the channel does not, for the same reason killing a local `ssh host 'sleep 30'` leaves the sleep running. And this was never visible in the error: the message said "timed out" and was correct about the timeout.

  **Cancellation was affected too**, which the report did not mention: the same closed stdin sits in front of the abort handler, so a command an operator explicitly cancelled also kept running. For a server whose job is to gate what an agent may run, "stopped" is a claim it makes on every timeout and every cancellation, and it was not true for either.

  The signal now goes out past ssh2's check, so the fix needs no upstream release ([mscdex/ssh2#1510](https://github.com/mscdex/ssh2/pull/1510) is the proper repair, and ssh2 releases roughly annually). The escalation gained a rung: `INT`, `TERM`, `KILL`, then drop the channel — the old last rung was `close()`, which was measured to stop nothing, so a command ignoring the first two signals used to run forever.

  `KILL` never being deliverable would now be said out loud rather than assumed: if no signal reaches the wire, the error adds _"The remote command could not be signalled and may still be running on the host."_ That should be unreachable today; it exists so that a future ssh2 which moves what this depends on brings back a visible failure rather than a silent one.

  Interactive sessions were never affected — they write `^C` into a live pty and do not close stdin while a command runs.

## 2.3.2

### Patch Changes

- [#144](https://github.com/tufantunc/ssh-mcp/pull/144) [`4e3c7cc`](https://github.com/tufantunc/ssh-mcp/commit/4e3c7cc85ebb847fdedf68e77d1f638c088467ff) Thanks [@tufantunc](https://github.com/tufantunc)! - Refuse a Windows config another account can _change_, and report one it can only read.

  2.3.1 made the whole ACL check advisory, because 2.3.0 refused a config at the documented `%APPDATA%` location and left its owner no way past ([#138](https://github.com/tufantunc/ssh-mcp/issues/138)). That was too broad a retreat: the check never looked at the rights an ACE granted, so `Authenticated Users:(M)` — another account being able to rewrite the file — was reported in the same words, and with the same shrug, as `BUILTIN\Users:(RX)`.

  Those are not the same finding. The config decides which hosts, which roles, which approval policy and which command classes this server honours, so another account being able to rewrite it is an authorization bypass rather than a disclosure. And Windows is not ambiguous about it: "an ACE grants a non-owner FILE*WRITE_DATA or WRITE_DAC" is exactly as clear as `0o022`. The ambiguity that justified retreating is specific to \_read* access on a shared volume.

  So the rights mask is now read, and the posture follows it:

  | The ACL lets another account… | Default                                                   |
  | ----------------------------- | --------------------------------------------------------- |
  | only read the config          | reported; the server starts                               |
  | change the config             | refused                                                   |
  | nothing at all (a NULL DACL)  | refused — that is full control for everyone               |
  | an ACL that could not be read | refused, unless `icacls` is absent or the check timed out |

  The message says which it found — "can be modified by accounts other than its owner" rather than "is readable beyond its owner" — because calling a modify grant readable understated it.

  `--strictConfigAcl` refuses everything the check objects to, read-only grants included. `--allowUncheckedConfigAcl` now reports everything and refuses nothing, so it is the single exit from any of this; in 2.3.1 it covered only an undeterminable ACL, which is how [#138](https://github.com/tufantunc/ssh-mcp/issues/138)'s reporter ended up with no exit at all.

  Also in this release: every ACL finding now reaches the caller's `onFinding` sink rather than the strongest one going straight to stderr; `userInfo()` throwing (a Windows service under a virtual account) no longer turns a report into a crash; and the `ci` gate's `toJSON(needs)` moved out of the command line into an env var.

  ## Behaviour changes

  - **On Windows, a config another account can modify refuses to start again.** If you are relying on 2.3.1's blanket advisory posture, `--allowUncheckedConfigAcl` restores it. A read-only over-grant is unaffected — it still reports and starts.

## 2.3.1

### Patch Changes

- [#141](https://github.com/tufantunc/ssh-mcp/pull/141) [`844151d`](https://github.com/tufantunc/ssh-mcp/commit/844151dca49c733cd6b6bb359a25c22710930388) Thanks [@tufantunc](https://github.com/tufantunc)! - Report the Windows config ACL instead of refusing to start on it.

  2.3.0 added an ACL check for the Windows config file and made it refuse. On the first day it blocked a reporter's config at the documented `%APPDATA%` location ([#138](https://github.com/tufantunc/ssh-mcp/issues/138)): their ACL carried a principal the allowlist did not know about, because that allowlist was measured on one machine and generalised. `--allowUncheckedConfigAcl` deliberately did not cover a known-bad verdict, so there was no way past it at all — not a flag, not a config change they could discover from the message.

  A security check whose worst outcome is stranding an operator in their own config is not a good trade, and the guarantee it enforces is one Windows states far less clearly than POSIX does. So the check still runs and still says exactly what it found — including the two `icacls` commands, because a config under `C:\` really does grant `BUILTIN\Users` read and `Authenticated Users` modify — but it loads the config afterwards.

  `--strictConfigAcl` restores refusing, for anyone who wants it enforced. Under that flag `--allowUncheckedConfigAcl` keeps its old meaning: load anyway when the ACL could not be determined.

  The POSIX mode check is unchanged and still refuses. There "only the owner" is unambiguous, `chmod` is a one-line fix, and the check has been in place since 2.0.0 without this problem.

## 2.3.0

### Minor Changes

- [#139](https://github.com/tufantunc/ssh-mcp/pull/139) [`d9a6345`](https://github.com/tufantunc/ssh-mcp/commit/d9a6345bda0f7b077183eff51b52676f699d5184) Thanks [@tufantunc](https://github.com/tufantunc)! - Make the config file usable on Windows, check its ACL there, and stop reporting one failure as another.

  `minor` rather than `patch` because a server that started yesterday can refuse to start today — see **Behaviour changes** at the end. The work itself is a bug fix; the version reflects what upgrading can do to you.

  **The config file has never worked on Windows** ([#138](https://github.com/tufantunc/ssh-mcp/issues/138)). `checkPermissions` refuses a config that is group- or world-readable by testing POSIX mode bits. Windows has none; Node synthesises `0o666` for every readable file there, so the check failed for every Windows operator that has ever run it — since 2.0.0, when the TOML loader landed. Measured on Windows 11: the file reports `0o666`, and `chmod(path, 0o600)` — the fix the message prescribed — leaves it at `0o666`, because `fs.chmod` on Windows only toggles the read-only bit. Following the instruction exactly returned you to the start.

  **Windows now gets the same question asked of its own access-control system.** `checkPermissions` reads the file's and directory's ACL and requires that only this account, `SYSTEM` and `Administrators` hold access — an allowlist, matching what the POSIX branch enforces and what the refusal message claims. That matters because `%APPDATA%` inherits exactly those three, but a config anywhere else does not: measured, a file created in `C:\sshcfg\` inherits `BUILTIN\Users` read-and-execute and `Authenticated Users` modify from the drive root, so every local account can read it and any authenticated one can rewrite it. Until now Windows loaded that without a word.

  The ACL is read as SDDL via `icacls /save`, because SDDL names principals by alias and SID while `icacls`' ordinary output prints account names, which depend on the installed language. It is also the fast path: 8-22ms per call against 740-830ms to spawn PowerShell for `Get-Acl`, on a check that runs at every start. `icacls` and `whoami` are invoked by absolute path, so PATH and the working directory — which belongs to whichever MCP client spawned the server — cannot decide the verdict.

  An ACL that cannot be read is refused rather than assumed private, with two exceptions: `icacls` being absent from the machine, and the check running out of time. Both are statements about the machine rather than about the file, so both warn and load. `--allowUncheckedConfigAcl` loads unverified in the remaining cases — a refused DACL read, an unparseable descriptor, an identity that could not be established — so nobody is stuck with no way forward.

  **A config that exists and is broken is no longer reported as missing.** `buildAppConfig` swallowed every config error with a bare `catch {}` so it could fall through to `--host`/`--user`, which is right only when there is no file. A malformed TOML, a schema violation or a permission failure was discarded unread and reported as "No config file found" — so the Windows operator was told to create a file that was already there. Only a genuine absence falls through now. A config that cannot be opened at all (a mode or ACL that denies reading, a directory passed as `--config`) now arrives as a message naming the path instead of a raw `EACCES`.

  **Failure messages name the path this code actually reads.** The fallback hardcoded `~/.config/ssh-mcp/config.toml` on every platform, contradicting `getConfigPath`, which sends Windows to `%APPDATA%` and macOS to `Library`. The README documented only the Linux path for macOS; it now names all three. An explicit `--config` pointing nowhere used to escape as the raw `ENOENT` syscall error.

  **An invocation mistake no longer looks like a crash.** Everything reached the operator through `console.error('Fatal error:', error)`, which prints the Error object — so a mistyped flag arrived as a stack trace through `buildAppConfig` and `main`, burying the explanation written for them. Errors about how the server was invoked or configured now print as their message alone and **exit 2**; a real defect keeps its stack and exits 1, so a supervisor can tell the two apart. The same treatment was applied to the other startup failures still printing stacks: a missing `--bearerToken`, an invalid `[policy]` section, an unparseable denylist pattern, credential-resolution failures and host-key refusals.

  **CI now runs the unit and property suites on `windows-latest`**, with coverage uploaded, since win32 branches are unreachable from the Ubuntu job and would otherwise count as untested however well they are covered. Windows has been a documented target since 2.0.0 and no job had ever executed a single win32 branch, which is why a check that could not pass survived twelve releases.

  ## Behaviour changes

  - **A config file at the default path is no longer ignored when it cannot be loaded.** If you have one there with mode `0644` (the default under `umask 022`), or a stale or malformed one, and you have been running off `--host`/`--user`, the server now refuses to start instead of silently ignoring the file. Fix it, `chmod 600` it, remove it, or point `--config` elsewhere — and note the _directory_ must be `0700`, which `chmod 600` on the file does not achieve.
  - **The published Docker image created its config directory `0755`**, which that same check refuses. The image now creates it `0700`. If you build your own image or mount a config directory, it must be `0700`.
  - **On Windows the config file is now read _and its ACL checked_, so it can refuse to start.** A config whose ACL grants anyone beyond your account, `SYSTEM` and `Administrators` is refused where it was previously ignored — as is one whose ACL cannot be read (except when `icacls` is absent or the check times out, which warn and load). Fix it with the two `icacls` commands the refusal prints, move it under `%APPDATA%\ssh-mcp`, or pass `--allowUncheckedConfigAcl` for the unreadable cases; the flag does not override a known-broad ACL. Separately, a config at `%APPDATA%` that previously could not load now takes effect, so an operator also passing `--host`/`--user` was silently running off the flags and the file now wins — a note on stderr says so.
  - **Operator errors now exit 2** instead of 1; a defect still exits 1. Anything matching on status 1 to detect a startup failure needs updating.
  - `loadConfig` no longer rejects with Node's `ENOENT` SystemError for a missing file; it rejects with `ConfigNotFoundError`, which carries `code: 'ENOENT'` for anything that was matching on it.

## 2.2.6

### Patch Changes

- [#136](https://github.com/tufantunc/ssh-mcp/pull/136) [`ceb1981`](https://github.com/tufantunc/ssh-mcp/commit/ceb19816c5282aa1ccb6207401e2d6c2efd019dd) Thanks [@tufantunc](https://github.com/tufantunc)! - Say what a decision was about, and what a refusal leaves you able to do.

  **`binary` now names the command the class describes** ([#134](https://github.com/tufantunc/ssh-mcp/issues/134)). Since elevation began to be detected per segment in 2.2.4, the class and the binary could describe different commands: `echo hi; sudo id` recorded `binary: "echo"` against a `privileged` decision, and `cd /srv && sudo systemctl restart app` recorded `cd`. That is what reached the audit log, the OTel span attribute `command.binary` and OPA's `resource.binary`, so an auditor filtering the store by binary would not have found the privileged decision at all.

  It now names what runs under elevation — `id`, `systemctl` — looking past exec wrappers, `NAME=value` assignments and the prefix's own value-taking flags, and falling back to the prefix itself for a bare `sudo`. Every other class still names the leading command, which is what it always meant. No decision changes: `binary` is a classification input only in the read-only allowlist check, and the privileged branch returns before reaching it.

  **`HOST_KEY_MISMATCH` no longer leaves the reader to guess.** It stated that the key had changed and stopped there, truncating both fingerprints to twenty characters — the one comparison the reader has to make, made harder. A rebuilt server and an interception produce the identical symptom, and with nothing to separate them the available move is `--insecureHostKey`, which disables verification for every host and every future connection rather than for this one. The message now names both causes, shows both fingerprints in full, says to confirm out of band and how (`ssh-keygen -lf` on the host itself), points at `trustedHostKey` for the genuine case, and says plainly what the escape hatch costs.

  **Credential resolution failures name the method the profile asked for.** The message listed all four available methods regardless of which one `auth` selected, which reads as an invitation to take whichever is easiest — and the easiest is a plaintext password in the environment. It now says which method was requested and why it produced nothing (`SSH_AUTH_SOCK` unset, `keychainEntry` missing, and so on), then orders the alternatives by how much each exposes.

  All three are the same defect with different surfaces: the mechanism decided correctly and then described the outcome rather than what produced it. `explainRoleDenial`, the denylist refusal and `APPROVAL_DENIED` were earlier instances.

## 2.2.5

### Patch Changes

- [#132](https://github.com/tufantunc/ssh-mcp/pull/132) [`bb425be`](https://github.com/tufantunc/ssh-mcp/commit/bb425bedccb4b2c75cea50e4faf097864169f268) Thanks [@tufantunc](https://github.com/tufantunc)! - Recognise the elevation binaries that 2.2.4 stopped catching, and two it never caught.

  The fix for [GHSA-6f54-mjqq-2jp8](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-6f54-mjqq-2jp8) replaced four `^`-anchored regexes with exact membership in a set of four names. `/^\s*su\b/` had matched between `su` and a hyphen, so `su-exec` and `sudo-rs` were classified `privileged` — by accident of the regex rather than by intent, but the effect was protective. Exact matching dropped them, and on a `prod`-group profile that turned a `deny` into an `allow`. A security release narrowed a security control, which is not acceptable however narrow the shape.

  `gosu` and `run0` were caught by neither the old form nor the new one. `su-exec` and `gosu` are the standard elevation binaries of Alpine and Docker images; `sudo-rs` is the Rust implementation now shipping as the default sudo on some distributions; `run0` is systemd's replacement. A host using any of them had no elevation gate at all, before or after 2.2.4.

  `PRIVILEGE_PREFIXES` now lists `su-exec`, `gosu`, `sudo-rs`, `run0` and `pfexec` alongside `sudo`, `su`, `doas` and `pkexec`. It stays an explicit list rather than a pattern, because a pattern cannot tell `sudoedit` — which edits a file and is not elevation — from `sudo-rs`, which is sudo. That means it has to be maintained by hand as new implementations appear, and the cost of missing one is that its commands classify `safe`.

  Found by [@burtherman](https://github.com/burtherman)'s work on [#130](https://github.com/tufantunc/ssh-mcp/pull/130) — reviewing that branch is what surfaced the `\b` behaviour, and the same gap turned out to be in the advisory fix.

## 2.2.4

### Patch Changes

- [`5e80747`](https://github.com/tufantunc/ssh-mcp/commit/5e80747b705bf073cad9a89e676040bb54a02ddd) Thanks [@tufantunc](https://github.com/tufantunc)! - **Security:** fix a read-only and approval-gate bypass in command classification ([GHSA-6f54-mjqq-2jp8](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-6f54-mjqq-2jp8), CVSS 8.8). Affects 2.0.0 through 2.2.3.

  The read-only allowlist vouches for a binary _name_, and two of the names it vouched for do not do what the name says.

  `env` is an exec wrapper: `env <cmd>` runs `<cmd>`. Allowlisting the name meant the wrapped command was never classified, so `env sudo rm -f /etc/passwd` came back `read-only` and executed on a profile configured `readOnly = true` — the setting the README recommends for monitoring and observer access, reached through `read-command`, the tool whose whole contract is that it cannot mutate. No shell metacharacter is involved, so the `SHELL_CONTROL_CHARS` gate added for GHSA-r8hm-vpm8-cfh6 did not catch it either. `env curl -d @/etc/shadow http://…` exfiltrated any file the SSH user could read, with no elevation at all.

  `find` writes and executes given the right flag. `find /var/www -delete` removed a directory tree and `find / -name x -exec sudo id +` ran a command as root, both classified `read-only`. The `-exec … \;` spelling escaped only because `;` happens to be a shell metacharacter; the `+` terminator carries none.

  The same name-based blindness hid elevation from the approval gate. Privilege prefixes were matched by four `^`-anchored regexes, so anything standing before one dropped the command to `safe` — which the default bindings grant to `admin` and `operator` on every tier:

  ```
  env sudo systemctl stop nginx      nohup sudo id       timeout 5 sudo id
  FOO=1 sudo id                      "sudo" id           \sudo id
  echo hi; sudo id                   cd /srv && sudo systemctl restart app
  ```

  Fixed by looking at what a shell would actually run: `env` leaves the read-only allowlist (as `curl` and `wget` did, for the same reason, and it still reaches `run-command` under policy); `find` carrying `-delete`, `-exec`, `-execdir`, `-ok`, `-okdir` or a `-f*` output flag classifies destructive; and elevation is detected per segment, past exec wrappers, `NAME=value` assignments, leading options and quoting. Reading _about_ sudo is untouched — `grep sudo /var/log/auth.log`, `cat /etc/sudoers` and `find /etc -name "*.conf"` all stay `read-only`, which is the distinction a tokenizer buys over a substring search.

  **Behaviour change worth knowing about.** A bare `env`, which only prints the environment, is no longer `read-only`; a name-based allowlist cannot tell it from `env <cmd>`. And under the default bindings a compound or wrapped `sudo` on a `prod`-group profile is now refused rather than silently run — that is the point of the fix, but it will surface as newly-failing commands where it previously succeeded. `--group=staging`/`dev`, or a `[policy.roleBindings]` override granting `admin.prod` the `privileged` class, restores it deliberately.

  Reported through review of [#130](https://github.com/tufantunc/ssh-mcp/pull/130) by [@burtherman](https://github.com/burtherman), whose fix for the anchored-prefix half of this is what prompted auditing the rest of the classifier's assumptions.

## 2.2.3

### Patch Changes

- [#127](https://github.com/tufantunc/ssh-mcp/pull/127) [`a3fcc35`](https://github.com/tufantunc/ssh-mcp/commit/a3fcc35ab2d0bbdda2b1b7889a227e7d53f95f45) Thanks [@nordscope-fi](https://github.com/nordscope-fi)! - Let a config file say "no command-length limit", the way the CLI flag already can ([#123](https://github.com/tufantunc/ssh-mcp/issues/123)).

  `--maxChars=none` disables the cap and the README documents `none` or `0` as doing so. The TOML schema was `positive()`, so `commandMaxChars = 0` was a startup error and the config file had no spelling for it. Moving a flags-based invocation into a config file therefore tightened the limit back to the 5000 default, and the only way to express uncapped was to write `9007199254740991` out in full.

  `commandMaxChars` and the per-profile `maxChars` are now `nonnegative()`, with `0` meaning unlimited. That is the convention this config file already uses for `commandQuotaPerDay` and `approvalGrantTtlMs`, so `commandMaxChars` was the odd one out rather than the key needing a new spelling invented for it.

  **`0` is mapped rather than merely permitted.** `sanitizeCommand` tests `cleaned.length > maxChars`, so a literal `0` arriving there would reject every non-empty command with `Command is too long (max 0 characters)` — a worse failure than the one being fixed. `normalizeConfig` maps it to `Number.MAX_SAFE_INTEGER`, the same value `parseMaxChars` produces for the flag, so the two surfaces hand the rest of the code an identical `Profile` rather than two spellings of uncapped.

  Negatives stay rejected. `--maxChars=-1` means unlimited only as a wart of `parseInt` handling, it is undocumented, and it is likelier to be a typo than an intent; parity is worth having between the documented behaviours, not between the accidents.

- [#129](https://github.com/tufantunc/ssh-mcp/pull/129) [`369bfca`](https://github.com/tufantunc/ssh-mcp/commit/369bfca5d14d832d0dde679353bf23d93a4e9a31) Thanks [@tufantunc](https://github.com/tufantunc)! - Make command classification linear, so an unbounded command cannot stall the server.

  Four of the fourteen never-allowed patterns were quadratic: `dd\s.*\bof=/dev/`, the two `curl`/`wget` pipe-into-shell forms, and `chown\s+-R\s.*\s/\s*$`. Each has a cheap literal head, so the engine matched it at O(n) offsets and dragged a `.*` or `[^|]*` across the remainder from each one. A command built by repeating those literals cost 255 ms at 64 KB and **65 seconds at 1 MB**, all of it blocking the single-threaded event loop.

  The stall sits inside `classifyCommand`, which runs _before_ the approval gate and before the allow/deny decision — so `approvalPolicy = "ask-all"`, `role = "viewer"` and `readOnly = true` gave no protection. One `run-command` call was enough to stop every other profile, session and in-flight command on the server.

  The four are now segment checks over the same tokenizer that already decides power-state invocations: split on shell separators, read the head binary past any `sudo`, and look at its arguments. Nothing there can backtrack. The same 1 MB command now classifies in 45 ms, and behaviour is unchanged — `curl x | sh`, `dd if=x of=/dev/sda`, `chown -R root:root /` and the rest are refused exactly as before, while `curl http://x/data.json`, `dd if=/dev/zero of=/tmp/scratch` and `chown -R app:app /srv/app` still are not.

  `classifier.ts` predicted this in writing: _"a policy check should not depend on a limit set three layers away and configurable to any value."_ Until now `sanitizeCommand`'s `maxChars` was that limit and the default 5000 kept the cost invisible. Letting a config file say `commandMaxChars = 0` removed it, which is what turned a latent property into a reachable one. The check no longer depends on it either way.

  Also in this change: `[defaults].commandMaxChars = 0` is now mapped to the same sentinel as the per-profile `maxChars`, so no literal `0` survives anywhere in the resolved config — a value that would otherwise reject every non-empty command if any caller copied it into a profile. And the README's annotated production profile no longer demonstrates the uncapped spelling on a host it calls `prod-web-1`; the `[defaults]` line documents it instead.

## 2.2.2

### Patch Changes

- [#124](https://github.com/tufantunc/ssh-mcp/pull/124) [`3706c1a`](https://github.com/tufantunc/ssh-mcp/commit/3706c1ad0ba8f48e6ba454e6220d5593e64d5ccc) Thanks [@tufantunc](https://github.com/tufantunc)! - Fix the approval dialog turning Accept into a decline, and three boolean CLI flags that did nothing ([#91](https://github.com/tufantunc/ssh-mcp/issues/91)).

  **Approving a command now takes one keystroke, and works.** The elicitation request asked for a required `confirm` boolean on top of the protocol's own `accept`/`decline`, so clients rendered a checkbox beside the accept row. Choosing Accept without ticking it submitted a form missing a required field, the client answered `cancel`, and ssh-mcp reported `APPROVAL_DENIED: User did not approve this command` — to a user who had just pressed Approve. The decision now comes from `action` alone. An explicit `confirm: false` is still honoured for clients that send one.

  **Approval waits 10 minutes instead of 60 seconds.** The request inherited the SDK's `DEFAULT_REQUEST_TIMEOUT_MSEC`, setting a human's reading time from a default meant for machine round trips. An operator who stepped away, or who was working out an unfamiliar dialog, had it expire underneath them.

  **A timed-out approval says so.** `APPROVAL_UNAVAILABLE` led with "a client without elicitation support" for every error, including a timeout where support was fine — the same wrong-cause defect the message was split out to fix, one release later, inside its own fix. Timeouts now name the elapsed budget and say the prompt may still be open.

  **`--disableApproval`, `--auditEntropyScan` and `--auditTamperEvident` were no-ops.** `parseArgv` stores `null` for a flag written without `=`, which is how all three are documented, and each call site tested that for truthiness. They did nothing unless spelled `--flag=1`. The audit pair is the serious half: anyone who turned on hash-chained tamper-evident logging was running without it and had no signal. All flags now read presence through one helper, and `--flag=false` (or `0`, `no`, `off`) turns one back off.

## 2.2.1

### Patch Changes

- [#121](https://github.com/tufantunc/ssh-mcp/pull/121) [`cffa6a2`](https://github.com/tufantunc/ssh-mcp/commit/cffa6a2e697c5bc2be17271ca887d581480ecf6b) Thanks [@tufantunc](https://github.com/tufantunc)! - Stop refusing read-only commands for mentioning a dangerous word, and say what a refusal actually refused ([#91](https://github.com/tufantunc/ssh-mcp/issues/91)).

  The never-allowed list matched `shutdown`, `reboot`, `halt`, `poweroff` and `eval` anywhere in the command string, so reading about one was refused as if it caused one. `last reboot`, `grep -r reboot /etc/`, `cat /var/run/reboot-required` and `journalctl | grep shutdown` were all denied. On a NAS, where an agent tends to check boot history early, this landed on the first command.

  These five now match an _invocation_: the head of each `;`/`&&`/`||`/`|`/newline-separated segment, looked at past any `sudo`/`doas`/`pkexec` prefix and its value-taking flags, with the directory part stripped. `sudo -u root reboot`, `/sbin/reboot`, `true && reboot` and `systemctl reboot` are still refused; `sudo grep reboot /var/log/syslog` is not. The check is a tokenizer rather than a regex, so it adds no backtracking to a path that is deliberately free of it.

  A knock-on fix: a command that merely mentions one of these words is no longer _classified_ destructive either. `cat /var/run/reboot-required` comes back read-only, which is what it is.

  **Refusals now name what matched.** `Command matches denylist pattern` said nothing — not the rule, not its origin, not whether the reader could change it. A built-in refusal now names the rule and states that `[policy].denylist` adds patterns rather than removing these; an operator pattern is quoted back with the config key that carries it.

  **`APPROVAL_DENIED` no longer covers two different failures.** Approval fails closed, so a client that cannot be asked — no elicitation support, a transport failure, a malformed reply — denied the command with `User did not approve this command`, blaming the user for a prompt they never saw. That case is now `APPROVAL_UNAVAILABLE`, carrying the underlying error. The real decline keeps `APPROVAL_DENIED`. The diagnosis previously existed only on stderr, which for a stdio server is a client log file nobody reads.

## 2.2.0

### Minor Changes

- [#108](https://github.com/tufantunc/ssh-mcp/pull/108) [`fdd6df4`](https://github.com/tufantunc/ssh-mcp/commit/fdd6df4e8ff1d1a17b476c3b4fed9b2857bad448) Thanks [@nordscope-fi](https://github.com/nordscope-fi)! - Read policy overrides from the config file, and refuse to start when the policy does not mean what it says.

  An optional `[policy]` section is now merged over the compiled-in `DEFAULT_RULES` at startup, so `roleBindings` and `denylist` can be set without relabelling a host or standing up an OPA sidecar ([#95](https://github.com/tufantunc/ssh-mcp/issues/95)). The merge is at role and tier depth, so defining `admin.prod` leaves `admin.staging`, `admin.dev`, `viewer` and `operator` on their defaults. Roles and tiers absent from the defaults are added rather than rejected, which is what makes a custom `group` on a profile resolve to real bindings.

  An OPA sidecar is not an alternative route to the same grant: OPA is consulted only for commands the local policy already allows, so it can refuse more but never widen. Widening happens in `[policy]` or not at all.

  **Nothing is silently ignored any more.** Every way a config could be written, parsed and then quietly mean nothing is now a startup error naming the file's own vocabulary — which is the bug this release exists to close, since [#95](https://github.com/tufantunc/ssh-mcp/issues/95) was exactly that shape. Startup fails on:

  - an unrecognised top-level section or key anywhere in the config (the root schema is now `.strict()`);
  - a command class outside `read-only | safe | destructive | privileged`, so a `priviledged` typo cannot parse into a grant of nothing and then read like a policy decision;
  - a role or tier under `[policy.roleBindings]` that no profile can reach, so `[policy.roleBindings.operater]` cannot merge in as a fourth role while `operator` keeps its defaults;
  - a profile whose `role` has no bindings, which used to be silently demoted to read-only;
  - a profile whose tier — set explicitly, or inferred from the profile name — has no bindings under its role;
  - an invalid regex in `denylist`;
  - a role or tier named `__proto__`, `constructor` or `prototype`, which would be accepted and then not exist once merged.

  All problems are reported at once rather than one per restart.

  An unresolved tier no longer falls back to the role's `prod` cell. While the matrix was compiled in, that fallback meant falling back to the strictest cell for that role; once `[policy]` can write `prod`, the same hop hands an unresolved tier whatever production was granted. A partial custom role plus profiles that set no `group` was enough to reach it with no typo involved.

  **Upgrade notes — read these before upgrading, even though this is a minor release.** Two kinds of config that started under 2.1.0 now fail at load. That is normally a major, and shipping it as a minor is a deliberate call rather than an oversight: the reach of both is narrow, and neither failure is silent — each names the offending line and tells you what to write instead. But it does mean a `^2.1.0` range will pick this up automatically, so nothing warns you by version number alone. Both failures are the point of the release rather than side effects:

  1. **An unrecognised top-level section.** Previously parsed cleanly and was dropped, so an upgrade can surface a typo that has been inert for some time — including a `[policy]` block written against the old README, which said such a block was accepted and ignored. Read any pre-existing `[policy]` section before upgrading: it is live now, and the usual content of one is a grant.
  2. **A custom `role` on a profile.** `role` is a free string that only ever matched `viewer`, `operator` or `admin`; anything else was silently demoted to read-only. That now stops startup, and it is the one new failure that can fire on a config carrying no `[policy]` section at all. Either correct the role, or give it bindings with `[policy.roleBindings.<role>]`.

## 2.1.0

### Minor Changes

- [#93](https://github.com/tufantunc/ssh-mcp/pull/93) [`4b04639`](https://github.com/tufantunc/ssh-mcp/commit/4b0463974a5794111ccca22f1543c82853826545) Thanks [@tufantunc](https://github.com/tufantunc)! - Add `--group`, and say which of role, group and class caused a policy refusal.

  A quick-start profile (`--host`/`--user`, no config file) carried no host group,
  so it fell to the strictest tier — where the `admin` role has no `privileged`.
  `sudo` could therefore never run for anyone who had not written a TOML config,
  and no flag existed to change it. Reported in [#91](https://github.com/tufantunc/ssh-mcp/issues/91).

  `--group` accepts `prod`, `staging` or `dev`. The default is still `prod`:
  treating an unknown host as production is the safe guess, and what was missing
  was a way to correct it. An unrecognised value is rejected rather than quietly
  falling back to the prod bindings.

  ```bash
  npx ssh-mcp --host=10.0.0.5 --user=deploy --group=dev
  ```

  The refusal itself was also misleading. It read:

  ```
  Role "admin" cannot run "privileged" commands
  ```

  naming the role and the class but not the host group, which is usually what
  decided. It now names all three, lists what the role _can_ run, and — when the
  group was inferred rather than configured — says so and how to set one:

  ```
  Role "admin" on host group "prod" cannot run "privileged" commands
  (allowed: read-only, safe, destructive). No group is set for profile "default",
  so it defaulted to the most restrictive tier. Set group = "dev" or "staging" on
  the profile, or pass --group, if this host is not production.
  ```

## 2.0.4

### Patch Changes

- [#88](https://github.com/tufantunc/ssh-mcp/pull/88) [`51cd60c`](https://github.com/tufantunc/ssh-mcp/commit/51cd60cff91fb733138668642670bf384deba2e3) Thanks [@tufantunc](https://github.com/tufantunc)! - **Security.** Treat every shell metacharacter as disqualifying when deciding whether a command is read-only.

  The gate that decides whether an allowlisted binary counts as `read-only` tested
  only `>`, `;` and `|`. Command substitution — `$(...)` and backticks — was not in
  that set, so a command like `ls $(...)` was classified read-only, accepted by
  `read-command`, and expanded by the remote shell, which ran the inner command.
  The `read-command` tool is what the `viewer` role is restricted to, so its
  read-only guarantee could be escaped.

  The gate now rejects every character with syntactic meaning to a shell —
  `; & | < > \` $ ( ) { }` and newlines — rather than enumerating dangerous
  constructs, which is a list that is never finished.

  **Behaviour change:** commands using shell syntax are no longer classified
  read-only even when the binary is allowlisted. `echo $HOME` and `ls | grep x` now
  fall to the `safe` class, which `read-command` refuses and `run-command` accepts
  under the profile's approval policy. If you granted a client standing permission
  for `read-command`, that permission is now narrower — which is what it was
  supposed to be.

  Reported privately. Upgrading is recommended for anyone relying on the `viewer`
  role or on `read-command` as a security boundary.

## 2.0.3

### Patch Changes

- [#86](https://github.com/tufantunc/ssh-mcp/pull/86) [`a1f5488`](https://github.com/tufantunc/ssh-mcp/commit/a1f548819b1fa23a5822f9f91ab52512413c714b) Thanks [@tufantunc](https://github.com/tufantunc)! - Re-establish the connection when opening a session or exec channel, instead of retrying a dead one.

  Channel opens run under `openWithRetry`, but the callbacks reached for the SSH
  client directly. `openSession` checks the link first, so an already-dead
  connection is rebuilt there — the gap is a link that dies _after_ that check,
  while the channel is opening. Every retry then called `getClient()` on a null
  client and threw the same `SSH connection not established`, so the retry re-ran a
  dead connection three times and gave up.

  Dropbear drops the whole connection under channel churn rather than refusing the
  individual channel, so it hits this readily; any server that closes connections
  under load can. `SftpClient` already re-established inside its retry — the
  session and exec paths now do the same.

## 2.0.2

### Patch Changes

- [#83](https://github.com/tufantunc/ssh-mcp/pull/83) [`2053c9a`](https://github.com/tufantunc/ssh-mcp/commit/2053c9aff19d74abb140e6cfd5c16f0fd9a91b4a) Thanks [@tufantunc](https://github.com/tufantunc)! - Refuse to guess which host to use when several profiles are configured and none is selected.

  `getProfile` fell back to `profiles[0]` when a tool call carried no `profile`
  argument and no `defaults.defaultProfile` was set. With several hosts configured
  that meant the command ran against whichever profile happened to be listed
  first — no argument, no warning — and the first one written down tends to be
  production.

  It now raises an error naming the configured profiles and both ways to resolve
  the ambiguity:

  ```
  No profile selected and no default configured, but 3 profiles exist:
  prod, staging, dev. Pass a "profile" argument, or set
  defaults.defaultProfile in the config.
  ```

  A single configured profile is unambiguous and still resolves without one.

  If you run several profiles without `defaultProfile` today, set it (or pass
  `profile` per call) — previously that configuration ran commands against the
  first profile in the file.

  Reported by @Isla-Liu in [#54](https://github.com/tufantunc/ssh-mcp/issues/54).

## 2.0.1

### Patch Changes

- [#79](https://github.com/tufantunc/ssh-mcp/pull/79) [`93ec377`](https://github.com/tufantunc/ssh-mcp/commit/93ec377891ea01193e06fec78501cc3c5a108f76) Thanks [@tufantunc](https://github.com/tufantunc)! - Fix an event-loop stall on remote command output, and derive session markers from a CSPRNG.

  - **Interactive session output could stall the whole server.** Trailing newlines
    were trimmed with `/\n+$/`, which is unanchored at the start: on output that is
    mostly newlines but does not end in one, the regex engine retries from every
    offset. The session buffer holds up to 2 MB of whatever the remote command
    printed, where that measured at roughly 25 minutes of blocked event loop —
    shared by every session and connection the server has open. Trimming is now
    done by index.

  - **Session markers came from `Math.random()`.** Markers separate a command's
    output from the trailer carrying `$?` and `$PWD`, so predicting one is enough
    to forge an exit code or working directory — a failed command recorded as
    successful. Every marker is written to the remote host in the clear, and
    `Math.random()` is reconstructible from observed output. They now come from
    `crypto.randomBytes`.

  - **Denylist patterns no longer depend on a distant length cap.** The forbidden
    patterns for `curl … | sh`, `wget … | sh`, `dd … of=/dev/…` and `chown -R … /`
    paired `\s+` with `.*`, letting both claim the same run of spaces. Reaching
    them requires passing `sanitizeCommand`, which caps commands at
    `profile.maxChars` (5000 by default), so this was not exploitable at stock
    settings — but that limit is configurable to any value and lives three layers
    away. The patterns match the same commands as before, which is covered by
    tests.

## 2.0.0

### Major Changes

- [#72](https://github.com/tufantunc/ssh-mcp/pull/72) [`37bf26f`](https://github.com/tufantunc/ssh-mcp/commit/37bf26fa76c617c3f0e007f918ee4b53db6303d8) Thanks [@tufantunc](https://github.com/tufantunc)! - v2: policy-gated, auditable SSH access

  A near-total rewrite. **This release contains breaking changes** — every v1
  installation needs config changes. See "Migrating from v1" in the README.

  ### Breaking

  - **Tools renamed and split.** `exec` → `read-command` (allowlisted read-only
    commands) and `run-command` (arbitrary commands, destructive ones gated by
    approval). `sudo-exec` → `privileged-command`. The `description` parameter is
    gone.
  - **Credential flags removed.** `--password`, `--suPassword`, `--sudoPassword`
    and `--disableSudo` no longer exist: secrets on the command line are visible
    in `/proc/<pid>/cmdline` to every local user. Credentials now resolve through
    an agent → OS keychain → env var → key file cascade. Startup fails with a
    migration hint if a removed flag is passed.
  - **Command results now carry status.** A non-zero exit is returned as an error
    result with the exit code and stderr, instead of stdout alone.
  - **Config file.** Multi-host setups move to a TOML config (`--config`, or the
    platform config dir) with profiles, roles and approval policy. Single-host
    `--host/--user` invocations still work.

  ### Added

  - Policy engine: command classification (read-only / safe / destructive /
    privileged), role bindings, denylist, and optional OPA sidecar evaluation.
  - Approval gate via MCP elicitation for destructive and privileged commands.
  - Audit log (JSONL, redacted, optional hash-chained tamper evidence).
  - Interactive and background sessions with persistent CWD/env, TTL and reaping.
  - SFTP upload/download, `signal-process`, MCP resources for connection and
    session discovery.
  - Secret redaction (field, regex and entropy layers) on everything returned to
    the client, written to the audit log, or attached to a trace span.
  - Host key verification (TOFU by default, pinning via `trustedHostKey`) and a
    frozen modern algorithm allow-list.
  - HTTP transport with mandatory bearer auth, per-session MCP transports, rate
    limiting and a 1MB body cap; OpenTelemetry tracing; progress notifications and
    request cancellation.

  ### Fixed

  - Command injection through unsanitized metadata ([#44](https://github.com/tufantunc/ssh-mcp/issues/44)).
  - Secret exposure in server logs ([#42](https://github.com/tufantunc/ssh-mcp/issues/42), [#43](https://github.com/tufantunc/ssh-mcp/issues/43)).
  - PTY/channel accumulation exhausting the connection ([#34](https://github.com/tufantunc/ssh-mcp/issues/34)).
  - zod / SDK version incompatibility ([#47](https://github.com/tufantunc/ssh-mcp/issues/47), [#51](https://github.com/tufantunc/ssh-mcp/issues/51), [#37](https://github.com/tufantunc/ssh-mcp/issues/37)).
  - Encrypted private keys via passphrase ([#25](https://github.com/tufantunc/ssh-mcp/issues/25)).
  - Sudo passwords no longer appear in the remote process list — the password is
    piped over stdin rather than embedded in the command line.

### Patch Changes

- [#72](https://github.com/tufantunc/ssh-mcp/pull/72) [`90a8c85`](https://github.com/tufantunc/ssh-mcp/commit/90a8c858d64564d68e3997af67711cb815327633) Thanks [@tufantunc](https://github.com/tufantunc)! - Update @modelcontextprotocol/sdk to ^1.30.0 and enable DNS rebinding protection
  on the HTTP transport.

  The dependency was pinned to `~1.17.5`, a range that could never receive fixes
  for three advisories against it: cross-client data leak via shared
  server/transport reuse (GHSA-345p-7cg4-v4c7), DNS rebinding protection not
  enabled by default (GHSA-w48q-cv73-mx4w), and a ReDoS (GHSA-8r9q-7v3j-jr4g).

  The HTTP transport now validates the Host header. A page the user visits can
  make their browser POST to a localhost server, and the bearer token does not
  help if the browser is tricked into attaching it — checking Host is what stops
  it. Defaults to the bind address plus localhost; override with `--allowedHosts`
  when running behind a reverse proxy that presents a different hostname.
