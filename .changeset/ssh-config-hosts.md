---
"ssh-mcp": minor
---

Profiles can take their host, port, user, key, connect timeout and jump host from `~/.ssh/config` with `sshConfigHost = "<alias>"`. The file is read as data: directives that would run a local command or change how the host is reached (`ProxyCommand`, `Match exec`, `LocalCommand`, …) stop the profile from loading instead of being skipped, `Include` is limited to `~/.ssh` (so a config that includes a file elsewhere, such as OrbStack's, needs `[defaults] sshConfigPath` pointed at a file that does not), and host-key settings in the file are ignored. Group, role and policy stay in `config.toml`.
