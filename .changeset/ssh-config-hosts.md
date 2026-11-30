---
"ssh-mcp": minor
---

Profiles can take their host, port, user, key, connect timeout and jump host from `~/.ssh/config` with `sshConfigHost = "<alias>"`. The file is read as data: directives that would run a local command or change how the host is reached (`ProxyCommand`, `Match exec`, `LocalCommand`, …) fail the config load instead of being skipped, `Include` is limited to `~/.ssh` and the directories listed in `[defaults] sshConfigIncludeRoots` (for OrbStack's or Colima's ssh config), and host-key settings in the file are ignored. Group, role and policy stay in `config.toml`.
