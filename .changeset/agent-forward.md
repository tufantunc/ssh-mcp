---
"ssh-mcp": minor
---

A profile may set `forwardAgent = true` so that `sudo` on the host can check a signature from the local SSH agent. It is off by default and needs `auth = "agent"`. Only `privileged-command` gets the agent, on a connection of its own that is kept for the next one until it has been idle for `connectionIdleReapMs`. The host can list keys and ask for signatures while such a command runs, and cannot add, remove or lock keys.
