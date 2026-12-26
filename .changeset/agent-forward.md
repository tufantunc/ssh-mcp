---
"ssh-mcp": minor
---

A profile may set `forwardAgent = true` so that `sudo` on the host can check a signature from the local SSH agent. It is off by default and needs `auth = "agent"`. Only `privileged-command` gets the agent, on a connection opened for that one command and closed after it; the host can list keys and ask for signatures, and cannot add, remove or lock them.
