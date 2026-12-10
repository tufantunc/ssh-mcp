---
"ssh-mcp": minor
---

Add optional per-profile `sudoKeychainEntry` support, independent of SSH authentication. Each authorized privileged call resolves the configured entry at execution time. The entry takes precedence over `SSH_MCP_<NAME>_SUDO_PASSWORD` and `SSH_MCP_SUDO_PASSWORD`. A lookup failure stops the call before execution. The lookup is bounded and cancellable, and the credential is delivered over non-PTY stdin. Progress and final output use the shared best-effort redactor, whose literal masking requires a complete match of at least four characters.

Adding, rotating, or removing the entry on reload keeps the connection and its sessions open. Removing it restores the per-profile then global sudo environment precedence on the existing connection. If a config reload occurs during a successful lookup, the call is refused with `CONFIG_RELOADED` and audited as a deny. Lookup failures and cancellations report their own errors.

The SSH authentication and sudo paths share `service/account` parsing. SSH authentication keeps its historical component defaults.
