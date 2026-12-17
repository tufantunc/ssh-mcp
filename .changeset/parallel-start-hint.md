---
"ssh-mcp": patch
---

The `open-session` and `run-command` descriptions now say how to start one command on several profiles at nearly the same time. `run-command` waits for its command and carries `destructiveHint`, so a client such as Claude Code runs several such calls one after another even when they are sent together; on a slow host (a Dell iDRAC answers `racadm` in about 15 s) two "simultaneous" resets ended up 15 s apart. A background `open-session` returns as soon as its command has started, so opening one per profile back to back starts them about a second apart. The `open-session` description also says that a background session is removed with its output as soon as its command exits, so the outcome of a short command has to be checked with a separate command.
