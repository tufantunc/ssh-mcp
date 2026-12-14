---
"ssh-mcp": patch
---

A command run inside a session whose output passes the session buffer (the last 2,097,152 characters) now ends with the same `[output truncated: stdout omitted … characters from the start]` line plain commands have carried since 2.32.0, and what it keeps starts at a whole line. Such a run also no longer waits for its timeout when the shell's working directory is long: the end of the command was missed once the buffer had been trimmed.
