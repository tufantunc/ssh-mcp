---
"ssh-mcp": patch
---

When a command's output passes `commandMaxOutputBytes` (or a profile's `maxOutputBytes`), the result now ends with a line saying how much was dropped and from which end, for example `[output truncated: stdout omitted 282 characters from the start]`, instead of dropping it silently. Commands run inside a `session` are not covered yet.
