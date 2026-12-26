---
"ssh-mcp": patch
---

A command that times out or is cancelled while the host has not yet answered is no longer sent again when that answer is a refusal or a dropped link, and a cancellation takes effect at once instead of waiting for the answer. Closing a connection now waits until such a command has been stopped, and a config reload that closes a connection still being opened ends that call at once instead of leaving it to time out.
