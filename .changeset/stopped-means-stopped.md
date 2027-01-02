---
"ssh-mcp": patch
---

A command that times out or is cancelled while the host has not yet answered is no longer sent again when that answer is a refusal or a dropped link, and a cancellation takes effect at once instead of waiting for the answer. Closing a connection (an idle one, on shutdown or by a config reload) now waits until such a command has been stopped, and shutdown takes up to 8 seconds for it instead of 5. Work that was logging in again after a dropped link when its connection is closed ends at once with an error; it no longer waits for the login to time out, and no longer starts on a new connection. A bastion that does not answer a `via` connection is given up on after `connectTimeoutMs`. A call on a connection through a bastion whose link was lost now fails at once and says so, where it waited for `connectTimeoutMs` twice.
