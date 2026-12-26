---
"ssh-mcp": patch
---

An idle connection is no longer closed while a call is using it. The idle limit (`connectionIdleReapMs`, 15 minutes by default) was counted from the end of the last command, whatever was running since, so a command or file transfer that crossed it was cut off, and a command approved after it ran on a new connection that nothing closed until the server stopped. A command whose connection drops while it waits for approval now reconnects through the registry, which also makes it work behind a bastion (`via`), where it used to time out.
