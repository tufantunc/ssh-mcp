---
"ssh-mcp": patch
---

A command is no longer sent again after the host may have started it. When the connection dropped, or the host closed the channel without an answer, the command was sent up to three times although the first copy could already have run. The call now fails and says that the command may have run. Dropbear does this to a command that arrives while another channel is still closing, so a file transfer and closing an interactive session now wait up to a second for the host to close the channel.

Commands behind a bastion (`via`) are now stopped when the server shuts down. The bastion's connection used to close first, before the signals could reach them.
