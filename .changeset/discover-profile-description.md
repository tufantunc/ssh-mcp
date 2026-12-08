---
"ssh-mcp": minor
---

`list-connections` and `ssh://connections` now show a profile's `workdir` when one is set (`ssh://connections/{profile}` already did). Add an optional single-line `description` to `[[profiles]]`. Clients can read the note in `list-connections`, `ssh://connections`, and `ssh://connections/{profile}`. After a config reload, the next discovery call shows the updated note without reconnecting.
