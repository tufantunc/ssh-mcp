---
"ssh-mcp": minor
---

The never-allowed write list now refuses writes to `authorized_keys2`, which OpenSSH's default `AuthorizedKeysFile` also reads, and reads a relative or `~` path from the shallowest home directory a host has (`/root`), so a path that climbs out of the home to `/etc/cron` or `/etc/systemd` (`../etc/cron.d/x`, `~/../etc/systemd/system/x.service`) is refused like its absolute spelling. A relative path that climbs to a same-named directory elsewhere (`../etc/systemd/x` after `cd /srv/app/build`) is refused too, with no override; write it with an absolute path. The `authorized_keys` refusal now reads "writing to any user's authorized_keys or authorized_keys2". Thanks to @mrAndreyIsachenko for the report.
