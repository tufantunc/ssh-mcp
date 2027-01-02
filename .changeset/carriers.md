---
"ssh-mcp": minor
---

Fix commands that ran without approval behind another program (GHSA-c6jf-wvpc-9rj9, GHSA-cq94-8m24-g3v3, GHSA-f9c2-rh6x-3cgc).

An elevation or a destructive command was classified `safe` when it was handed over by a wrapper the classifier did not list (`prlimit sudo id`), by GNU sed's `e` command, or by an option spelling that PowerShell, docker, systemd-run or nsenter accepts and the classifier did not (`pwsh /enc …`, `docker exec -iu 0`, `systemd-run -pUser=root`).

What changes for you:

- A command behind a known wrapper, sed's `e`, `cmd /c`, PowerShell, `script` or `start-stop-daemon` gets its own class, and the never-allowed list applies to it. So does a command in an `Exec…=` property of `systemd-run`.
- A binary the classifier does not know is `destructive` when it is given a command that elevates, is never allowed, or recursively deletes an absolute path. `docker exec web rm -rf /srv/x` now asks for approval, and an operator on `prod` is refused.
- A program given to PowerShell or `cmd /c` is read as certain behind any word, as one given to `sh -c` was already. `docker exec web cmd /c reboot` is on the never-allowed list, and no approval overrides that.
- A command that `cmd /c` is to take from a variable (`cmd /c %X%`, `cmd /c call %X%`) asks for approval, as `$X` does.
- A variable whose value a program runs is read in front of any command, when the value has more than one word: `PAGER='sudo id' journalctl` is `privileged`. More of them are known, among them `SYSTEMD_PAGER`, `MANPAGER`, `LESSOPEN` and `RSYNC_RSH`. `RSYNC_RSH='ssh -p 2222' rsync …` asks for approval, as `rsync -e 'ssh -p 2222' …` does.
- `sed -f FILE`, `sed "$SCRIPT"` and `s///e` ask for approval, because what they run is not on the command line.
- `powershell WORDS` is read as the command it is, so it asks for approval. A single `.ps1` file is not affected.
- The operands of a reading command behind such a wrapper are no longer taken for commands: `prlimit grep 'sudo id' FILE` is `safe`.
- `podman`, `docker compose run`/`exec` and `docker create` are read like `docker run`: `--privileged` and a root user are `privileged`.
