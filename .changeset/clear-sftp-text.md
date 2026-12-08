---
"ssh-mcp": patch
---

`sftp-download` now says when a file is not plain UTF-8 text. The contents are returned as before, with bytes that are not UTF-8 shown as U+FFFD, and the result ends with `[not plain UTF-8 text: ...]` naming what was found (invalid UTF-8, NUL bytes). The tool's description says the same and points to `sftp-download-file` for a byte-exact copy.
