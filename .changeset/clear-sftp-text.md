---
"ssh-mcp": patch
---

Reject invalid UTF-8 and NUL-containing inline SFTP downloads instead of returning corrupted text. Direct binary and large file downloads to the existing streaming transfer tool.
