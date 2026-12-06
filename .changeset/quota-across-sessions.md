---
'ssh-mcp': patch
---

Over the HTTP transport, `commandQuotaPerDay` is now counted per profile across every MCP session, as the README describes. Each HTTP session builds its own MCP server, and each one kept its own count, so a new session started the profile's 24-hour window over. stdio is unchanged: it has one session.
