---
'ssh-mcp': minor
---

The server now runs on the split v2 MCP SDK (`@modelcontextprotocol/server` for the server and `@modelcontextprotocol/node` for the Streamable HTTP transport) instead of `@modelcontextprotocol/sdk` v1. Behaviour is unchanged: the server still answers the 2025-era `initialize` handshake, still asks for approval with `elicitInput()`, and the audit log, policy, quota and `client-tool` paths are untouched. This is the groundwork for the `2026-07-28` revision; that revision is not offered yet.

Node 18 is no longer supported: the v2 SDK packages require Node 20 or newer. The published Docker image already used Node 22.
