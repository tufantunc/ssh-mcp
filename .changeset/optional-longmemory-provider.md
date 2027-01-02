---
"ssh-mcp": minor
---

Add an opt-in LongMemory provider adapter. It is disabled by default and loads the optional `longmemory` package lazily through `await import('longmemory')`, so the existing server path and providers are unchanged. The adapter uses only the verified createMemory/ingest/recall/close surface and forwards tenant and user scope.
