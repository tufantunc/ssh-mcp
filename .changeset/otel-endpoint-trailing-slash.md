---
"ssh-mcp": patch
---

`--otelEndpoint` with a trailing slash (`http://collector:4318/`) no longer exports traces to `//v1/traces`, which a collector answers with a redirect or a 404. An endpoint that already ends in `/v1/traces` is used as it is.
