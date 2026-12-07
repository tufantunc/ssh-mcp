---
'ssh-mcp': minor
---

The server now serves protocol revision `2026-07-28` alongside `2025-11-25`. A client that opens with a modern envelope gets `server/discover`, and a destructive or privileged command is now asked about with an `input_required` result instead of a server-to-client elicitation request. The 2025-era path keeps `elicitInput()` unchanged. Clients that pool a stdio server per protocol revision can now share one process.

An approval is bound to the exact call it was asked for. The client receives a signed, single-use nonce in `requestState`; the fingerprint of the tool, profile, command as shown, resource and execution flags stays on the server. The nonce expires after ten minutes, is bound to the request method and, over HTTP, to a hash of the bearer token it authenticated with, and is consumed when the answer arrives. A retry with different arguments gets a new prompt; an expired, replayed or invalidated answer refuses the command. A config reload between prompt and answer invalidates it too.

The pending round is now audited with `decision: require-approval` and no exit code, so a client that never answers leaves a record. A modern client whose request does not declare form elicitation is refused with `APPROVAL_UNAVAILABLE`, audited as before, instead of receiving a result the SDK would reject with `-32021`.

HTTP requests on `2026-07-28` are sessionless by design. Quotas (already process-wide), approval grants and pending approvals are therefore shared across the process for the modern path; the 2025-era sessionful path keeps its current per-session grants. The HMAC key and pending table are per process: a restart or a second instance invalidates pending approvals, which fails closed. At most 1024 approvals may be pending; when the table is full a new prompt is refused with `APPROVAL_UNAVAILABLE` rather than evicting one that may still be open.
