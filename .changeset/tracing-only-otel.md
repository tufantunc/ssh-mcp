---
"ssh-mcp": patch
---

`--otelEndpoint` now turns on traces only. It also used to register OpenTelemetry log and metric exporters aimed at `http://localhost:4318` (or whatever the standard `OTEL_*` variables named) instead of the endpoint given. ssh-mcp emits neither signal, so by default nothing was sent; a dependency that did would have had its records, with the host and process attributes, exported there. The exception was `OTEL_NODE_EXPERIMENTAL_SDK_METRICS=true`, which had the OpenTelemetry SDK send metrics about itself to that address; those are no longer sent. As a result, `OTEL_LOGS_EXPORTER`, `OTEL_METRICS_EXPORTER` and `OTEL_NODE_EXPERIMENTAL_SDK_METRICS` no longer have any effect.
