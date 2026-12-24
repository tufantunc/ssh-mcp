import { trace, type Tracer } from '@opentelemetry/api';

let initialized = false;

const tracer: Tracer = trace.getTracer('ssh-mcp');

export { tracer };

/**
 * The OTLP/HTTP traces URL for `--otelEndpoint`. The flag takes the collector's
 * base URL, so a trailing slash must not leave "//v1/traces" (a collector answers
 * that with a redirect or a 404), and a value that already ends in "/v1/traces"
 * is used as it is.
 */
export function tracesUrl(endpoint: string): string {
  const base = endpoint.replace(/\/+$/, '');
  return base.endsWith('/v1/traces') ? base : `${base}/v1/traces`;
}

export async function initTracing(endpoint: string, serviceName: string): Promise<void> {
  if (initialized) return;
  initialized = true;

  try {
    const { NodeSDK } = await import('@opentelemetry/sdk-node');
    const { OTLPTraceExporter } = await import('@opentelemetry/exporter-trace-otlp-http');
    const { resourceFromAttributes } = await import('@opentelemetry/resources');
    const { ATTR_SERVICE_NAME } = await import('@opentelemetry/semantic-conventions');

    const exporter = new OTLPTraceExporter({ url: tracesUrl(endpoint) });
    const sdk = new NodeSDK({
      resource: resourceFromAttributes({
        [ATTR_SERVICE_NAME]: serviceName,
      }),
      traceExporter: exporter,
      // A signal left out here is not off: NodeSDK configures it from OTEL_* variables
      // and, when those are unset, exports it to http://localhost:4318, an address the
      // operator never gave. Empty lists keep `--otelEndpoint` to traces only.
      logRecordProcessors: [],
      metricReaders: [],
    });

    await sdk.start();
    console.error(`OpenTelemetry tracing enabled: ${endpoint} (service: ${serviceName})`);
  } catch (err) {
    console.error('Failed to initialize OpenTelemetry:', err);
  }
}
