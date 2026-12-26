import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { subscribe, unsubscribe } from 'node:diagnostics_channel';
import { createServer, type ClientRequest, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { logs, metrics, trace, type ProxyTracerProvider } from '@opentelemetry/api';

/**
 * `--otelEndpoint` turns on traces, to that endpoint, and nothing else.
 *
 * NodeSDK configures every signal it is not told about from the environment, and with
 * the environment empty that means an OTLP exporter for logs and another for metrics,
 * both aimed at http://localhost:4318: an address the operator never gave. src/ emits
 * neither signal, so the test emits one of each through the global API, which is what
 * a dependency would do.
 *
 * Requests are observed as the process makes them rather than by listening on 4318:
 * that port may be taken by a real collector, and a request to it counts whether or
 * not anything answers.
 */

const REQUEST_START = 'http.client.request.start';

type Flushable = { forceFlush?: () => Promise<void> };

let collector: Server;
let endpoint: string;
let requested: string[];

const onRequest = (message: unknown): void => {
  const { request } = message as { request: ClientRequest };
  requested.push(`${request.protocol}//${request.getHeader('host')}${request.path}`);
};

beforeEach(async () => {
  // Whatever the developer's shell or CI exports must not decide the result.
  for (const name of Object.keys(process.env)) {
    if (name.startsWith('OTEL_')) vi.stubEnv(name, undefined);
  }
  requested = [];
  collector = createServer((req, res) => {
    req.resume();
    req.on('end', () => res.writeHead(200).end());
  });
  await new Promise<void>((resolve) => collector.listen(0, '127.0.0.1', resolve));
  endpoint = `http://127.0.0.1:${(collector.address() as AddressInfo).port}`;
  subscribe(REQUEST_START, onRequest);
});

afterEach(async () => {
  unsubscribe(REQUEST_START, onRequest);
  trace.disable();
  logs.disable();
  metrics.disable();
  vi.unstubAllEnvs();
  collector.closeAllConnections();
  await new Promise((resolve) => collector.close(resolve));
});

/** Start tracing to the collector, emit one of each signal, and flush them all. */
async function emitEverySignal(): Promise<void> {
  // `initialized` is module-level: without this only the first case would start the SDK.
  vi.resetModules();
  const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
  try {
    const { initTracing } = await import('../../../src/observability/tracer.js');
    await initTracing(endpoint, 'svc');
  } finally {
    spy.mockRestore();
  }

  trace.getTracer('dependency').startSpan('span').end();
  logs.getLogger('dependency').emit({ body: 'a log record' });
  metrics.getMeter('dependency').createCounter('counter').add(1);

  // Flushing makes the exporters send now instead of on their timers. A signal with
  // no SDK provider behind it has nothing to flush. A rejection is an export nobody
  // answered, and that request has been recorded by then.
  const tracerProvider = (trace.getTracerProvider() as ProxyTracerProvider).getDelegate();
  await Promise.allSettled([
    (tracerProvider as Flushable).forceFlush?.(),
    (logs.getLoggerProvider() as Flushable).forceFlush?.(),
    (metrics.getMeterProvider() as Flushable).forceFlush?.(),
  ]);
}

describe('initTracing signals', () => {
  // In both cases the trace request doubles as the control: it shows that requests
  // are observed.
  it('sends traces to the given endpoint and no other signal anywhere', async () => {
    await emitEverySignal();

    expect(requested).toEqual([`${endpoint}/v1/traces`]);
  }, 20_000);

  it('does not let OTEL_* variables turn the other signals back on', async () => {
    vi.stubEnv('OTEL_LOGS_EXPORTER', 'otlp');
    vi.stubEnv('OTEL_METRICS_EXPORTER', 'otlp');
    vi.stubEnv('OTEL_NODE_EXPERIMENTAL_SDK_METRICS', 'true');
    vi.stubEnv('OTEL_EXPORTER_OTLP_ENDPOINT', 'http://127.0.0.1:9');

    await emitEverySignal();

    expect(requested).toEqual([`${endpoint}/v1/traces`]);
  }, 20_000);
});
