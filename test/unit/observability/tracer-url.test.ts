import { describe, it, expect, vi, afterEach } from 'vitest';
import { tracesUrl } from '../../../src/observability/tracer.js';

describe('tracesUrl', () => {
  it('adds the traces path to a base URL', () => {
    expect(tracesUrl('http://collector:4318')).toBe('http://collector:4318/v1/traces');
  });

  it('does not double the slash when the endpoint ends with one', () => {
    expect(tracesUrl('http://collector:4318/')).toBe('http://collector:4318/v1/traces');
    expect(tracesUrl('http://collector:4318///')).toBe('http://collector:4318/v1/traces');
  });

  it('keeps a base path', () => {
    expect(tracesUrl('https://gateway.example/otlp/')).toBe('https://gateway.example/otlp/v1/traces');
  });

  it('does not append the traces path twice', () => {
    expect(tracesUrl('http://collector:4318/v1/traces')).toBe('http://collector:4318/v1/traces');
    expect(tracesUrl('http://collector:4318/v1/traces/')).toBe('http://collector:4318/v1/traces');
  });
});

describe('initTracing exporter URL', () => {
  afterEach(() => {
    vi.doUnmock('@opentelemetry/exporter-trace-otlp-http');
    vi.doUnmock('@opentelemetry/sdk-node');
    vi.resetModules();
  });

  it('hands the exporter the URL tracesUrl builds, not the raw flag value', async () => {
    // `tracesUrl` passing its own tests says nothing about whether `initTracing`
    // calls it; this pins the wiring by capturing what the exporter is built with.
    vi.resetModules();
    const urls: unknown[] = [];
    vi.doMock('@opentelemetry/exporter-trace-otlp-http', () => ({
      OTLPTraceExporter: class {
        constructor(config: { url?: string }) { urls.push(config.url); }
      },
    }));
    vi.doMock('@opentelemetry/sdk-node', () => ({
      NodeSDK: class { start(): void {} },
    }));
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      const { initTracing } = await import('../../../src/observability/tracer.js');
      await initTracing('http://collector:4318/', 'svc');
    } finally {
      spy.mockRestore();
    }

    expect(urls).toEqual(['http://collector:4318/v1/traces']);
  });
});
