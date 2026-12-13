import { describe, it, expect } from 'vitest';
import { tracesUrl } from '../../src/observability/tracer.js';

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
