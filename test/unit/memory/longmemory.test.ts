import { describe, expect, it, vi } from 'vitest';
import {
  createLongMemoryProvider,
  isLongMemoryEnabled,
  type LongMemoryProvider,
} from '../../../src/memory/longmemory.js';

function itemsOf(result: unknown): unknown[] {
  const items = (result as { items?: unknown }).items;
  return Array.isArray(items) ? items : [];
}

function contextTextOf(result: unknown): string {
  const context = (result as { context?: { text?: unknown } }).context;
  return typeof context?.text === 'string' ? context.text : '';
}

async function enabledProvider(): Promise<LongMemoryProvider> {
  const memory = await createLongMemoryProvider({
    enabled: true,
    tenant_id: 'acme',
    user_id: 'alice',
  });
  if (!memory) throw new Error('expected an enabled LongMemory provider');
  return memory;
}

describe('LongMemory provider', () => {
  it('stays inert until explicitly enabled', async () => {
    expect(isLongMemoryEnabled()).toBe(false);
    expect(isLongMemoryEnabled({ enabled: false })).toBe(false);
    await expect(createLongMemoryProvider()).resolves.toBeNull();
    await expect(createLongMemoryProvider({ enabled: false })).resolves.toBeNull();
  });

  it('ingests and recalls through the installed longmemory package', async () => {
    const memory = await enabledProvider();
    try {
      // Empty before ingest, so the round trip below cannot pass on stale state.
      const empty = await memory.recall({ text: 'What language?', mode: 'strict' });
      expect(itemsOf(empty)).toHaveLength(0);

      await memory.ingest({ user_id: 'alice', text: 'I prefer TypeScript' });

      const result = await memory.recall({ text: 'What language?', mode: 'strict' });
      expect(itemsOf(result)).not.toHaveLength(0);
      expect(contextTextOf(result)).toContain('I prefer TypeScript');
    } finally {
      await memory.close();
    }
  });

  it('reports the install step when the optional package is missing', async () => {
    vi.resetModules();
    vi.doMock('longmemory', () => {
      throw new Error("Cannot find module 'longmemory'");
    });
    try {
      const fresh = await vi.importActual<typeof import('../../../src/memory/longmemory.js')>(
        '../../../src/memory/longmemory.js',
      );
      await expect(fresh.createLongMemoryProvider({ enabled: true }))
        .rejects.toThrow(/npm install longmemory@2\.1\.6/);
    } finally {
      vi.doUnmock('longmemory');
      vi.resetModules();
    }
  });
});
