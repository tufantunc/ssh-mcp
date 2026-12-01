import { describe, it, expect, vi, afterEach } from 'vitest';
import { createPipeline } from '../../../src/tools/pipeline.js';
import { createHarness } from './harness.js';

/**
 * The two `ctx.mcpReq` fields the v2 migration moved are typed `any` inside the
 * pipeline, so a renamed or missing property still compiles. These tests are
 * what make the request id and the cancellation signal observable.
 */
describe('pipeline context (v2 handler ctx)', () => {
  it('takes the audit request id from ctx.mcpReq.id, not the old extra.requestId', () => {
    const pipeline = createPipeline({
      server: {} as any, registry: {} as any, policy: {} as any, audit: {} as any,
    });

    expect(pipeline.makeCtx({ mcpReq: { id: 'req-9' } } as any).requestId).toBe('req-9');
    // The old field shape must no longer be read: a stale handler passing it
    // would otherwise keep auditing under the fallback silently.
    expect(pipeline.makeCtx({ requestId: 'old-shape' } as any).requestId).toBe(0);
    expect(pipeline.makeCtx(undefined).requestId).toBe(0);
  });

  describe('cancellation', () => {
    let harness: Awaited<ReturnType<typeof createHarness>> | undefined;
    afterEach(async () => { await harness?.close(); harness = undefined; });

    it('forwards the request signal so a cancelled call aborts on the host', async () => {
      harness = await createHarness();
      const release = harness.holdNextExec();
      const controller = new AbortController();

      const call = harness.client.callTool(
        { name: 'read-command', arguments: { command: 'ls' } },
        { signal: controller.signal },
      );

      await vi.waitFor(() => expect(harness!.execCalls).toHaveLength(1));
      expect(harness.execCalls[0].abortSignal).toBeInstanceOf(AbortSignal);
      expect(harness.execCalls[0].abortSignal?.aborted).toBe(false);

      controller.abort(new Error('cancelled by the test'));
      release();

      await expect(call).rejects.toThrow();
      expect(harness.execCalls[0].abortSignal?.aborted).toBe(true);
    });
  });
});
