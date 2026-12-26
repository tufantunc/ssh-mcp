import { describe, it, expect, vi, afterEach } from 'vitest';
import { requestIdOf } from '../../../src/tools/pipeline.js';
import { createHarness } from './harness.js';

/**
 * The `mcpCtx.mcpReq` fields the v2 migration moved. They are typed now, but a path with a
 * fallback (`?? 0`) still compiles when it reads the wrong thing; these tests are what
 * make the request id and the cancellation signal observable.
 */
describe('pipeline context (v2 handler ctx)', () => {
  describe('audit request id', () => {
    let harness: Awaited<ReturnType<typeof createHarness>> | undefined;
    afterEach(async () => { await harness?.close(); harness = undefined; });

    it('is the JSON-RPC id of the tools/call it records', async () => {
      // End to end through a real McpServer: the ids are the ones the server read off
      // the wire, not values this test constructs. A wrong field path would audit every
      // call as 0 (the no-request fallback), which equals neither id.
      harness = await createHarness();
      await harness.client.callTool({ name: 'read-command', arguments: { command: 'ls' } });
      await harness.client.callTool({ name: 'read-command', arguments: { command: 'pwd' } });

      expect(harness.toolCallIds).toHaveLength(2);
      expect(harness.toolCallIds).not.toContain(0);
      expect(harness.auditRecords.map((r) => r.mcpRequestId)).toEqual(harness.toolCallIds);
    });

    it('falls back to 0 only when there is no request at all', () => {
      expect(requestIdOf(undefined)).toBe(0);
    });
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

      await expect(call).rejects.toThrow('cancelled by the test');
      expect(harness.execCalls[0].abortSignal?.aborted).toBe(true);
    });
  });
});
