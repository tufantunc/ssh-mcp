import { describe, it, expect, vi, afterEach } from 'vitest';
import { createHarness, type Harness } from './harness.js';

/**
 * The SDK swap moved `_meta.progressToken` from the handler's `extra` to
 * `mcpCtx.mcpReq`, and notifications from `extra.sendNotification` to
 * `mcpCtx.mcpReq.notify()` (`send()` is the request sender in v2). Both were
 * reachable only through the pipeline, so this drives a real tool call and
 * asserts the client receives the notification under the token it sent — not
 * merely that the code compiles.
 */
describe('progress notifications', () => {
  let harness: Harness | undefined;
  afterEach(async () => { await harness?.close(); harness = undefined; });

  function collect(h: Harness): any[] {
    const seen: any[] = [];
    h.client.setNotificationHandler('notifications/progress', (notification) => {
      seen.push(notification.params);
    });
    return seen;
  }

  it('routes the caller token and the exec progress to the client', async () => {
    harness = await createHarness();
    const seen = collect(harness);

    const result = await harness.client.callTool({
      name: 'read-command',
      arguments: { command: 'ls' },
      _meta: { progressToken: 'tok-1' },
    });

    expect(result.isError).toBeFalsy();
    expect(seen).toEqual([
      expect.objectContaining({ progressToken: 'tok-1', progress: 5, message: 'partial output' }),
    ]);
  });

  it('sends none once the request is cancelled', async () => {
    // v1's sendNotification returned early for an aborted request; v2's notify does not,
    // so the guard is ours now. The stub exec reports progress after it is released,
    // which here is after the server has seen the cancel.
    harness = await createHarness();
    const seen = collect(harness);
    const release = harness.holdNextExec();
    const controller = new AbortController();

    const call = harness.client.callTool(
      { name: 'read-command', arguments: { command: 'ls' }, _meta: { progressToken: 'tok-2' } },
      { signal: controller.signal },
    );
    // Observed now: the call rejects as soon as the abort fires, before the waits below.
    const outcome = call.then(() => undefined, (e: Error) => e);
    await vi.waitFor(() => expect(harness!.execCalls).toHaveLength(1));
    controller.abort(new Error('cancelled by the test'));
    await vi.waitFor(() => expect(harness!.execCalls[0].abortSignal?.aborted).toBe(true));
    release();

    expect((await outcome)?.message).toMatch(/cancelled by the test/);
    // Give a notification sent on release the time to cross the in-memory transport.
    await new Promise((r) => setTimeout(r, 20));
    expect(seen).toEqual([]);
  });
});
