import { describe, it, expect } from 'vitest';
import { createHarness } from './harness.js';

/**
 * The SDK swap moved `_meta.progressToken` from the handler's `extra` to
 * `ctx.mcpReq`, and notifications from `extra.sendNotification` to
 * `ctx.mcpReq.notify()` (`send()` is the request sender in v2). Both were
 * reachable only through the pipeline, so this drives a real tool call and
 * asserts the client receives the notification under the token it sent — not
 * merely that the code compiles.
 */
describe('progress notifications', () => {
  it('routes the caller token and the exec progress to the client', async () => {
    const harness = await createHarness();
    const seen: any[] = [];
    harness.client.setNotificationHandler('notifications/progress', (notification) => {
      seen.push(notification.params);
    });

    const result = await harness.client.callTool({
      name: 'read-command',
      arguments: { command: 'ls' },
      _meta: { progressToken: 'tok-1' },
    });

    expect(result.isError).toBeFalsy();
    expect(seen).toEqual([
      expect.objectContaining({ progressToken: 'tok-1', progress: 5, message: 'partial output' }),
    ]);
    await harness.close();
  });
});
