import type { McpServer, ServerContext } from '@modelcontextprotocol/server';
import { ApprovalPendingError } from './pipeline.js';

/**
 * `server.registerTool` with one extra step: when the approval gate returns
 * `inputRequired`, the handler's result is that pending question rather than a
 * tool result.
 *
 * The pipeline signals it by throwing, because the gate sits several frames
 * below the handlers and most of them post-process the result. Catching it in
 * one registration helper keeps that concern out of every handler, and a tool
 * registered without the helper still fails closed: the error surfaces as a
 * tool error instead of the command running.
 */
export function gatedTool(
  server: McpServer,
  name: string,
  config: any,
  callback: (args: any, ctx: ServerContext) => unknown,
): void {
  server.registerTool(name, config, (async (args: any, ctx: ServerContext) => {
    try {
      return await callback(args, ctx);
    } catch (error) {
      if (error instanceof ApprovalPendingError) return error.result;
      throw error;
    }
  }) as any);
}
