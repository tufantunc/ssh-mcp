import type { McpServer, ServerContext, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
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
 *
 * The generic mirrors `registerTool`'s raw-shape overload, so the handler's
 * argument object is still inferred from `inputSchema`. Passing `any` here
 * would let a renamed field in a handler compile to `undefined` against a
 * schema that still advertises the old name.
 */
interface GatedToolConfig<S extends Record<string, z.ZodType>> {
  title?: string;
  description?: string;
  inputSchema?: S;
  annotations?: ToolAnnotations;
  [key: string]: unknown;
}

export function gatedTool<S extends Record<string, z.ZodType>>(
  server: McpServer,
  name: string,
  config: GatedToolConfig<S>,
  callback: (args: z.infer<z.ZodObject<S>>, ctx: ServerContext) => unknown,
): void {
  server.registerTool(name, config as any, (async (
    args: z.infer<z.ZodObject<S>>,
    ctx: ServerContext,
  ) => {
    try {
      return await callback(args, ctx);
    } catch (error) {
      if (error instanceof ApprovalPendingError) return error.result;
      throw error;
    }
  }) as any);
}
