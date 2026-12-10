import type {
  CallToolResult,
  McpServer,
  RegisteredTool,
  ServerContext,
  ToolAnnotations,
} from '@modelcontextprotocol/server';
import type { z } from 'zod';
import { ApprovalPendingError } from './pipeline.js';

type RawShape = Record<string, z.ZodType>;

/** The `registerTool` config keys the gated tools use; an unknown key is a compile error. */
interface GatedToolConfig<S extends RawShape> {
  title?: string;
  description?: string;
  inputSchema?: S;
  annotations?: ToolAnnotations;
}

/** A tool handler: a tool result, never `input_required`, which only the gate produces. */
type GatedToolHandler<S extends RawShape> = (
  args: z.infer<z.ZodObject<S>>,
  ctx: ServerContext,
) => CallToolResult | Promise<CallToolResult>;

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
 * The config and the handler are typed here, so a misspelled config key, a
 * handler argument that is not in `inputSchema`, or a handler that returns
 * something other than a tool result fails to compile. The one cast is on the
 * wrapper handed to `registerTool`: its callback type is a conditional on the
 * schema, which TypeScript cannot resolve for a generic `S`.
 */
export function gatedTool<S extends RawShape>(
  server: McpServer,
  name: string,
  config: GatedToolConfig<S>,
  callback: GatedToolHandler<S>,
): RegisteredTool {
  const handler = async (args: z.infer<z.ZodObject<S>>, ctx: ServerContext) => {
    try {
      return await callback(args, ctx);
    } catch (error) {
      if (error instanceof ApprovalPendingError) return error.result;
      throw error;
    }
  };
  // The raw-shape overload, named explicitly so `config` is checked against it.
  return server.registerTool<S>(name, config, handler as never);
}
