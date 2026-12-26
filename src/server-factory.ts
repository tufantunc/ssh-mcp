import { McpServer } from '@modelcontextprotocol/server';
import type { ConnectionRegistry } from './ssh/connection-registry.js';
import type { PolicyEngine } from './policy/engine.js';
import type { AuditStore } from './audit/store.js';
import type { ToolDeps } from './tools/pipeline.js';
import { registerTools, registerResources } from './tools/registry.js';
import { ApprovalState } from './guard/approval-state.js';
import { ApprovalGrants } from './guard/approval-grants.js';
import { SERVER_VERSION } from './version.js';

/** What every tool layer the factory builds is given, beyond the three core services. */
export type FactoryToolOpts = Omit<
  ToolDeps,
  'server' | 'registry' | 'policy' | 'audit' | 'grants' | 'approvalState'
>;

export interface ServerFactoryDeps {
  registry: ConnectionRegistry;
  policy: PolicyEngine;
  audit: AuditStore;
  tools?: FactoryToolOpts;
}

export interface ServerFactory {
  /** A server with a grant store of its own: one 2025-era HTTP session. */
  perSession(): McpServer;
  /**
   * A server on the process-wide grant store: stdio, and each 2026-07-28 HTTP
   * request. A modern request has no session, so a grant recorded on one
   * request's server has to outlive it for the retry to find it.
   */
  shared(): McpServer;
}

/**
 * Builds the MCP servers for one process.
 *
 * The approval state lives here so the object a server verifies `requestState`
 * with is, by construction, the one its pipeline mints states with. Built
 * separately, a state minted by one would never verify on the other, and every
 * 2026-07-28 approval would be refused.
 */
export function createServerFactory({
  registry, policy, audit, tools = {},
}: ServerFactoryDeps): ServerFactory {
  const approvalState = new ApprovalState();
  // Both read live: a reload changes the TTL, and moves the generation that
  // retires every grant given under the rules before it.
  const sharedGrants = new ApprovalGrants(
    () => registry.currentDefaults().approvalGrantTtlMs,
    () => registry.generation,
  );

  const build = (grants?: ApprovalGrants): McpServer => {
    const server = new McpServer(
      { name: 'SSH MCP Server', version: SERVER_VERSION },
      {
        capabilities: { tools: {}, resources: {} },
        // The approval gate writes the 2025-era path by hand; a legacy handler
        // must never be silently fulfilled through the shim.
        inputRequired: { legacyShim: false },
        requestState: { verify: approvalState.verify },
      },
    );
    registerTools(server, registry, policy, audit, { ...tools, grants, approvalState });
    registerResources(server, registry);
    return server;
  };

  return {
    perSession: () => build(),
    shared: () => build(sharedGrants),
  };
}
