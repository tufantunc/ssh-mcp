import type { InputRequiredResult, McpServer, ServerContext } from '@modelcontextprotocol/server';
import { tracer } from '../observability/tracer.js';
import type { ConnectionRegistry } from '../ssh/connection-registry.js';
import type { PolicyEngine, PolicyResource } from '../policy/engine.js';
import type { AuditStore } from '../audit/store.js';
import { sanitizeCommand } from '../guard/sanitizer.js';
import { KeychainLookupCancelledError, resolveSudoKeychainPassword } from '../config/credential-resolver.js';
import { OperatorError } from '../errors.js';
import { requestApproval } from '../guard/elicitation.js';
import { ApprovalState } from '../guard/approval-state.js';
import { commandOutput, type ToolResult } from './results.js';
import { CommandQuota } from '../policy/quota.js';
import { formatReadOnlyRejection } from '../policy/classifier.js';
import type { LocalPathContext } from './local-path.js';
import type { ConfigReloader } from '../config/reload.js';
import { ApprovalGrants } from '../guard/approval-grants.js';
import type { CommandResult, ToolContext, PolicyEvaluation, CommandClass } from '../types.js';

/**
 * The JSON-RPC id of the request a tool handler is serving, for the audit record.
 *
 * One place, because two handlers read it and the v2 migration moved it (v1 had
 * `extra.requestId`); a wrong path here does not fail anything, it just audits every
 * call as request 0. `0` stands for "no request", the in-process callers that have none.
 */
export function requestIdOf(mcpCtx: ServerContext | undefined): string | number {
  return mcpCtx?.mcpReq?.id ?? 0;
}

/**
 * What we know about a request while it is being processed, so a failure can be
 * audited truthfully.
 *
 * The catch block of a tool handler is reached by two very different events: a
 * policy denial, and a failure *after* the command was allowed, approved and
 * executed. Recording both as `decision: 'deny'` told an auditor that commands
 * which actually ran on the host had been blocked.
 */
export interface AuditState {
  /** Best-known command string: raw until sanitized, wrapped once wrapped. */
  command: string;
  /** Set once the policy engine actually produced a decision. */
  evaluation?: PolicyEvaluation;
  /**
   * Who approved the call, set as soon as the approval gate names someone. A call that
   * fails after that point (a dropped connection mid-run, the quota) was still approved,
   * and its failure record has to say by whom.
   */
  approver?: string;
}

/** Policy never ran — the input was rejected at the boundary. */
function rejectedEvaluation(commandClass: CommandClass): PolicyEvaluation {
  return { decision: 'deny', commandClass, binary: '', ruleId: 'input-rejected' };
}

/**
 * Carries the policy decision that caused a refusal, so the audit record shows
 * the real rule and class instead of a synthetic placeholder.
 */
export class PolicyRefusedError extends Error {
  constructor(message: string, readonly evaluation: PolicyEvaluation) {
    super(message);
    this.name = 'PolicyRefusedError';
  }
}

/**
 * Thrown when the gate has asked for approval and the handler must hand the
 * question to the client instead of running the command. The registration
 * wrapper (`gatedTool`) turns it into the tool's return value.
 */
export class ApprovalPendingError extends Error {
  constructor(readonly result: InputRequiredResult) {
    super('approval pending');
    this.name = 'ApprovalPendingError';
  }
}

export interface ToolDeps {
  server: McpServer;
  registry: ConnectionRegistry;
  policy: PolicyEngine;
  audit: AuditStore;
  /**
   * Where the streaming SFTP file tools may touch local disk, and which
   * directories they must stay clear of.
   *
   * Optional so the tool layer can be built without it — an unconfigured server
   * still has to answer `tools/list`. Absent, those tools register and refuse,
   * which is the same answer a configured server with no `transferRoot` gives.
   */
  localPath?: LocalPathContext;
  /**
   * The one reloader the server shares across every MCP server it builds. main() always
   * passes it, an unconfigured start included; it is optional only for test harnesses
   * that build the tool layer without one. Absent, `reload-config` still registers and
   * refuses.
   */
  reloader?: ConfigReloader;
  /**
   * The one command quota the server shares across every MCP server it builds. Under
   * HTTP each session gets its own McpServer, and a quota built per server started
   * every new session from zero, so `commandQuotaPerDay` bounded a session rather
   * than the profile. main() always passes it; it is optional only for test harnesses
   * that build a single tool layer, where a quota of its own is the same thing.
   */
  quota?: CommandQuota;
  /**
   * The one approval-grant store the modern per-request servers share. Legacy HTTP
   * keeps its current per-session store (the default when this is absent), and stdio
   * has one server per connection, where the two are the same thing.
   */
  grants?: ApprovalGrants;
  /**
   * The process-wide pending-approval state: signed nonces and the fingerprints they
   * were minted for. It must be the same object the McpServer was given as
   * `requestState.verify`; `createServerFactory` (src/server-factory.ts) builds both
   * from one instance and is how main() makes every server. Absent, the pipeline
   * makes its own, which only a test that drives the pipeline directly wants.
   */
  approvalState?: ApprovalState;
}

/**
 * Builds the audited execution pipeline every tool handler runs through.
 *
 * A factory rather than free functions because the pipeline closes over the
 * server (approval prompts), registry (connections and profiles), policy engine
 * and audit store. Tool groups receive the result and never touch those four
 * directly, so there is exactly one path from caller input to a remote command.
 */
/**
 * Under `approvalPolicy = "client-tool"`, the tools whose call is itself the approval.
 *
 * Each one does one gated kind of thing, and the client is expected to ask before each
 * call: a user who keeps "ask" on these tools in their client approves every gated call
 * there. What the client's prompt shows is the tool's arguments: the command for the two
 * shell tools, the paths for the transfers. Left out on purpose:
 *
 *  - `run-command`, `read-command` and a background `open-session`: they carry commands of
 *    every class, so a user who always-allows them for the safe ones would be approving
 *    everything. A gated command there is refused and pointed at `destructive-command`.
 *  - `sftp-download`: annotated read-only, which clients take as a reason not to ask.
 *  - `signal-process`, `sftp-list`: they do not reach the gate under the default rules.
 *
 * An interactive `open-session` is consent as well (`clientConsentCovers`): it runs no
 * command, and its prompt shows what it opens.
 *
 * An explicit list rather than "every tool but run-command", so that a tool added later
 * is refused at the gate until someone decides its prompt is enough.
 */
export const CLIENT_CONSENT_TOOLS: ReadonlySet<string> = new Set([
  'destructive-command',
  'privileged-command',
  'sftp-upload',
  'sftp-upload-file',
  'sftp-download-file',
]);

/** The tool that runs gated shell commands under client-tool, and only there. */
const CLIENT_TOOL_SHELL = 'destructive-command';
/** Tools whose arguments `destructive-command` takes as they are. */
const SHELL_TOOLS: ReadonlySet<string> = new Set(['run-command', 'read-command']);

/** Whether the client's prompt for this call is the approval for it under client-tool. */
function clientConsentCovers(toolName: string, synthetic: boolean): boolean {
  return CLIENT_CONSENT_TOOLS.has(toolName) || (toolName === 'open-session' && synthetic);
}

/** The audit `approver` for a call approved by the client's own tool-call prompt. */
export const CLIENT_TOOL_APPROVER = 'client-tool-consent';

/**
 * The CONFIG_RELOADED refusal, audited as a deny under the `config-reloaded` rule. The audit
 * reason is fixed text: the decided evaluation's own may quote the old config.
 */
function reloadRefusal(decided: PolicyEvaluation, why: string, during: string): PolicyRefusedError {
  return new PolicyRefusedError(
    `CONFIG_RELOADED: The configuration was reloaded ${why}; retry the call.`,
    {
      ...decided,
      decision: 'deny',
      ruleId: 'config-reloaded',
      reason: `The configuration was reloaded ${during}; the command was not run.`,
    },
  );
}

export function createPipeline({
  server, registry, policy, audit,
  quota = new CommandQuota(),
  grants: sharedGrants,
  approvalState = new ApprovalState(),
}: ToolDeps) {
  // Both read live: a reload changes the TTL, and moves the generation that retires
  // every grant given under the rules before it.
  const grants = sharedGrants ?? new ApprovalGrants(
    () => registry.currentDefaults().approvalGrantTtlMs,
    () => registry.generation,
  );
  async function resolveConn(profileName?: string) {
    return registry.getOrCreate(profileName);
  }

  async function checkPolicyAndApprove(
    command: string,
    profileName: string,
    acquire: () => ReturnType<typeof resolveConn>,
    toolName: string,
    resource: PolicyResource = {},
    synthetic = false,
    ctx: ServerContext | undefined,
    toolCtx: ToolContext,
    session?: string,
    approvalExtra?: Record<string, unknown>,
  ) {
    const span = tracer.startSpan('policy.evaluate');
    span.setAttribute('tool.name', toolName);
    span.setAttribute('ssh.profile', profileName);
    try {
      // Captured before resolving the connection: a reload from here on means the
      // decision below may have been made under rules that are no longer the live ones,
      // or against a connection the reload has since closed.
      const genAtEval = registry.generation;
      const conn = await acquire();
      // Read before evaluating: a reload swaps conn.profile in place, and which gate
      // applies has to follow the rules the evaluation was made under.
      const approvalPolicyAtEval = conn.profile.approvalPolicy;
      // destructive-command exists for every installation, and a rule written for
      // run-command (OPA's `input.action.tool`, a client's per-tool permission) does not
      // match it. Outside client-tool it runs nothing, and OPA is never asked about it.
      if (toolName === CLIENT_TOOL_SHELL && approvalPolicyAtEval !== 'client-tool') {
        throw new PolicyRefusedError(
          `CLIENT_TOOL_ONLY: ${CLIENT_TOOL_SHELL} runs commands only on a profile with approvalPolicy = ` +
          `"client-tool", and profile "${conn.profile.name}" uses "${approvalPolicyAtEval}". ` +
          'Call run-command with the same arguments instead.',
          {
            ...policy.evaluate(command, conn.profile, resource),
            decision: 'deny',
            ruleId: 'client-tool-only',
            reason: `${CLIENT_TOOL_SHELL} is only for profiles with approvalPolicy = "client-tool".`,
          },
        );
      }
      const evaluation = await policy.evaluateWithOpa(command, conn.profile, toolName, resource);
      span.setAttribute('policy.decision', evaluation.decision);
      span.setAttribute('command.class', evaluation.commandClass);
      span.setAttribute('command.binary', evaluation.binary);

      if (evaluation.decision === 'deny') {
        throw new PolicyRefusedError(
          `POLICY_DENIED: ${evaluation.reason || 'Command not allowed'}`,
          evaluation,
        );
      }

      if (evaluation.decision === 'require-approval' && approvalPolicyAtEval === 'client-tool') {
        // No elicitation: the approval is the client's consent prompt for this tool
        // call, which the user answered before the call reached us. That only holds
        // for a tool that does one gated thing (CLIENT_CONSENT_TOOLS).
        if (!clientConsentCovers(toolName, synthetic)) {
          span.setAttribute('policy.approval', 'client-tool-refused');
          throw new PolicyRefusedError(
            `APPROVAL_VIA_TOOL: profile "${conn.profile.name}" uses approvalPolicy = "client-tool", so ` +
            `${evaluation.commandClass} commands are not run from ${toolName}. ` +
            (SHELL_TOOLS.has(toolName)
              ? `Call ${CLIENT_TOOL_SHELL} with the same arguments instead; your MCP client asks the user to ` +
                'approve that tool call, and that answer is the approval.'
              : `The client's approval of a ${toolName} call is not taken as approval under this policy; run ` +
                `a shell command with ${CLIENT_TOOL_SHELL}, or use a profile with another approvalPolicy.`),
            { ...evaluation, decision: 'deny', ruleId: 'approval-via-tool' },
          );
        }
        span.setAttribute('policy.approval', 'client-tool');
        if (registry.generation !== genAtEval) {
          // Consent was given under rules that are no longer live.
          const recheck = await recheckAfterReload(conn, command, toolName, resource, evaluation, 'client-consent');
          return { conn, evaluation: recheck.evaluation, approver: CLIENT_TOOL_APPROVER };
        }
        return { conn, evaluation, approver: CLIENT_TOOL_APPROVER };
      }

      if (evaluation.decision === 'require-approval') {
        // A live grant from an earlier explicit approval of this exact command.
        if (grants.has(conn.profile.name, command, evaluation.commandClass)) {
          span.setAttribute('policy.grant', 'reused');
          if (registry.generation !== genAtEval) {
            // The grant is current, but the evaluation that led here is not.
            const recheck = await recheckAfterReload(conn, command, toolName, resource, evaluation, 'decision');
            return { conn, evaluation: recheck.evaluation, approver: undefined };
          }
          return { conn, evaluation, approver: 'jit-grant' };
        }

        const approval = await requestApproval(
          server,
          ctx as ServerContext,
          command,
          conn.profile.name,
          evaluation,
          {
            state: approvalState,
            generation: genAtEval,
            fingerprint: {
              tool: toolName,
              profile: conn.profile.name,
              command,
              resource,
              session,
              extra: approvalExtra,
            },
          },
        );
        if ('pending' in approval) {
          await auditPending(toolCtx, conn.profile.name, command, evaluation);
          throw new ApprovalPendingError(approval.pending);
        }
        if (!approval.approved) {
          // Two different failures used to share one message. "User did not
          // approve" is true when the user declined and a lie when the client
          // could not be asked, and the reader cannot tell which they got (#91).
          throw new PolicyRefusedError(
            approval.unavailable
              ? `APPROVAL_UNAVAILABLE: ${approval.unavailable}`
              : 'APPROVAL_DENIED: User did not approve this command',
            evaluation,
          );
        }
        // Each grant is tagged with the generation its decision was checked under, not
        // the one current when it is written: a reload landing in between then leaves a
        // grant that never counts.
        if (registry.generation !== genAtEval) {
          const recheck = await recheckAfterReload(conn, command, toolName, resource, evaluation, 'approval');
          grants.record(conn.profile.name, command, evaluation.commandClass, { generation: recheck.generation });
          return { conn, evaluation: recheck.evaluation, approver: approval.approver };
        }
        grants.record(conn.profile.name, command, evaluation.commandClass, { generation: genAtEval });
        return { conn, evaluation, approver: approval.approver };
      }

      if (registry.generation !== genAtEval) {
        const recheck = await recheckAfterReload(conn, command, toolName, resource, evaluation, 'decision');
        return { conn, evaluation: recheck.evaluation, approver: undefined };
      }
      return { conn, evaluation, approver: undefined };
    } finally {
      span.end();
    }
  }

  /**
   * The config was reloaded after the decision in hand was made: while the connection was
   * resolved or the policy evaluated (`'decision'`), or while a human was deciding
   * (`'approval'`). The decision was made under the old rules, so it stands only if the
   * command still runs on the same connection, and the new evaluation, against the
   * profile as swapped in and the rules as replaced, would lead to the same thing:
   *
   * - after an approval, `allow`, or `require-approval` again, for the class the human
   *   approved: the new rules would still have put this same decision to them;
   * - after an `allow` or a reused grant, `allow` for the same class. A decision nobody
   *   was asked about is not carried over to rules that would now ask, or refuse;
   * - after the client's prompt under client-tool (`'client-consent'`), `allow` or
   *   `require-approval` for the same class, and only while the profile still uses
   *   client-tool: under any other policy that prompt is not an approval.
   *
   * Whatever the kind, `destructive-command` stands only on a profile that still uses
   * client-tool, the one policy it runs anything under.
   *
   * Anything else refuses with `config-reloaded` rather than prompting again: a second
   * prompt for a call already in flight is a surprise, and a retry asks under the new
   * rules from the start. Returns the new evaluation, which is what the audit records,
   * and the generation it was checked under, which is what a grant is tagged with.
   */
  async function recheckAfterReload(
    conn: Awaited<ReturnType<typeof resolveConn>>,
    command: string,
    toolName: string,
    resource: PolicyResource,
    decided: PolicyEvaluation,
    after: 'approval' | 'decision' | 'client-consent',
  ): Promise<{ evaluation: PolicyEvaluation; generation: number }> {
    const refuse = (): never => {
      throw reloadRefusal(
        decided,
        after === 'approval'
          ? 'while this command awaited approval, and the approval does not carry over to the new rules'
          : after === 'client-consent'
            ? "while this command was being checked, and the client's approval of the tool call does not carry over to the new rules"
            : 'while this command was being checked, and the decision does not carry over to the new rules',
        after === 'approval' ? 'while waiting for approval' : 'while the command was being checked',
      );
    };

    // Still stored means applyConfig swapped its profile in place; gone means the reload
    // closed it (profile removed, connection fields changed, bastion closing), and any
    // connection a retry reaches is not the one the decision was made for.
    if (!registry.liveConnections().includes(conn)) refuse();

    const genAtRecheck = registry.generation;
    const current = await policy.evaluateWithOpa(command, conn.profile, toolName, resource);
    // Another reload during the re-evaluation: this one is stale too.
    if (registry.generation !== genAtRecheck) refuse();
    // The client's prompt is the approval only under client-tool, and destructive-command
    // runs nothing outside it: either way the new rules must still be client-tool.
    if ((after === 'client-consent' || toolName === CLIENT_TOOL_SHELL) && conn.profile.approvalPolicy !== 'client-tool') {
      refuse();
    }
    const accepted = after === 'decision'
      ? current.decision === 'allow'
      : current.decision === 'allow' || current.decision === 'require-approval';
    if (!accepted) refuse();
    if (current.commandClass !== decided.commandClass) refuse();
    return { evaluation: current, generation: genAtRecheck };
  }

  /**
   * The record for a gated command that was asked about but not answered yet.
   *
   * Without it, a client that receives `input_required` and never comes back
   * leaves no trace that a destructive command was requested. There is no exit
   * code and no approver: nothing ran and nobody has said yes.
   */
  async function auditPending(
    ctx: ToolContext,
    profileName: string,
    command: string,
    evaluation: PolicyEvaluation,
  ) {
    await auditResult(ctx, profileName, command, evaluation, undefined);
  }

  async function auditResult(
    ctx: ToolContext,
    profileName: string,
    command: string,
    evaluation: PolicyEvaluation,
    /** Absent for a pending round: nothing ran, so there is no result to record. */
    result: CommandResult | { error: string } | undefined,
    approver?: string,
  ) {
    await audit.record({
      mcpRequestId: ctx.requestId,
      profile: profileName,
      // Looked up without throwing. This used to be `registry.getProfile(profileName).user`,
      // which throws for exactly the reason the tool call is being audited as a failure —
      // an unconfigured server, or a profile name that does not exist — and `auditFailure`
      // swallows that by design. The record the operator most needs was the one record that
      // could not be written.
      user: profileUser(profileName),
      command,
      commandClass: evaluation.commandClass,
      binary: evaluation.binary,
      decision: evaluation.decision,
      ruleId: evaluation.ruleId,
      exitCode: result && 'exitCode' in result ? result.exitCode : undefined,
      durationMs: result && 'durationMs' in result ? result.durationMs : undefined,
      error: result && 'error' in result ? result.error : undefined,
      approver,
    });
  }

  function makeCtx(mcpCtx: ServerContext | undefined, profile?: string, session?: string): ToolContext {
    return { requestId: requestIdOf(mcpCtx), profile, session };
  }

  /**
   * Audit a failed tool call with the real policy decision when there was one.
   *
   * Never throws: an audit write error must not replace the error the caller
   * actually needs to see (and on the success path, must not make an agent
   * think a non-idempotent command failed after it already ran).
   */
  async function auditFailure(
    ctx: ToolContext,
    profileName: string,
    state: AuditState,
    failureClass: CommandClass,
    err: any,
  ): Promise<void> {
    const evaluation = (err instanceof PolicyRefusedError ? err.evaluation : undefined)
      ?? state.evaluation
      ?? rejectedEvaluation(failureClass);
    try {
      await auditResult(ctx, profileName, state.command, evaluation, {
        error: err?.message ?? String(err),
      }, state.approver);
    } catch (auditErr) {
      console.error('Audit write failed while recording a tool failure:', auditErr);
    }
  }

  function defaultProfileName(profile?: string): string {
    return profile || registry.getProfile().name;
  }

  /** The profile's SSH user, or a placeholder — never throws, so an audit write cannot fail. */
  function profileUser(profileName: string): string {
    return registry.listAllProfiles().find((p) => p.name === profileName)?.user ?? '(unresolved)';
  }

  function makeProgressSender(mcpCtx: ServerContext | undefined): ((bytes: number, tail: string) => void) | undefined {
    const token = mcpCtx?.mcpReq?._meta?.progressToken;
    if (!mcpCtx || token === undefined) return undefined;
    const { signal, notify } = mcpCtx.mcpReq;
    return (bytes, tail) => {
      // v1's sendNotification dropped a notification for a cancelled request; v2's
      // notify does not, so output that arrives after a cancel would still stream.
      if (signal.aborted) return;
      notify({
        method: 'notifications/progress',
        params: { progressToken: token, progress: bytes, message: tail },
      }).catch(() => {});
    };
  }

  interface RunContext {
    conn: Awaited<ReturnType<typeof resolveConn>>;
    /** Sanitized (and wrapped, where applicable) command actually being run. */
    command: string;
    profileName: string;
    /**
     * The decision the call was allowed and approved under, handed down because the
     * sudo credential lookup awaits after the gate and a reload there must be
     * refused against this evaluation (the `config-reloaded` audit rule), not a
     * fresh one.
     */
    evaluation: PolicyEvaluation;
    onProgress?: (bytes: number, tail: string) => void;
    abortSignal?: AbortSignal;
    /**
     * Append detail that only exists once the operation has started, so the
     * audit record describes what actually happened.
     *
     * The streaming SFTP tools are why this exists (#207). Their local path can
     * only be resolved by touching the filesystem — creating a staged `.part`,
     * and answering "does this exist?" through the error it returns — and doing
     * that before the policy decision hands those effects to a caller who is
     * about to be denied. So the resolved local path is not available when
     * policy runs, and the audit record still has to name it.
     *
     * Append-only, and enforced rather than documented: the refined string must
     * start with the exact string policy evaluated and the approver saw. That
     * keeps this from being a way to audit a different operation than the one
     * that was authorized — the subject can be elaborated, never replaced.
     */
    refineCommand: (command: string) => void;
  }

  interface AuditedOpts {
    toolName: string;
    /** Class recorded when a failure happens before policy produced a decision. */
    failureClass: CommandClass;
    profile?: string;
    session?: string;
    /**
     * The SDK's context for the request being served. Called `mcpCtx` in every handler,
     * so `ctx` stays free for this module's ToolContext and the transfer tools'
     * LocalPathContext.
     */
    mcpCtx: ServerContext | undefined;
    /** Reject anything the policy engine did not classify as this. */
    enforceClass?: CommandClass;
    /**
     * Synthetic commands (`sftp:upload …`, `kill -TERM …`, `session:open …`)
     * are built by us, not the caller, so they skip caller-input sanitization.
     */
    synthetic?: boolean;
    /** Extra check on the sanitized command before policy evaluation. */
    preCheck?: (cleanCmd: string) => void;
    /** Rewrite what policy evaluates and what runs (the sudo wrapper). */
    wrap?: (cleanCmd: string) => string;
    /**
     * What the call acts on beyond its command string — its remote path, for the SFTP
     * tools. Forwarded whole to the policy engine, so `[policy].denylist` is tested
     * against it as well as against the command string, which for these tools is one we
     * compose, and OPA's `resource` gains it (#230).
     */
    resource?: PolicyResource;
    /**
     * Execution flags that change what runs but are not in the prompt text, so
     * the approval fingerprint can bind them too (`tty`, `ttlMs`).
     */
    approvalExtra?: Record<string, unknown>;
  }

  /**
   * The one place the sanitize → policy → approve → run → audit pipeline lives.
   *
   * Five of the six audited handlers used to inline their own copy of this, and
   * they had already drifted apart: one dropped abort/progress support, one
   * audited a different command string on success than on failure, one carried
   * a dead `?? command` fallback. Every audit-semantics fix had to be made six
   * times, so they were never all correct at once.
   */
  async function runAudited(
    command: string,
    opts: AuditedOpts,
    run: (rt: RunContext) => Promise<{ audited: CommandResult; output: ToolResult }>,
  ): Promise<ToolResult> {
    const ctx = makeCtx(opts.mcpCtx, opts.profile, opts.session);
    const onProgress = makeProgressSender(opts.mcpCtx);
    const abortSignal = opts.mcpCtx?.mcpReq?.signal;

    // Named before the try because `auditFailure` needs something to file the record
    // under even when resolution itself is what failed. Reassigned to the resolved name as
    // the first statement inside, so the quota key and the audit record are unchanged on
    // every path that gets that far.
    let profileName = opts.profile ?? '(default)';

    // Profile resolution and sanitization both run inside the try, so a rejected call
    // still leaves an audit trail — a client probing with malformed payloads, or probing
    // a server that has no config at all, used to leave none. The unconfigured refusal
    // reaches this the same way a bad command does.
    const state: AuditState = { command };
    // Held to the end of the call, so the idle reaper leaves the connection alone while a
    // human is asked and while the command runs.
    let release = () => {};
    const acquire = async () => {
      const resolved = await resolveConn(profileName);
      release();
      release = resolved.hold();
      return resolved;
    };
    try {
      profileName = defaultProfileName(opts.profile);
      const profile = registry.getProfile(profileName);
      let effective = opts.synthetic ? command : sanitizeCommand(command, profile.maxChars);
      state.command = effective;

      opts.preCheck?.(effective);

      if (opts.wrap) {
        effective = opts.wrap(effective);
        state.command = effective;
      }

      const { conn: decidedOn, evaluation, approver } = await checkPolicyAndApprove(
        effective, profileName, acquire, opts.toolName, opts.resource, opts.synthetic ?? false,
        opts.mcpCtx, ctx, opts.session, opts.approvalExtra,
      );
      state.evaluation = evaluation;
      state.approver = approver;

      if (opts.enforceClass && evaluation.commandClass !== opts.enforceClass) {
        // A command that fell to `safe` because a reader was refused read-only —
        // its grammar rejected an argv word, or the command carries a shell
        // metacharacter — is one spelling away from the class this tool demands.
        // Say which word or character, or the caller only learns that the tool
        // refused it, not why the reader that ran the exact same binary would
        // not have.
        const rejectionSuffix = evaluation.readOnlyRejection
          ? ` ${formatReadOnlyRejection(evaluation.readOnlyRejection)}`
          : '';
        throw new Error(
          `${opts.toolName} only accepts ${opts.enforceClass} commands, got: ${evaluation.commandClass}${rejectionSuffix}`,
        );
      }

      // Counted after the policy allowed it and before it runs: a denied
      // command should not burn quota, and an allowed one should be counted
      // even if it later fails on the host — the work was still spent. The limit is
      // read from the connection's live profile, not the one captured above: a reload
      // during the policy or approval await swaps it in place.
      const limit = decidedOn.profile.commandQuotaPerDay;
      const budget = quota.consume(profileName, limit);
      if (!budget.allowed) {
        throw new PolicyRefusedError(
          `QUOTA_EXCEEDED: profile "${profileName}" has used its ${limit} commands ` +
          `for the last 24h. Next slot frees at ${budget.retryAt?.toISOString()}.`,
          { ...evaluation, decision: 'deny', ruleId: 'command-quota' },
        );
      }

      const approved = effective;
      const refineCommand = (refined: string) => {
        if (!refined.startsWith(approved)) {
          throw new Error('Internal: an audited command may only be elaborated, not replaced');
        }
        state.command = refined;
      };

      const conn = decidedOn.isConnected() ? decidedOn : await reconnect(acquire, evaluation);
      const { audited, output } = await run({
        conn, command: effective, profileName, onProgress, abortSignal,
        refineCommand, evaluation,
      });

      // `state.command`, not `effective`: identical unless the handler refined
      // it, and the refinement is exactly what the success record should carry.
      // The failure path below already reads `state`, so the two agree.
      await auditResult(ctx, profileName, state.command, evaluation, audited, approver);
      return output;
    } catch (err: any) {
      // A pending approval is not a failure: nothing ran and nothing was denied.
      // The registration wrapper turns it into the input_required result.
      if (err instanceof ApprovalPendingError) throw err;
      await auditFailure(ctx, profileName, state, opts.failureClass, err);
      throw err;
    } finally {
      release();
    }
  }

  /**
   * The link dropped while the call was being decided. Go back through the registry rather
   * than let the command redial the object in hand: the registry may no longer hold it, and
   * then nothing would ever close the new link, and behind a bastion its channel is dead
   * and cannot be redialled at all.
   */
  async function reconnect(acquire: () => ReturnType<typeof resolveConn>, decided: PolicyEvaluation) {
    const generation = registry.generation;
    const conn = await acquire().catch((err) => {
      refuseIfReloaded(decided, generation, 'reconnect');
      throw err;
    });
    refuseIfReloaded(decided, generation, 'reconnect');
    return conn;
  }

  /**
   * Reconnecting, the keychain lookup and a connection of its own each add an await after
   * the approval gate. Refuse if the config was reloaded meanwhile, instead of applying an
   * old decision to a newly loaded profile. Neither executed nor re-prompted within this
   * call.
   */
  function refuseIfReloaded(
    decided: PolicyEvaluation, generation: number, waitedFor: 'credential' | 'connection' | 'reconnect',
  ): void {
    if (registry.generation === generation) return;
    const [why, during] = {
      credential: [
        'while this command awaited its sudo keychain credential lookup, and the approval',
        'while the sudo credential was being looked up',
      ],
      connection: [
        'while this command awaited its connection, and the approval',
        'while the connection was being opened',
      ],
      reconnect: [
        'while this command was reconnecting, and the decision',
        'while the command was reconnecting',
      ],
    }[waitedFor];
    throw reloadRefusal(decided, `${why} does not carry over to the new rules`, during!);
  }

  /** The same for a privileged command, which a cancelled request ends too. */
  function refuseIfOvertaken(rt: RunContext, generation: number, waitedFor: 'credential' | 'connection'): void {
    refuseIfReloaded(rt.evaluation, generation, waitedFor);
    if (rt.abortSignal?.aborted) throw new Error('Privileged command cancelled before execution.');
  }

  /** Run a command over the connection and report it to the client. */
  function execAndReport(opts: { sudo?: boolean } = {}) {
    return async (rt: RunContext) => {
      if (!opts.sudo || !rt.conn.profile.forwardAgent) return execOver(rt, opts);
      // Taken before connecting: a reload while it dials ends the approval too.
      const generation = registry.generation;
      const conn = await registry.openWithAgent(rt.profileName, rt.abortSignal).catch((err) => {
        // A reload or a cancellation ends the dial with an error of its own; say which it was.
        refuseIfOvertaken(rt, generation, 'connection');
        throw err;
      });
      try {
        refuseIfOvertaken(rt, generation, 'connection');
        const outcome = await execOver({ ...rt, conn }, opts);
        registry.keepWithAgent(conn);
        return outcome;
      } catch (err) {
        // Not awaited: after a timeout it waits seconds for the command to stop.
        void registry.closeWithAgent(conn);
        throw err;
      }
    };
  }

  async function execOver(rt: RunContext, opts: { sudo?: boolean }) {
    const generation = registry.generation;
    // This callback runs only after policy, approval and quota checks. Do
    // not fetch an independent sudo credential when opening the connection.
    const keychainBacked = opts.sudo && rt.conn.profile.sudoKeychainEntry !== undefined;
    // Keychain path only: a profile without the entry keeps exec's own handling
    // of an already-aborted request (its error text and audit record unchanged).
    if (keychainBacked && rt.abortSignal?.aborted) {
      throw new Error('Privileged command cancelled before execution.');
    }
    const sudoPassword = keychainBacked
      ? await resolveSudoKeychainPassword(rt.conn.profile, rt.abortSignal).catch((err) => {
          // A request cancelled while the lookup is pending must settle with the
          // same established outcome as the post-lookup abort check below; the
          // resolver's cancellation sentinel maps to exactly that error.
          if (err instanceof KeychainLookupCancelledError) {
            throw new Error('Privileged command cancelled before execution.');
          }
          throw err;
        })
      : rt.conn.getSudoPassword?.();
    if (keychainBacked && !sudoPassword) {
      // The resolver either returns a password or throws an OperatorError naming
      // the profile and entry; this is the contract's edge, and it fails closed
      // without executing.
      throw new OperatorError(
        `Sudo keychain credential unavailable for profile "${rt.profileName}", ` +
        `entry "${rt.conn.profile.sudoKeychainEntry}".`,
      );
    }
    if (keychainBacked) refuseIfOvertaken(rt, generation, 'credential');
    const sendsPassword = Boolean(opts.sudo && sudoPassword);
    const literalSecrets = sudoPassword ? [sudoPassword] : undefined;
    const audited = await rt.conn.exec(rt.command, {
      stdin: sendsPassword ? sudoPassword + '\n' : undefined,
      // Do not request a PTY for the credential path: terminal echo and line
      // discipline are inappropriate for a password pipe.
      ...(keychainBacked ? { noPty: true } : {}),
      // Upstream's redaction (#354) covers this path end to end: the
      // connection scrubs these literals from the progress tail, and
      // commandOutput below scrubs them from the result.
      onProgress: rt.onProgress,
      literalSecrets,
      abortSignal: rt.abortSignal,
    });
    return { audited, output: commandOutput(audited, { literalSecrets }) };
  }

  return { runAudited, execAndReport, defaultProfileName, makeCtx, auditResult, auditFailure, resolveConn, quota, grants };
}

export type Pipeline = ReturnType<typeof createPipeline>;
