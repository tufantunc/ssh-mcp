import {
  SdkError,
  SdkErrorCode,
  inputRequired,
  inputResponse,
  type InputRequiredResult,
  type McpServer,
  type ServerContext,
} from '@modelcontextprotocol/server';
import type { PolicyEvaluation } from '../types.js';
import {
  APPROVAL_STATE_TTL_SECONDS,
  declaresFormElicitation,
  isModernRequest,
  type ApprovalFingerprint,
  type ApprovalState,
  type ApprovalStatePayload,
} from './approval-state.js';

export interface ApprovalResult {
  approved: boolean;
  approver?: string;
  /**
   * Set when the client could not be asked at all, as opposed to being asked
   * and saying no. Both deny the command; only one of them is the user's doing,
   * and telling the reader they declined something they never saw sends them
   * looking in the wrong place.
   */
  unavailable?: string;
}

/** The gate has asked and the handler must return this to the client. */
export interface ApprovalPendingResult {
  pending: InputRequiredResult;
}

/** What the gate needs to bind an approval to the call it was asked for. */
export interface ApprovalRequest {
  state: ApprovalState;
  fingerprint: ApprovalFingerprint;
  generation: number;
}

/**
 * How long a person has to read a destructive command and decide.
 *
 * Explicit because the SDK's DEFAULT_REQUEST_TIMEOUT_MSEC is 60 seconds, and
 * inheriting it here set a human's reading time from a default chosen for
 * machine round trips. An operator who stepped away, or who was working out an
 * unfamiliar dialog, had the request expire underneath them and the command
 * refused (#91).
 *
 * Ten minutes is long enough to be interrupted and come back, and still bounded
 * so a client that never answers cannot pin a tool call open forever. The
 * 2026-07-28 path has the same budget: this is its requestState TTL.
 */
export const APPROVAL_TIMEOUT_MS = APPROVAL_STATE_TTL_SECONDS * 1000;

/**
 * `confirm` is deliberately not required. The protocol already carries the
 * decision in `action`, where accept and decline are distinct results, so
 * requiring a boolean on top asked the user to say the same thing twice — and
 * clients render a required boolean as a checkbox beside the accept/decline
 * row. Choosing Accept without ticking it submits a form missing a required
 * field, so the client can produce no valid result and sends `cancel`, which
 * arrived here as "User did not approve this command". The user picked Approve
 * and was told they had declined (#91).
 */
const APPROVAL_SCHEMA = {
  type: 'object' as const,
  properties: {
    confirm: {
      type: 'boolean' as const,
      title: 'Approve this command?',
    },
  },
};

/**
 * Ask the MCP client to confirm a destructive or privileged command.
 *
 * On a 2025-era connection this uses the SDK's typed `Server.elicitInput()`,
 * exactly as before. On a 2026-07-28 request it returns `inputRequired`, with
 * the answer tied to the exact call through a single-use `requestState`; see
 * `approval-state.ts`.
 *
 * Fails closed: any error (client without elicitation support, transport
 * failure, timeout, malformed reply, expired or replayed state) denies the
 * command. The failure is logged, because a gate that always denies for an
 * unnoticed reason is its own kind of outage.
 */
export async function requestApproval(
  server: McpServer,
  ctx: ServerContext,
  command: string,
  profileName: string,
  evaluation: PolicyEvaluation,
  approval: ApprovalRequest,
): Promise<ApprovalResult | ApprovalPendingResult> {
  const message = `Confirm ${evaluation.commandClass} command on "${profileName}":\n\n${command}`;

  if (isModernRequest(ctx)) {
    return requestModernApproval(ctx, message, approval);
  }

  try {
    const result = await server.server.elicitInput(
      { message, requestedSchema: APPROVAL_SCHEMA },
      { timeout: APPROVAL_TIMEOUT_MS },
    );

    return answerOf(result.action, result.content);
  } catch (err) {
    const timedOut = err instanceof SdkError && err.code === SdkErrorCode.RequestTimeout;
    const cause = err instanceof Error ? err.message : String(err);

    // stderr still gets it for the operator's logs, but it cannot be the only
    // copy: for a stdio MCP server that is a client log file nobody reads, so
    // the caller gets the diagnosis too and can put it in front of the user.
    console.error(
      `Approval request failed for ${evaluation.commandClass} command on "${profileName}" — denying. ` +
      `${timedOut ? `No answer within ${APPROVAL_TIMEOUT_MS / 1000}s.` : 'Does this client support elicitation?'} ` +
      `Cause: ${cause}`,
    );

    // Naming the cause rather than guessing at it. This message was introduced
    // to stop APPROVAL_DENIED covering two different failures, and then led with
    // "a client without elicitation support" for every error the catch saw,
    // timeouts included — the same defect, inside its own fix.
    return {
      approved: false,
      unavailable: timedOut
        ? `no answer arrived within ${APPROVAL_TIMEOUT_MS / 1000}s, so it was refused rather than left ` +
          `pending. The prompt may still be open in your client; approve the command again once you are ` +
          `ready to answer it.`
        : `this MCP client could not be asked to approve it. The likely cause is a client without ` +
          `elicitation support; a transport failure or a malformed reply does the same. Approval fails ` +
          `closed, so the command was refused rather than run. Underlying error: ${cause}`,
    };
  }
}

/**
 * The 2026-07-28 half of the gate.
 *
 * The SDK turns an `input_required` result for a client whose envelope did not
 * declare elicitation into a `-32021` error, after the handler returns. The
 * capability is checked here first, so that refusal goes through the pipeline
 * and its audit like any other (see `declaresFormElicitation`).
 */
async function requestModernApproval(
  ctx: ServerContext,
  message: string,
  approval: ApprovalRequest,
): Promise<ApprovalResult | ApprovalPendingResult> {
  if (!declaresFormElicitation(ctx)) {
    return {
      approved: false,
      unavailable:
        'this MCP client did not declare form elicitation in its 2026-07-28 request, so the approval ' +
        'prompt cannot cross the transport. Approval fails closed, so the command was refused rather ' +
        'than run. Underlying cause: the request envelope carries no form elicitation capability.',
    };
  }

  const verified = ctx.mcpReq.requestState<ApprovalStatePayload>();
  if (verified === undefined) {
    return promptFor(ctx, message, approval);
  }
  if (typeof verified !== 'object' || typeof verified.n !== 'string') {
    return {
      approved: false,
      unavailable:
        'the approval requestState could not be verified, so the command was refused. Retry the command ' +
        'to be asked again.',
    };
  }

  const response = inputResponse(ctx.mcpReq.inputResponses, 'approval');

  // Some peers wrap an embedded response as `{ method, result }`. The SDK drops
  // those entries and names them here; that is a client that answered in a shape
  // we cannot read, not an answer that never came. Re-issue the question without
  // consuming the old state, rather than burning the approval and denying.
  if (response.kind === 'missing' && (ctx.mcpReq.droppedInputResponseKeys ?? []).includes('approval')) {
    return promptFor(ctx, message, approval);
  }

  const consumed = approval.state.consume(
    verified.n,
    approval.fingerprint,
    approval.generation,
  );

  switch (consumed.outcome) {
    case 'ok':
      break;
    case 'mismatch':
      // The retry is a different call from the one the user was shown. Ask
      // about this one; never apply the earlier answer to it.
      return promptFor(ctx, message, approval);
    case 'generation':
      return {
        approved: false,
        unavailable:
          'the configuration was reloaded while this approval was pending, so the approval does not ' +
          'carry over to the new rules. Retry the command to be asked again.',
      };
    case 'missing':
      return {
        approved: false,
        unavailable:
          'this approval expired or was already used, so the command was refused. Retry the command ' +
          'to be asked again.',
      };
  }

  if (response.kind !== 'elicit') {
    // Missing, or a sampling or roots result under our key: the client never
    // gave the user's answer, so this is not a decline (#91). The state is
    // spent either way; the retry is asked again from the start.
    return {
      approved: false,
      unavailable:
        'the retry carried no answer to the approval prompt that could be read (an elicitation ' +
        'result under "approval" was expected), so the command was refused rather than run. Retry ' +
        'the command to be asked again.',
    };
  }
  return answerOf(response.action, response.content);
}

/**
 * The user's answer, the same rule for both eras.
 *
 * `action` decides. An explicit `confirm: false` from a client that still sends
 * the field is honoured, because refusing to run on an explicit "no" costs
 * nothing and reading it as approval would be indefensible.
 */
function answerOf(action: string, content: Record<string, unknown> | undefined): ApprovalResult {
  if (action === 'accept' && content?.confirm !== false) {
    return { approved: true, approver: 'mcp-client' };
  }
  return { approved: false };
}

async function promptFor(
  ctx: ServerContext,
  message: string,
  approval: ApprovalRequest,
): Promise<ApprovalResult | ApprovalPendingResult> {
  const state = await approval.state.mint(
    approval.fingerprint,
    approval.generation,
    ctx,
  );
  if (state === undefined) {
    return {
      approved: false,
      unavailable:
        `too many approvals are already pending (max ${approval.state.capacity}); retry the command ` +
        'shortly. Approval fails closed, so the command was refused rather than run.',
    };
  }
  return {
    pending: inputRequired({
      inputRequests: {
        approval: inputRequired.elicit({ message, requestedSchema: APPROVAL_SCHEMA }),
      },
      requestState: state,
    }),
  };
}
