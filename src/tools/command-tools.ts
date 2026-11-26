import type { ServerContext } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { shellSingleQuote } from '../guard/sanitizer.js';
import { TOOL_DESCRIPTIONS as D } from './descriptions.js';
import { commandOutput, textResult } from './results.js';
import { PolicyRefusedError, type ToolDeps, type Pipeline } from './pipeline.js';
import type { CommandResult } from '../types.js';

/** Tools that run a command on the remote host. */
export function registerCommandTools(
  { server, registry, policy }: ToolDeps,
  pipeline: Pipeline,
) {
  const { runAudited, execAndReport, defaultProfileName } = pipeline;

  // ─── read-command ──────────────────────────────────────────────────────
  server.registerTool(
    'read-command',
    {
      description: D["read-command"],
      inputSchema: {
        command: z.string().describe('Read-only shell command (must be in the allowlist)'),
        profile: z.string().optional().describe('Profile name'),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ command, profile }, mcpCtx) => {
      return runAudited(
        command,
        { toolName: 'read-command', failureClass: 'read-only', enforceClass: 'read-only', profile, mcpCtx },
        execAndReport(),
      );
    },
  );

  // ─── run-command / destructive-command ────────────────────────────────
  // One handler, two tools. They differ only at the approval gate. Under
  // approvalPolicy = "client-tool" a gated command is refused on run-command and runs
  // on destructive-command, whose client-side consent prompt is the approval (see
  // CLIENT_CONSENT_TOOLS). Under any other policy destructive-command runs nothing:
  // the pipeline refuses it before OPA is asked and points back at run-command, so a
  // rule written for run-command is never sidestepped by a second tool name.
  const shellCommandShape = {
    command: z.string().describe('Shell command to execute'),
    profile: z.string().optional().describe('Profile name'),
    session: z.string().optional().describe('Run in an existing interactive session (stateful)'),
    tty: z.boolean().optional().describe('Allocate a pseudo-terminal'),
  };
  const runShellCommand = (toolName: 'run-command' | 'destructive-command') =>
    async (
      { command, profile, session, tty }: { command: string; profile?: string; session?: string; tty?: boolean },
      mcpCtx: ServerContext,
    ) => runAudited(
      command,
      { toolName, failureClass: 'safe', profile, session, mcpCtx },
      async (rt) => {
        // A session run keeps the caller's shell state; a plain exec does not.
        let audited: CommandResult;
        if (session) {
          const sess = rt.conn.getSession(session);
          if (!sess) throw new Error(`Session "${session}" not found`);
          audited = await sess.run(rt.command, undefined, rt.abortSignal);
        } else {
          audited = await rt.conn.exec(rt.command, {
            tty, onProgress: rt.onProgress, abortSignal: rt.abortSignal,
          });
        }
        return { audited, output: commandOutput(audited) };
      },
    );

  server.registerTool(
    'run-command',
    { description: D["run-command"], inputSchema: shellCommandShape, annotations: { destructiveHint: true } },
    runShellCommand('run-command'),
  );
  server.registerTool(
    'destructive-command',
    { description: D["destructive-command"], inputSchema: shellCommandShape, annotations: { destructiveHint: true } },
    runShellCommand('destructive-command'),
  );

  // ─── privileged-command ────────────────────────────────────────────────
  server.registerTool(
    'privileged-command',
    {
      description: D["privileged-command"],
      inputSchema: {
        command: z.string().describe('Command to execute with sudo'),
        profile: z.string().optional().describe('Profile name'),
      },
      annotations: { destructiveHint: true },
    },
    async ({ command, profile }, mcpCtx) => {
      return runAudited(
        command,
        {
          toolName: 'privileged-command',
          failureClass: 'privileged',
          profile,
          mcpCtx,
          // Evaluate the bare command too: the sudo wrapper would otherwise
          // hide a forbidden command inside a quoted `sh -c` argument.
          preCheck: (cleanCmd) => {
            // Resolved here rather than before `runAudited`: `defaultProfileName` reaches
            // `registry.getProfile()`, which refuses on an unconfigured server, and outside
            // the pipeline's try that refusal escaped without an audit record. `preCheck`
            // runs inside it.
            const rawEval = policy.evaluate(
              cleanCmd,
              registry.getProfile(defaultProfileName(profile)),
            );
            if (rawEval.decision === 'deny') {
              throw new PolicyRefusedError(
                `POLICY_DENIED: ${rawEval.reason || 'Command not allowed'}`,
                rawEval,
              );
            }
          },
          // `sudo -S` reads stdin only when it actually needs a password. Under
          // NOPASSWD — or any policy that skips the prompt — the password line
          // written for it stays in the pipe, and sudo exec's this `sh -c` with
          // that same stdin, so a stdin-reading command could hand the password
          // straight back (GHSA-9m75-x2ch-j4jr). Re-pointing fd 0 at /dev/null
          // before the command runs means sudo still gets its password from the
          // channel when it does prompt, and the command can never see it.
          // stdin carries nothing else the command could want: the password
          // line was the only thing ever written.
          // Keychain-backed calls must not consume or refresh sudo timestamps.
          // Keep the existing wrapper for profiles using legacy credentials.
          wrap: (cleanCmd, resolvedProfile) =>
            `sudo${resolvedProfile.sudoKeychainEntry !== undefined ? ' -k' : ''} -p "" -S sh -c ${shellSingleQuote(`exec 0</dev/null; ${cleanCmd}`)}`,
        },
        execAndReport({ sudo: true }),
      );
    },
  );

  // ─── signal-process ────────────────────────────────────────────────────
  server.registerTool(
    'signal-process',
    {
      description: D["signal-process"],
      inputSchema: {
        pid: z.number().int().min(1).describe('Process ID to signal (positive integer)'),
        signal: z.enum(['INT', 'TERM', 'KILL']).default('TERM').describe('Signal to send'),
        profile: z.string().optional().describe('Profile name'),
      },
      annotations: { destructiveHint: true },
    },
    async ({ pid, signal, profile }, mcpCtx) => {
      return runAudited(
        `kill -${signal} ${pid}`,
        { toolName: 'signal-process', failureClass: 'destructive', profile, mcpCtx, synthetic: true },
        async (rt) => {
          const { audited, output } = await execAndReport()(rt);
          // `kill` is silent on success — confirm what was sent rather than
          // returning an empty result.
          const silentSuccess = !output.isError && !audited.truncation && !audited.stdout.trim() && !audited.stderr.trim();
          return {
            audited,
            output: silentSuccess ? textResult(`Signal ${signal} sent to PID ${pid}`) : output,
          };
        },
      );
    },
  );
}
