import { z } from 'zod';
import { sanitizeSessionName } from '../guard/sanitizer.js';
import { redactText } from '../guard/redactor.js';
import { BackgroundSession, type CloseOutcome } from '../ssh/session.js';
import { COULD_NOT_SIGNAL } from '../ssh/channel-signal.js';
import { TOOL_DESCRIPTIONS as D } from './descriptions.js';
import { syntheticSuccess, textResult } from './results.js';
import type { ToolDeps, Pipeline } from './pipeline.js';
import { RELEASE, sessionKind, sessionReleaseCommand } from '../audit/session-release.js';
import { LINE_BREAKS } from '../config/line-breaks.js';
import { gatedTool } from './gated-tool.js';

/** Connection and session discovery/lifecycle tools. */

const LINE_BREAKS_ALL = new RegExp(LINE_BREAKS.source, 'gu');

/**
 * A JSON-quoted value on a single profile line. JSON.stringify escapes LF, VT, FF and CR but
 * leaves NEL, LS and PS as they are; those are escaped here, so a `workdir` (which the schema
 * does not restrict) cannot split the line.
 */
function discoveryField(name: string, value: string | undefined): string {
  if (value === undefined) return '';
  const quoted = JSON.stringify(value).replace(LINE_BREAKS_ALL,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
  return ` ${name}=${quoted}`;
}

/** What to append to the caller's confirmation for each outcome. */
const CLOSE_NOTES: Record<CloseOutcome, string> = {
  closed: '',
  unsignalled: COULD_NOT_SIGNAL,
  'stop-unconfirmed':
    ' The command was signalled but the channel had not closed in time, so it may still be running on the host.',
};

export function registerSessionTools(
  { server, registry }: ToolDeps,
  pipeline: Pipeline,
) {
  const { runAudited, resolveConn, auditResult, auditFailure, makeCtx, defaultProfileName } = pipeline;

  // ─── list-connections ──────────────────────────────────────────────────
  gatedTool(server,
    'list-connections',
    { description: D["list-connections"], inputSchema: {}, annotations: { readOnlyHint: true } },
    async () => {
      // The one tool that reads only `listAllProfiles()` and so never touches
      // `getProfile`. Without this it answered an unconfigured server with a
      // zero-length success — on the tool whose own description sends an agent here
      // first ("discover available hosts before running commands"), and on the one
      // channel where the startup stderr warning is not visible. The agent saw "no
      // hosts" rather than "not configured". Refusing here is what makes the claim in
      // the README, the changeset and the startup warning true of every tool.
      registry.assertConfigured();
      const connections = registry.listConnections();
      const profiles = registry.listAllProfiles();
      const lines = profiles.map((p) => {
        const conn = connections.find((c) => c.profile === p.name);
        const status = conn?.status || 'disconnected';
        const sessions = conn?.sessionCount || 0;
        return `${p.name}: ${p.user}@${p.host}:${p.port} [${status}] sessions=${sessions} role=${p.role}` +
          discoveryField('workdir', p.workdir) + discoveryField('description', p.description);
      });
      return textResult(lines.join('\n'));
    },
  );

  // ─── list-sessions ─────────────────────────────────────────────────────
  gatedTool(server,
    'list-sessions',
    {
      description: D["list-sessions"],
      inputSchema: { profile: z.string().optional().describe('Profile name (uses default if omitted)') },
      annotations: { readOnlyHint: true },
    },
    async ({ profile }) => {
      const conn = registry.get(profile);
      if (!conn || conn.listSessions().length === 0) {
        return textResult('No active sessions.');
      }
      const sessions = conn.listSessions().map((s) => {
        const info = s.toInfo();
        return `${info.name} [${info.type}] status=${info.status} idle=${Math.round((Date.now() - info.lastActivity.getTime()) / 1000)}s`;
      });
      return textResult(sessions.join('\n'));
    },
  );

  // ─── open-session ──────────────────────────────────────────────────────
  gatedTool(server,
    'open-session',
    {
      description: D["open-session"],
      inputSchema: {
        name: z.string().describe('Session name (alphanumeric, dash, underscore, max 64 chars)'),
        type: z.enum(['interactive', 'background']).default('interactive').describe('Session type'),
        command: z.string().optional().describe('Command for background sessions'),
        ttlMs: z.number().int().positive().optional().describe(
          'Idle timeout for THIS session in ms (the profile default applies when omitted). May shorten the '
          + 'profile timeout; may lengthen it only up to sessionBackgroundMaxMs for a background session, '
          + 'or not at all for an interactive one',
        ),
        profile: z.string().optional().describe('Profile name (uses default if omitted)'),
      },
    },
    async ({ name, type, command, ttlMs, profile }, mcpCtx) => {
      const cleanName = sanitizeSessionName(name);
      const isBackground = type === 'background' && Boolean(command);

      // A background session runs a caller-supplied command, so that command is
      // what policy must evaluate. An interactive session runs no command yet,
      // but opening a stateful shell is still a lifecycle event worth auditing
      // — that branch used to produce no record at all.
      return runAudited(
        isBackground ? command! : `session:open ${type} ${cleanName}`,
        {
          toolName: 'open-session',
          failureClass: isBackground ? 'destructive' : 'safe',
          profile,
          session: cleanName,
          mcpCtx,
          approvalExtra: { type, ttlMs: ttlMs ?? null },
          synthetic: !isBackground,
        },
        async (rt) => {
          await rt.conn.openSession({
            name: cleanName,
            type,
            command: isBackground ? rt.command : command,
            // SessionManager.open already honoured opts.ttlMs; the tool was the only
            // layer not passing one. How far a call may move the operator's idle
            // timeout is decided there (boundedTtl), not here.
            ttlMs,
          });
          return {
            audited: syntheticSuccess(rt.profileName),
            output: textResult(`Session "${cleanName}" opened on ${rt.conn.profile.name} (${type}).`),
          };
        },
      );
    },
  );

  // ─── close-session ─────────────────────────────────────────────────────
  gatedTool(server,
    'close-session',
    {
      description: D["close-session"],
      inputSchema: {
        name: z.string().describe('Session name to close'),
        profile: z.string().optional().describe('Profile name'),
      },
      annotations: { destructiveHint: true },
    },
    async ({ name, profile }, mcpCtx) => {
      const cleanName = sanitizeSessionName(name);
      // Both the profile name and the connection are resolved inside the try below. They
      // used to be resolved above it, so a refusal — an unconfigured server, an unknown
      // profile name — escaped before `auditFailure` could record that a release was
      // attempted. The placeholders are what the record is filed under if resolution is
      // itself what failed.
      let profileName = profile ?? '(default)';
      const toolCtx = makeCtx(mcpCtx, profileName, cleanName);
      let command = sessionReleaseCommand('unknown', cleanName);
      const startedAt = Date.now();

      try {
        profileName = defaultProfileName(profile);
        toolCtx.profile = profileName;
        const conn = await resolveConn(profile);
        // Recorded with the session's kind, as `open-session` encodes its type.
        command = sessionReleaseCommand(sessionKind(conn.getSession(cleanName)), cleanName);
        const outcome = await conn.closeSession(cleanName);
        await auditResult(toolCtx, profileName, command, RELEASE, {
          stdout: '',
          stderr: '',
          exitCode: outcome === 'closed' ? 0 : 1,
          durationMs: Date.now() - startedAt,
          profile: profileName,
        });
        return textResult(`Session "${cleanName}" closed.${CLOSE_NOTES[outcome]}`);
      } catch (err) {
        await auditFailure(toolCtx, profileName, { command }, 'safe', err);
        throw err;
      }
    },
  );

  // ─── read-session-output ───────────────────────────────────────────────
  gatedTool(server,
    'read-session-output',
    {
      description: D["read-session-output"],
      inputSchema: {
        name: z.string().describe('Background session name'),
        lines: z.number().optional().default(50).describe('Number of recent lines to read'),
        profile: z.string().optional().describe('Profile name'),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ name, lines, profile }) => {
      const conn = await resolveConn(profile);
      const session = conn.getSession(name);
      if (!session || session.type !== 'background') {
        return textResult(`Background session "${name}" not found.`);
      }
      if (session instanceof BackgroundSession) {
        return textResult(redactText(session.readOutput(lines), { entropyScan: true }));
      }
      return textResult(`Session "${name}" is not a background session.`);
    },
  );
}
