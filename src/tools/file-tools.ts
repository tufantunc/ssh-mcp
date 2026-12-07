import { isUtf8 } from 'node:buffer';
import { z } from 'zod';
import { redactText } from '../guard/redactor.js';
import { remotePathForAudit, sanitizeRemotePath } from '../guard/sanitizer.js';
import { SftpClient } from '../ssh/sftp.js';
import { OVERWRITE_FLAG, payloadSuffix } from './audit-effects.js';
import { TOOL_DESCRIPTIONS as D } from './descriptions.js';
import { syntheticSuccess, textResult } from './results.js';
import type { ToolDeps, Pipeline } from './pipeline.js';
import { gatedTool } from './gated-tool.js';

/**
 * SFTP transfer tools.
 *
 * Both paths go through `sanitizeRemotePath`, the same bar the streaming tools
 * hold — for the *path*.
 *
 * `sftp-upload` truncates an existing remote file unconditionally where
 * `sftp-upload-file` refuses unless `overwrite` is passed. What #223 changed is
 * that the approved string says so: before it named a destination and no effect,
 * and said nothing at all about the bytes, so two uploads to one path were one
 * string — one approval, one indistinguishable audit record. The behaviour is
 * unchanged on purpose: a default of `overwrite: false` would break every caller
 * that relies on replacement. `--overwrite` is therefore constant here, which does
 * mean it carries no per-call information — the per-call signal is `--bytes` and
 * `--sha256`. It stays because the sibling tool omits the flag when it will not
 * clobber, so an approver comparing the two needs its presence to mean something.
 *
 * `synthetic: true` skips `sanitizeCommand`, and these two interpolated
 * the caller's raw string, so nothing refused a bidi override or a zero-width
 * character in a path that is quoted back in the approval prompt and written
 * into a hash-chained audit record — the exact confusion that validator exists
 * to stop. The check runs as a `preCheck`, inside the pipeline's try, so a
 * refused call still leaves an audit record.
 *
 * Pre-existing, and reachable before only by roles holding `safe`; lowering
 * `sftp:download` to `read-only` (#217) is what would have opened it to every
 * `readOnly` profile, so it is closed here rather than after.
 */
export function registerFileTools(
  { server }: ToolDeps,
  pipeline: Pipeline,
) {
  const { runAudited } = pipeline;

  // ─── sftp-upload ───────────────────────────────────────────────────────
  gatedTool(server,
    'sftp-upload',
    {
      description: D["sftp-upload"],
      inputSchema: {
        remotePath: z.string().describe('Remote file path. No leading or trailing whitespace, and no control, bidirectional or zero-width characters: the approval prompt and the audit record quote this path back.'),
        content: z.string().describe('File content to upload'),
        profile: z.string().optional().describe('Profile name'),
      },
      annotations: { destructiveHint: true },
    },
    async ({ remotePath, content, profile }, mcpCtx) => {
      return runAudited(
        // Verb, then what the operation does, then the path it does it to. The path
        // ends the line so the string reads naturally in a prompt and an audit record;
        // `[policy].denylist` no longer depends on that, since every SFTP tool hands
        // its remote path to the engine on its own (#230). A rule anchored on the whole
        // string (`^sftp:upload /root.*$`) is still coupled to this layout.
        `sftp:upload${OVERWRITE_FLAG}${payloadSuffix(content)} ${remotePathForAudit(remotePath)}`,
        {
          toolName: 'sftp-upload',
          failureClass: 'destructive',
          profile,
          mcpCtx,
          synthetic: true,
          resource: { remotePath, remoteWrite: true },
          preCheck: () => { sanitizeRemotePath(remotePath); },
        },
        async (rt) => {
          await new SftpClient(rt.conn).upload({ remotePath, content });
          return {
            audited: syntheticSuccess(rt.profileName),
            // utf8 bytes, matching the count the approved string already carries —
            // see `payloadSuffix` in audit-effects.ts for why `.length` is wrong.
            output: textResult(`Uploaded ${Buffer.byteLength(content, 'utf8')} bytes to ${remotePath}`),
          };
        },
      );
    },
  );

  // ─── sftp-download ─────────────────────────────────────────────────────
  gatedTool(server,
    'sftp-download',
    {
      description: D["sftp-download"],
      inputSchema: {
        remotePath: z.string().describe('Remote file path. No leading or trailing whitespace, and no control, bidirectional or zero-width characters: the approval prompt and the audit record quote this path back.'),
        profile: z.string().optional().describe('Profile name'),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ remotePath, profile }, mcpCtx) => {
      return runAudited(
        `sftp:download ${remotePathForAudit(remotePath)}`,
        {
          toolName: 'sftp-download',
          failureClass: 'read-only',
          profile,
          mcpCtx,
          synthetic: true,
          resource: { remotePath },
          preCheck: () => { sanitizeRemotePath(remotePath); },
        },
        async (rt) => {
          const data = await new SftpClient(rt.conn).download({ remotePath });
          return {
            audited: syntheticSuccess(rt.profileName),
            output: textResult(redactText(data.toString('utf8'), { entropyScan: true }) + notPlainTextNotice(data)),
          };
        },
      );
    },
  );
}

/**
 * #372: the contents are decoded as UTF-8, which turns bytes that are not UTF-8 into
 * U+FFFD without a word. A file that was not plain UTF-8 text is still returned, as
 * before (a Latin-1 log or a UTF-16 file is mostly readable, and sftp-download-file is
 * not available everywhere this tool is), but the result says so, so the replacement
 * characters and NULs are not taken for the file's real contents.
 */
function notPlainTextNotice(data: Buffer): string {
  const notes: string[] = [];
  if (!isUtf8(data)) notes.push('bytes that are not valid UTF-8 are shown as U+FFFD');
  if (data.includes(0)) notes.push('it contains NUL bytes');
  if (notes.length === 0) return '';
  return `\n\n[not plain UTF-8 text: ${notes.join('; ')}. sftp-download-file makes a byte-exact copy.]`;
}
