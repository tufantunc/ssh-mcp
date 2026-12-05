import type { CommandResult } from '../types.js';
import { redactText } from '../guard/redactor.js';

export function syntheticSuccess(profile: string): CommandResult {
  return { exitCode: 0, stdout: '', stderr: '', durationMs: 0, profile };
}

export type ToolResult = { content: { type: 'text'; text: string }[]; isError?: boolean };

export function textResult(text: string): ToolResult {
  return { content: [{ type: 'text' as const, text }] };
}

/**
 * Render a CommandResult for the client. A non-zero exit (or a kill signal)
 * is reported as isError with the redacted stderr and the exit status, so a
 * failed remote command cannot be mistaken for an empty success.
 */
export function commandOutput(result: CommandResult, opts: { literalSecrets?: string[] } = {}) {
  // ssh2 reports exitCode null when the process died from a signal.
  const failed = result.exitCode !== 0 || Boolean(result.signal);
  // entropyScan matches the SFTP and session-output paths. Without it a plain
  // `env` dump hands high-entropy secrets straight to the model, since the
  // regex layer only knows a fixed set of token shapes.
  const redactOpts = { entropyScan: true, literalSecrets: opts.literalSecrets };
  const stdout = redactText(result.stdout, redactOpts);
  const stderr = redactText(result.stderr, redactOpts);

  const parts: string[] = [];
  if (stdout) parts.push(stdout);
  if (stderr) parts.push(`[stderr]\n${stderr}`);
  if (failed) {
    parts.push(result.signal ? `[killed by SIG${result.signal}]` : `[exit ${result.exitCode}]`);
  }

  // Append the notice so a client retaining the tail still sees it. Counts
  // describe the exec buffer, not the later redaction or client-side limits.
  if (result.truncation) {
    const { mode, stdoutOmittedChars, stderrOmittedChars } = result.truncation;
    const direction = mode === 'tail' ? 'start' : 'end';
    const omitted = [];
    if (stdoutOmittedChars) omitted.push(`stdout omitted ${stdoutOmittedChars} UTF-16 code units from the ${direction}`);
    if (stderrOmittedChars) omitted.push(`stderr omitted ${stderrOmittedChars} UTF-16 code units from the ${direction}`);
    if (omitted.length) parts.push(`[output truncated: ${omitted.join('; ')}]`);
  }

  const content = [{ type: 'text' as const, text: parts.join('\n\n') }];
  return failed ? { content, isError: true } : { content };
}
