import { OperatorError } from '../../errors.js';

export interface SshConfigLine { keyword: string; args: string[]; file: string; line: number }

export class SshConfigError extends OperatorError {
  constructor(readonly file: string, readonly line: number, reason: string) {
    super(`${reason} at ${file}:${line}`);
    this.name = 'SshConfigError';
  }
}

/** ssh_config(5) lexing for the subset ssh-mcp reads. Values are never put in errors. */
export function parseSshConfig(text: string, file: string): SshConfigLine[] {
  const out: SshConfigLine[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!.trim();
    if (raw === '' || raw.startsWith('#')) continue;
    const m = /^([^\s=]+)\s*(?:=\s*|\s+|$)(.*)$/.exec(raw);
    if (!m) throw new SshConfigError(file, i + 1, 'unreadable line');
    out.push({ keyword: m[1]!.toLowerCase(), args: splitArgs(m[2]!, file, i + 1), file, line: i + 1 });
  }
  return out;
}

/**
 * OpenSSH argv_split for one line's arguments. Quotes (single or double) and
 * backslash escapes apply anywhere in a token, so adjacent pieces join; a `#`
 * ends the line only where it starts a token outside quotes. Only space and
 * tab separate tokens. A single forward pass always advances, so a missing
 * closing quote is reported by the final check and cannot stall the loop.
 */
function splitArgs(rest: string, file: string, line: number): string[] {
  const args: string[] = [];
  let cur = '';
  let inToken = false;
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < rest.length; i++) {
    const c = rest[i]!;
    if (quote !== null) {
      if (c === quote) quote = null;
      else if (c === '\\' && isQuoteOrBackslash(rest[i + 1])) cur += rest[++i]!;
      else cur += c;
      continue;
    }
    if (c === ' ' || c === '\t') {
      if (inToken) {
        args.push(cur);
        cur = '';
        inToken = false;
      }
      continue;
    }
    if (c === '#' && !inToken) break;
    inToken = true;
    if (c === '"' || c === "'") quote = c;
    else if (c === '\\' && (isQuoteOrBackslash(rest[i + 1]) || rest[i + 1] === ' ')) cur += rest[++i]!;
    else cur += c;
  }
  if (quote !== null) throw new SshConfigError(file, line, 'unterminated quote');
  if (inToken) args.push(cur);
  return args;
}

/** A backslash before one of these is an escape. Outside quotes a space is too. */
function isQuoteOrBackslash(c: string | undefined): boolean {
  return c === '"' || c === "'" || c === '\\';
}
