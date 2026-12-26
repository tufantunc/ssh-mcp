import { OperatorError } from '../../errors.js';

/** `rest`: the text after the keyword and its separator, as written; ProxyJump is read from it, as OpenSSH reads it. */
export interface SshConfigLine { keyword: string; args: string[]; rest: string; file: string; line: number }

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
    // OpenSSH's whitespace: space and tab lead, and a form feed may also trail.
    const raw = lines[i]!.replace(/^[ \t]+/, '').replace(/[ \t\f\r]+$/, '');
    if (raw === '' || raw.startsWith('#')) continue;
    const { keyword, rest } = splitKeyword(raw, file, i + 1);
    out.push({ keyword: keyword.toLowerCase(), args: splitArgs(rest, file, i + 1), rest, file, line: i + 1 });
  }
  return out;
}

/**
 * OpenSSH's strdelim for the keyword. Unquoted, it ends at a space, a tab or one `=`, and
 * a `=` may also follow the spaces after it. Wrapped in one pair of double quotes, it is
 * unquoted and only spaces and tabs follow it. Every form OpenSSH would read some other
 * way (a quote elsewhere, `""`, `"Host"name`, `"HostName"=x`) is refused rather than
 * guessed at, and so is any keyword that is not plain letters and digits: no OpenSSH
 * keyword is, and OpenSSH fails the whole file on one, where skipping it here as unknown
 * would hand the lines below it to the block above.
 */
function splitKeyword(raw: string, file: string, line: number): { keyword: string; rest: string } {
  let keyword: string;
  let rest: string;
  if (raw.startsWith('"')) {
    const close = raw.indexOf('"', 1);
    if (close < 0) throw new SshConfigError(file, line, 'unterminated quote');
    keyword = raw.slice(1, close);
    rest = raw.slice(close + 1);
    if (rest !== '' && rest[0] !== ' ' && rest[0] !== '\t') throw new SshConfigError(file, line, 'unreadable keyword');
    rest = rest.replace(/^[ \t]+/, '');
  } else {
    const m = /^([^ \t=]*)[ \t]*(?:=[ \t]*)?(.*)$/s.exec(raw)!;
    keyword = m[1]!;
    rest = m[2]!;
  }
  if (keyword === '') throw new SshConfigError(file, line, 'unreadable line');
  if (!/^[A-Za-z0-9]+$/.test(keyword)) throw new SshConfigError(file, line, 'unreadable keyword');
  return { keyword, rest };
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
