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

function splitArgs(rest: string, file: string, line: number): string[] {
  const args: string[] = [];
  let i = 0;
  while (i < rest.length) {
    while (i < rest.length && /\s/.test(rest[i]!)) i++;
    if (i >= rest.length) break;
    if (rest[i] === '#') break;
    if (rest[i] === '"') {
      const end = rest.indexOf('"', i + 1);
      if (end < 0) throw new SshConfigError(file, line, 'unterminated quote');
      args.push(rest.slice(i + 1, end));
      i = end + 1;
    } else {
      let j = i;
      while (j < rest.length && !/\s/.test(rest[j]!)) j++;
      args.push(rest.slice(i, j));
      i = j;
    }
  }
  return args;
}
