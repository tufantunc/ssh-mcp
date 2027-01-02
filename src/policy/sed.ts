/**
 * Reading a sed script for the commands GNU sed runs (GHSA-c6jf-wvpc-9rj9).
 *
 * `e COMMAND` hands COMMAND to `sh -c`. A bare `e`, and the `e` flag of `s///`, run the
 * line being edited, which is not in the script. Everything else here exists to find
 * those two: the `e` in `s/e/f/`, in a label, or in the text of `a`, `i` and `c` is none.
 *
 * Where sed's versions differ (whether a `;` ends a label), the reading is the one that
 * finds more commands: a command found that sed would not run costs an approval.
 *
 * One pass, and no text is copied but a command's.
 */

import { readGetopt, type GetoptGrammar } from './getopt.js';
import { closingSubstitution } from './shell-grammar.js';

export interface SedFindings {
  /** The commands `e COMMAND` hands to a shell. */
  commands: string[];
  /** What it runs is not in the script, or the script is not on the command line. */
  unreadable: boolean;
  /** The script is none sed takes, this reading lost its place in it, or the shell has yet to write a part that matters. */
  lost: boolean;
}

/** Command words that run a sed script. `busybox sed` arrives here as `sed`. */
export const SED_NAMES: ReadonlySet<string> = new Set(['sed', 'gsed']);

/** `sed --help`, GNU sed 4.9. */
const SED: GetoptGrammar = {
  valued: 'efl',
  // What is attached to `-i` is the suffix of the backup file.
  attached: 'i',
  valuedNames: ['expression', 'file', 'line-length'],
  switchNames: ['in-place', 'quiet', 'silent', 'debug', 'posix', 'regexp-extended', 'separate', 'sandbox', 'unbuffered',
    'null-data', 'zero-terminated', 'binary', 'follow-symlinks', 'help', 'version'],
};

/** What sed's own options say about the words around them. */
interface SedInvocation {
  /** The scripts that may run, in order, and the word each one ends. */
  scripts: Array<{ text: string; at: number }>;
  /** One of them is a file. */
  fromFile: boolean;
  /** The first operand, where the options behind it are files to a sed that has `POSIXLY_CORRECT` set. */
  ifPosix: string | null;
}

/**
 * `--sandbox` refuses a script that has an `e`: the ones that come after it, and the
 * operand when it stands before that. Behind the operand it may be the name of a file.
 */
function readOptions(args: string[]): SedInvocation {
  const { options, operands, operandAt, leading } = readGetopt(args, SED);
  const isScript = (name: string): boolean => ['e', 'expression', 'f', 'file'].includes(name);
  const sandbox = options.findIndex(({ name }) => name === 'sandbox');
  const operandIsFree = operands.length > 0 && (sandbox === -1 || sandbox >= leading);
  const given = options.filter(({ name }) => isScript(name));
  if (given.length === 0) return { scripts: operandIsFree ? [{ text: operands[0], at: operandAt }] : [], fromFile: false, ifPosix: null };
  const free = options.slice(0, sandbox === -1 ? undefined : sandbox).filter(({ name }) => isScript(name));
  return {
    scripts: free.filter(({ name }) => name[0] === 'e').map(({ value, at }) => ({ text: value, at })),
    fromFile: free.some(({ name }) => name[0] === 'f'),
    ifPosix: operandIsFree && !options.slice(0, leading).some(({ name }) => isScript(name)) ? operands[0] : null,
  };
}

/** The letters of the commands that take nothing. */
const PLAIN_LETTERS = 'dDFgGhHnNpPxzlLqQ';

/** Commands that take nothing. `e`, `s`, `y` and the ones with text, a label or a file have their own case. */
const PLAIN_COMMANDS = `{}=${PLAIN_LETTERS}`;

/** What is known of the `$` and backticks of a script. */
interface Expansions {
  /** The ones the shell that reads this line expands, by their place in the script. */
  certain: ReadonlySet<number>;
  /** A shell that read the line before may have been given the others: `sh -c "sed '$X' f"`. */
  guessed: boolean;
}

const NOT_EXPANDED: Expansions = { certain: new Set(), guessed: false };

/**
 * The words before `args` name sed; what does the script it is given run?
 *
 * @param expansions For each word of `args`, where in it a shell expands a `$` or a backtick.
 * @param nested Whether a shell that read the line before may have expanded others.
 */
export function readSedInvocation(
  args: string[],
  expansions: ReadonlyMap<number, ReadonlySet<number>>,
  nested: boolean,
): SedFindings {
  const { scripts, fromFile, ifPosix } = readOptions(args);
  const script = scripts.map(({ text }) => text).join('\n');
  const certain = new Set<number>();
  let start = 0;
  for (const { text, at } of scripts) {
    // A script ends its word: `SCRIPT`, `-eSCRIPT`, `--expression=SCRIPT`.
    const before = (args[at]?.length ?? 0) - text.length;
    for (const offset of expansions.get(at) ?? []) certain.add(start + offset - before);
    start += text.length + 1;
  }
  // `$aNOTE` is a variable, or sed's `a` on the last line: where no shell expands it, the
  // second. What it then runs is looked for in either case.
  const literal = readSed(script, NOT_EXPANDED);
  const found = nested || certain.size > 0 ? readSed(script, { certain, guessed: nested }) : literal;
  // A name of a file reads as no command, or as one that is not known.
  const posix = ifPosix === null ? [] : readScript(ifPosix, true, { certain: new Set(), guessed: true }).commands;
  return {
    commands: [...new Set([...found.commands, ...literal.commands, ...posix])],
    unreadable: found.unreadable || fromFile,
    lost: found.lost,
  };
}

function readSed(script: string, expansions: Expansions): SedFindings {
  // GNU sed 4.9 takes a delimiter inside `[…]` for text; older ones end the pattern there.
  const readings = [readScript(script, true, expansions)];
  if (script.includes('[')) readings.push(readScript(script, false, expansions));
  return {
    commands: readings.flatMap((reading) => reading.commands),
    unreadable: readings.some((reading) => reading.runsInput),
    lost: readings[0].unwritten || readings.every((reading) => reading.lost),
  };
}

/** The letters of sed's commands, which a `$`, "on the last line", may stand before. */
const COMMAND_LETTERS = `aicrRwWsyebtTv${PLAIN_LETTERS}`;

/** A variable, or one of the shell's own (`$1`, `$@`). `$d` and `$p` are sed's, and so is `${s/,$//}`. */
const VARIABLE = new RegExp(
  String.raw`\$(?:\d|[@*?#$-]|[A-Za-z_]\w+|[^\W\d${COMMAND_LETTERS}]`
  + String.raw`|\{(?:\w+\}|(?:[A-Za-z_]\w+|[^\W\d${COMMAND_LETTERS}])[^\w}][^}]*\}))|` + '`[^`]*`',
  'y',
);

/** The same where it is known that a shell expands it: any name is a variable's. */
const KNOWN_VARIABLE = /\$(?:\d|[@*?#$!-]|[A-Za-z_]\w*|\{[^}]*\})|`[^`]*`/y;

/** Where the variable or the substitution at `at` ends, or -1 when none starts there. */
function expansionEnd(script: string, at: number, { certain, guessed }: Expansions): number {
  if (!certain.has(at) && !guessed) return -1;
  if (script.startsWith('$(', at)) return Math.min(closingSubstitution(script, at + 1) + 1, script.length);
  if (certain.has(at)) {
    KNOWN_VARIABLE.lastIndex = at;
    return KNOWN_VARIABLE.test(script) ? KNOWN_VARIABLE.lastIndex : -1;
  }
  // `$ba` is the branch of the last line, when there is an `a` to branch to.
  const label = /^\$[btT](\w+)/.exec(script.slice(at, at + 64))?.[1];
  if (label !== undefined && script.includes(`:${label}`)) return -1;
  VARIABLE.lastIndex = at;
  return VARIABLE.test(script) ? VARIABLE.lastIndex : -1;
}

function holdsExpansion(script: string, expansions: Expansions): boolean {
  for (let i = 0; i < script.length; i++) {
    if ((script[i] === '$' || script[i] === '`') && expansionEnd(script, i, expansions) !== -1) return true;
  }
  return false;
}

interface ScriptReading {
  commands: string[];
  /** It runs the text it edits. */
  runsInput: boolean;
  /** The shell has yet to write one of its commands, or the flags of one. */
  unwritten: boolean;
  /** This reading met something sed has no command for. */
  lost: boolean;
}

function readScript(script: string, bracketsHideDelimiter: boolean, expansions: Expansions): ScriptReading {
  const commands: string[] = [];
  let runsInput = false;
  let unwritten = false;
  /** A variable stands where a command starts: an address if a command follows it, or else the command. */
  let pending = false;
  let i = 0;
  const result = (lost: boolean): ScriptReading => ({ commands, runsInput, unwritten: unwritten || pending, lost });

  /** The kinds of `[:…:]` that no longer close in what is left of the script. */
  let unclosed = '';
  /** Move past everything up to and with an unescaped `end`, or to the end of the script. */
  const skipPast = (end: string): void => {
    while (i < script.length && script[i] !== end) i += script[i] === '\\' ? 2 : 1;
    i++;
  };
  /** The same for a pattern, whose `[…]` may hold `end`. A `]` that stands first is in the set. */
  const skipPattern = (end: string): void => {
    while (i < script.length && script[i] !== end) {
      if (script[i] === '[' && bracketsHideDelimiter) {
        i += script[i + 1] === '^' ? 2 : 1;
        if (script[i] === ']') i++;
        while (i < script.length && script[i] !== ']' && script[i] !== '\n') {
          // `[:alpha:]`, `[.a.]` and `[=a=]` are one thing in the set, their `]` with them.
          const kind = script[i] === '[' && ':.='.includes(script[i + 1] ?? ' ') ? script[i + 1] : null;
          const end = kind === null || unclosed.includes(kind) ? -1 : script.indexOf(`${kind}]`, i + 2);
          if (kind !== null && end === -1) unclosed += kind;
          i = end === -1 ? i + 1 : end + 2;
        }
      }
      i += script[i] === '\\' ? 2 : 1;
    }
    i++;
  };
  const skipLine = (): void => {
    while (i < script.length && script[i] !== '\n') i++;
  };

  while (i < script.length) {
    const ch = script[i];
    const expanded = ch === '$' || ch === '`' ? expansionEnd(script, i, expansions) : -1;
    if (expanded !== -1) {
      pending = true;
      i = expanded;
      continue;
    }
    unwritten ||= pending && /[;}#\n]/.test(ch);
    // Between commands, and in and after an address, whose flags are `I` and `M`.
    if (/[\s;!,$+~\dIM]/.test(ch)) { i++; continue; }
    if (ch !== '/' && ch !== '\\') pending = false;
    if (PLAIN_COMMANDS.includes(ch)) { i++; continue; }
    i++;
    switch (ch) {
      case '/':
      case '\\': {
        // An address, `/re/` or `\cREc`.
        const delimiter = ch === '/' ? '/' : script[i++];
        if (delimiter !== undefined) skipPattern(delimiter);
        break;
      }
      case 's':
      case 'y': {
        const delimiter = script[i++];
        if (delimiter === undefined) return result(true);
        if (ch === 's') skipPattern(delimiter);
        else skipPast(delimiter);
        skipPast(delimiter);
        let runs = false;
        for (; i < script.length && /[gpiIemM\d \t]/.test(script[i]); i++) runs ||= script[i] === 'e';
        if (script[i] === 'w') skipLine();
        else if (i < script.length && !/[;}#\n\r]/.test(script[i])) {
          // Flags the shell has yet to write are read as a command it has yet to write.
          if (!bracketsHideDelimiter || expansionEnd(script, i, expansions) === -1) return result(!holdsExpansion(script, expansions));
        }
        // Only of flags that end as flags do: `s/[^/]*$/me/` read the old way has none.
        runsInput ||= runs;
        break;
      }
      case 'e': {
        const start = i;
        skipPast('\n');
        const text = script.slice(start, i).trim();
        if (/^[;}#]?$/.test(text[0] ?? '')) runsInput = true;
        commands.push(text);
        // sed takes a backslash out of the text before the shell sees it.
        if (text.includes('\\')) commands.push(text.replace(/\\([\s\S])/g, '$1'));
        break;
      }
      case 'a':
      case 'i':
      case 'c':
        // Text, which a backslash carries on to the next line.
        skipPast('\n');
        break;
      case '#':
      case 'r':
      case 'R':
      case 'w':
      case 'W':
        skipLine();
        break;
      case ':':
      case 'b':
      case 't':
      case 'T':
      case 'v':
        while (script[i] === ' ') i++;
        while (i < script.length && !/[\s;}]/.test(script[i])) i++;
        break;
      default:
        // No command sed has. Where the shell has written it all, sed refuses the script
        // or this reading lost its place.
        return result(!holdsExpansion(script, expansions));
    }
  }
  return result(false);
}
