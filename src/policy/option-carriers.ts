/**
 * Programs that are handed a command by one of their options, or behind an operand of
 * their own, and so not as a suffix of their line (GHSA-c6jf-wvpc-9rj9). A wrapper whose
 * command is the rest of its line is in `wrappers.ts`.
 */
import { asCommandLine } from './bash-rewrite.js';
import { readGetopt, type GetoptGrammar } from './getopt.js';

/** dpkg 1.21's `start-stop-daemon --help`. */
const START_STOP_DAEMON: GetoptGrammar = {
  valued: 'xapnugsrdRNPIkcO',
  valuedNames: ['exec', 'startas', 'pidfile', 'name', 'user', 'group', 'signal', 'chroot', 'chdir', 'retry', 'nicelevel',
    'procsched', 'iosched', 'umask', 'chuid', 'pid', 'ppid', 'output', 'notify-timeout'],
  switchNames: ['start', 'stop', 'status', 'help', 'version', 'background', 'notify-await', 'no-close', 'make-pidfile',
    'remove-pidfile', 'test', 'oknodo', 'quiet', 'verbose'],
};

/** `script --help`, util-linux 2.38. */
const SCRIPT: GetoptGrammar = {
  valued: 'cIOBEmoT',
  attached: 't',
  valuedNames: ['command', 'log-in', 'log-out', 'log-io', 'log-timing', 'logging-format', 'echo', 'output-limit'],
  switchNames: ['append', 'return', 'flush', 'force', 'quiet', 'help', 'version', 'timing'],
};

/** `start-stop-daemon --start --exec PROGRAM -- ARGUMENTS`. */
function startStopDaemonPrograms(args: string[]): string[] {
  const { options, operands } = readGetopt(args, START_STOP_DAEMON);
  // `--stop --exec PROGRAM` looks for the program and does not run it.
  if (!options.some(({ name }) => name === 'start' || name === 'S')) return [];
  return options
    .filter(({ name }) => ['exec', 'x', 'startas', 'a'].includes(name))
    .map(({ value }) => asCommandLine([value, ...operands]));
}

/** The same where `-t` takes the next word, as it does on a BSD. */
const BSD_SCRIPT: GetoptGrammar = { ...SCRIPT, valued: `${SCRIPT.valued}t`, attached: '' };

/**
 * `script -c COMMAND`, `script [FILE] -- COMMAND`, and a BSD's
 * `script [-aeFkqr] [-t time] [file [command ...]]`.
 *
 * The last ends its options at the file, so what follows it is the command with the
 * command's own options. Which of them the host has is not known: all are read.
 */
function scriptPrograms(args: string[]): string[] {
  const { options, behindDashes } = readGetopt(args, SCRIPT);
  const programs = options
    .filter(({ name }) => name === 'command' || name === 'c')
    .map(({ value }) => value);
  const commands = [behindDashes];
  for (const grammar of [SCRIPT, BSD_SCRIPT]) {
    const [, ...command] = readGetopt(args, grammar, true).operands;
    commands.push(command);
  }
  programs.push(...commands.filter((command) => command.length > 0).map(asCommandLine));
  return [...new Set(programs)];
}

/**
 * A command in a property of a unit, alone or attached to `-p`, `--property=`,
 * `--timer-property=` and their like. `ExecPaths=` and `ExecSearchPath=` are lists of paths.
 */
const EXEC_PROPERTY = /^Exec(?:Condition|Start(?:Pre|Post)?|Reload|Stop(?:Post)?)(?:Ex)?$/;

/** The characters systemd takes in front of the command are not part of it. */
function withoutExecPrefix(value: string): string {
  const prefix = /^[@\-:+!|]*/.exec(value)?.[0] ?? '';
  const command = value.slice(prefix.length).trim();
  // Behind an `@` the second word is the name the command is given, and no argument.
  return prefix.includes('@') ? command.replace(/^(\S+)\s+(?:"[^"]*"|'[^']*'|\S)+/, '$1') : command;
}

function propertyCommand(word: string): string | null {
  const eq = word.indexOf('=');
  if (eq === -1) return null;
  let name = word.slice(0, eq);
  let value = word.slice(eq + 1);
  if (/^-[a-zA-Z-]+$/.test(name)) {
    const next = value.indexOf('=');
    if (next !== -1 && EXEC_PROPERTY.test(value.slice(0, next))) [name, value] = [value.slice(0, next), value.slice(next + 1)];
    // Attached to its option: `-pExecStartPre=`.
    else name = name.slice(Math.max(0, name.lastIndexOf('Exec')));
  }
  return EXEC_PROPERTY.test(name) ? withoutExecPrefix(value) || null : null;
}

/** The command words read here. */
const READERS: Record<string, (args: string[]) => string[]> = Object.assign(
  Object.create(null) as Record<string, (args: string[]) => string[]>,
  { 'start-stop-daemon': startStopDaemonPrograms, script: scriptPrograms },
);

export const OPTION_CARRIERS: ReadonlySet<string> = new Set(Object.keys(READERS));

/** What `head` runs with `args`. */
export function optionCarrierPrograms(head: string, args: string[]): string[] {
  return READERS[head]?.(args) ?? [];
}

/** What a unit runs beside its command, from the options `systemd-run` was given. */
export function unitPropertyPrograms(ownOptions: string[]): string[] {
  return ownOptions.flatMap((word) => propertyCommand(word) ?? []);
}
