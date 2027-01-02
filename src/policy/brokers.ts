/**
 * The privilege brokers: binaries that reach root by their own design, at
 * their own flag, rather than by carrying another command the way `sudo`
 * does. `docker run --privileged` and `docker exec -u 0` are uid 0 in the
 * container, `systemd-run --uid=0` runs the unit as root (and `-p User=root`
 * is the property spelling of the same choice), and `nsenter -t` runs inside
 * another process's namespaces — pid 1's are the host's, and text cannot
 * tell which target an operand names. The `runuser`/`setpriv` answer:
 * `privileged` (GHSA-cm4c-4q74-mgmj).
 *
 * Scoped to the root spellings. Plain `docker run img cmd` and
 * `docker exec ctr cmd` still run as the image's default user — gating every
 * container command is a policy decision this fix does not make for the
 * operator's everyday `docker run -e FOO=bar img`.
 *
 * Each option is read by the rules of the parser that reads it (GHSA-f9c2-rh6x-3cgc):
 * pflag for docker, which has no abbreviations and takes a boolean in any spelling Go's
 * `strconv.ParseBool` does; `getopt_long` for the other two, which takes any unambiguous
 * prefix of a long option. In both, switches may stand before a short option in its word.
 */
import { isAbbreviation } from './getopt.js';
import { attachedToLetter, ownOptions } from './wrappers.js';

/** The container CLIs that share docker's `run`/`exec`/`create` options. */
const CONTAINER_CLIS: ReadonlySet<string> = new Set(['docker', 'podman', 'nerdctl', 'docker-compose', 'podman-compose']);

/** The words between the CLI and the subcommand that are neither options nor the subcommand. */
const CONTAINER_GROUPS: ReadonlySet<string> = new Set(['container', 'compose']);
const CONTAINER_SUBCOMMANDS: ReadonlySet<string> = new Set(['run', 'exec', 'create']);

/** `--privileged`, or it with a value Go reads as true. */
const PRIVILEGED = /^--privileged(?:=(?:1|t|T|true|True|TRUE))?$/;

/** `-u` behind docker's own switches (`-itu0`, `-iu 0`), and what is attached to it. */
const CONTAINER_USER = /^-[diPtqT]*u=?(.*)$/;

/** The same for `podman exec`, whose `-l` is a switch. For `run` it is a label, and takes a value. */
const PODMAN_EXEC_USER = /^-[diPtqTl]*u=?(.*)$/;

/**
 * A namespace of another process, named by its file instead of by `-t`. At any depth:
 * `/proc/1/task/1/ns/mnt` and `/proc//1/./ns/mnt` are the same one.
 */
const PROCESS_NAMESPACE = /\/proc\/.+\/ns\//;

/**
 * `0`, `root`, `0:0`, `root:root` — uid 0 however the CLI spells it. A number is parsed
 * and not compared, so `00` and `+0` are 0 to docker. systemd refuses both, which costs
 * an approval for a command that cannot run.
 */
function isRootUserValue(value: string): boolean {
  return /^(?:root|[+-]?0+)$/.test(value.split(':')[0]);
}

/**
 * The value of a `getopt_long` option, attached or as the next word, when `word` is that
 * option spelled out or cut short to no less than `shortest`. Null when it is another word.
 */
function longOptionValue(word: string, next: string, name: string, shortest: string): string | null {
  const eq = word.indexOf('=');
  const spelled = eq === -1 ? word : word.slice(0, eq);
  if (!isAbbreviation(spelled, name, shortest.length)) return null;
  return eq === -1 ? next : word.slice(eq + 1);
}

/** `run`, `exec` or `create` and the arguments after it, or null when the command is another one. */
function containerCommand(args: string[]): { subcommand: string; rest: string[] } | null {
  for (let i = 0; i < args.length; i++) {
    const word = args[i];
    if (word.startsWith('-') || CONTAINER_GROUPS.has(word)) continue;
    if (CONTAINER_SUBCOMMANDS.has(word)) return { subcommand: word, rest: args.slice(i + 1) };
    // A word after an option may be its value (`-H tcp://…`, `-c prod`), whichever
    // option it is; any other word is a subcommand that starts nothing.
    if (i === 0 || !args[i - 1].startsWith('-') || args[i - 1].includes('=')) return null;
  }
  return null;
}

function containerElevates(cli: string, args: string[]): boolean {
  const command = containerCommand(args);
  if (command === null) return false;
  const { subcommand, rest } = command;
  const userOption = cli === 'podman' && subcommand === 'exec' ? PODMAN_EXEC_USER : CONTAINER_USER;
  // Deliberately not stopped at the image/container operand: docker's own
  // value-taking flags (`-e VAR=x`) make that boundary unparseable without
  // docker's full option table, and a `--user=root` in the container's argv
  // still names root-seeking behaviour inside it. Over-classifying reaches
  // an approval prompt; under-classifying reaches none.
  return rest.some((word, j) => {
    const next = rest[j + 1] ?? '';
    if (PRIVILEGED.test(word)) return true;
    // In full only: docker takes no abbreviation.
    const long = longOptionValue(word, next, '--user', '--user');
    if (long !== null) return isRootUserValue(long);
    const user = userOption.exec(word);
    return user !== null && isRootUserValue(user[1] === '' ? next : user[1]);
  });
}

function systemdRunElevates(args: string[]): boolean {
  return args.some((word, j) => {
    const next = args[j + 1] ?? '';
    const uid = longOptionValue(word, next, '--uid', '--ui');
    if (uid !== null) return isRootUserValue(uid);
    const attached = attachedToLetter('systemd-run', word, 'p');
    const property = attached !== null
      ? (attached === '' ? next : attached)
      : longOptionValue(word, next, '--property', '--pr');
    const user = /^User=(.+)$/i.exec(property ?? '');
    return user !== null && isRootUserValue(user[1]);
  });
}

/** `-t PID` as it is mostly spelled, and a namespace file, anywhere behind an `nsenter`. */
function nsenterElevates(args: string[]): boolean {
  return args.some((word, j) => {
    if (word.startsWith('-') && PROCESS_NAMESPACE.test(word)) return true;
    if (word === '-t' || word === '--target') return args[j + 1] !== undefined;
    return /^-t\d/.test(word) || /^--target=./.test(word);
  });
}

/**
 * The other spellings of `-t PID`, among nsenter's own options only: behind them stands a
 * command, whose `-t…` is its own (`nsenter --net=F ss -tlnp`).
 */
function nsenterTargets(own: string[]): boolean {
  return own.some((word, j) => {
    const next = own[j + 1] ?? '';
    const target = longOptionValue(word, next, '--target', '--ta') ?? attachedToLetter('nsenter', word, 't');
    return target !== null && (target !== '' || (next !== '' && !word.includes('=')));
  });
}

/**
 * Whether one of the commands of a segment reaches root, by the folded name of each.
 *
 * @param commands Every command and wrapper of it.
 */
export function brokerIn(commands: ReadonlyArray<{ index: number; head: string }>, words: string[]): string | null {
  /** Where the first of each stands: what is found behind a later one is behind it as well. */
  const first = new Map<string, number>();
  for (const { index, head } of commands) {
    if (CONTAINER_CLIS.has(head) && containerElevates(head, words.slice(index + 1))) return head;
    if (head === 'nsenter' && nsenterTargets(ownOptions(head, words, index))) return head;
    first.set(head, Math.min(index, first.get(head) ?? index));
  }
  const behindFirst = (head: string, elevates: (args: string[]) => boolean): boolean => {
    const index = first.get(head);
    return index !== undefined && elevates(words.slice(index + 1));
  };
  if (behindFirst('systemd-run', systemdRunElevates)) return 'systemd-run';
  return behindFirst('nsenter', nsenterElevates) ? 'nsenter' : null;
}
