/**
 * Programs that run the command standing behind them, and what stands between: the one
 * table `commandReadings` in `classifier.ts` steps over them with.
 *
 * The allowlist and the privilege check both name a binary, so a wrapper hides whatever it
 * wraps: `env sudo id` was classified by the name `env`, and `nohup sudo systemctl stop
 * nginx` was `safe`, which the default bindings grant to admin and operator on every tier.
 */

/**
 * One tool's option words, split by whether each takes the next word as its
 * value. A word in neither set is one this file does not know, and the scan
 * reads it both ways (`commandReadings`).
 */
interface OptionGrammar {
  takesValue: ReadonlySet<string>;
  takesNone: ReadonlySet<string>;
  /** Letters among `takesNone` whose value may stand attached, so that they end a cluster. */
  attaches: string;
}

function options(takesValue: string[], takesNone: string[], attaches = ''): OptionGrammar {
  return { takesValue: new Set(takesValue), takesNone: new Set(takesNone), attaches };
}

interface Wrapper {
  /**
   * How many positional words of its own it takes before the command: flock's lockfile,
   * chroot's directory, taskset's cpu mask (0x1, 0-3, a list), perf's subcommand,
   * timeout's duration, logsave's log, faketime's timestamp. Without this the scan stops
   * at the operand and names it as the command: `flock /tmp/lk rm -rf /` read `lk` as the
   * head and the never-allowed rule never fired. The skipped word is gone as a head on
   * purpose: `flock rm -rf /` treats `rm` as the lockfile it creates, which is what real
   * flock does with a lone operand.
   */
  operands?: number;
  /** They stand before its options or not at all: `setarch x86_64 -R CMD`, `setarch -R CMD`. */
  operandsFirst?: boolean;
  /** Without one, each of its options is read both ways. */
  options?: OptionGrammar;
}

/**
 * xargs's own value-taking short flags (GNU and BSD), part of its entry in
 * `WRAPPERS`. Read with sudo's table instead, `xargs -I {}` left `{}`
 * looking like the command and the verb xargs really runs hid behind it
 * (measured in review: `xargs -I {} cp {} /root/.ssh/authorized_keys` passed).
 */
const XARGS_VALUE_FLAGS = ['-I', '-J', '-d', '-E', '-n', '-s', '-P', '-R', '-L', '-S'];

/**
 * setarch and the names it goes by, which take no architecture. An architecture is itself
 * one of those names, so `setarch x86_64 CMD` is read through both.
 */
const SETARCH_OPTIONS = options([], ['-B', '--32bit', '-F', '--fdpic-funcptrs', '-I', '--short-inode', '-L',
  '--addr-compat-layout', '-R', '--addr-no-randomize', '-S', '--whole-seconds', '-T', '--sticky-timeouts', '-X',
  '--read-implies-exec', '-Z', '--mmap-page-zero', '-3', '--3gb', '--4gb', '--uname-2.6', '-v', '--verbose', '--list']);
const SETARCH_NAMES = ['linux32', 'linux64', 'uname26', 'i386', 'i486', 'i586', 'i686', 'x86_64',
  'ppc', 'ppc32', 'ppc64', 's390', 's390x'];

/**
 * The options are each wrapper's own, from its own manual: coreutils 9.5 (env, nice,
 * stdbuf, timeout, chroot, nohup), util-linux 2.40 (flock, taskset, ionice, chrt,
 * setsid), findutils 4.9 (xargs), procps-ng 4 (watch), GNU time 1.9, strace 6 and ltrace
 * 0.7, plus the BSD spellings where they differ (`env -P`, `chroot -u/-g/-G`, `xargs
 * -J/-R/-S`) and bash's `command`/`exec` builtins. From the usage text of Debian 12:
 * prlimit, unshare, nsenter, choom, uclampset and setarch (util-linux 2.38, with the
 * options later releases added), logsave and runcon; ssh-agent from there and from macOS.
 * No copy was at hand for screen, faketime and the systemd tools: an option missing from
 * theirs is read both ways.
 *
 * A wrapper's flags are its own: `-p` is sudo's prompt and takes a value, while xargs's
 * and time's `-p` take none, and reading one as the other swallowed the command word
 * (`xargs -p rm -rf /`).
 *
 * Long options attached with `=` never take the next word and need no entry.
 * Optional-argument options (`xargs -i`, `watch -d`) only ever attach theirs,
 * so they are listed as taking none.
 */
const WRAPPERS: Record<string, Wrapper> = Object.assign(
  Object.create(null) as Record<string, Wrapper>,
  {
    nohup: {},
    perf: { operands: 1 },
    // `busybox <applet>` runs the applet, so it wraps rather than interprets.
    busybox: {},
    env: { options: options(
      ['-u', '--unset', '-C', '--chdir', '-S', '--split-string', '-P'],
      ['-i', '--ignore-environment', '-0', '--null', '-v', '--debug', '-'],
    ) },
    nice: { options: options(['-n', '--adjustment'], []) },
    ionice: { options: options(
      ['-c', '--class', '-n', '--classdata', '-p', '--pid', '-P', '--pgid', '-u', '--uid'],
      ['-t', '--ignore'],
    ) },
    command: { options: options([], ['-p']) },
    exec: { options: options(['-a'], ['-c', '-l']) },
    setsid: { options: options([], ['-c', '--ctty', '-f', '--fork', '-w', '--wait']) },
    stdbuf: { options: options(['-i', '--input', '-o', '--output', '-e', '--error'], []) },
    timeout: { operands: 1, options: options(
      ['-s', '--signal', '-k', '--kill-after'],
      ['-v', '--verbose', '-f', '--foreground', '-p', '--preserve-status'],
    ) },
    chrt: { options: options(
      ['-T', '--sched-runtime', '-P', '--sched-period', '-D', '--sched-deadline'],
      ['-a', '--all-tasks', '-b', '--batch', '-d', '--deadline', '-e', '--ext', '-f', '--fifo',
        '-i', '--idle', '-o', '--other', '-r', '--rr', '-R', '--reset-on-fork', '-m', '--max',
        '-p', '--pid', '-v', '--verbose'],
    ) },
    // `-c`/`--cpu-list` only changes how the mask operand is read; it takes
    // none of its own, and the mask still fills taskset's one operand slot.
    taskset: { operands: 1, options: options([], ['-a', '--all-tasks', '-p', '--pid', '-c', '--cpu-list']) },
    xargs: { options: options(
      [...XARGS_VALUE_FLAGS, '-a', '--arg-file', '--delimiter', '--max-args', '--max-procs',
        '--max-chars', '--process-slot-var'],
      ['-0', '--null', '-p', '--interactive', '-r', '--no-run-if-empty', '-t', '--verbose',
        '-x', '--exit', '-o', '--open-tty', '--show-limits', '-e', '-i', '-l'],
    ) },
    watch: { options: options(
      ['-n', '--interval', '-q', '--equexit'],
      ['-b', '--beep', '-c', '--color', '-C', '--no-color', '-d', '--differences', '-e',
        '--errexit', '-g', '--chgexit', '-p', '--precise', '-t', '--no-title', '-w',
        '--no-wrap', '-x', '--exec', '-r', '--no-rerun'],
    ) },
    strace: { options: options(
      ['-o', '-e', '-p', '-s', '-S', '-u', '-U', '-a', '-b', '-I', '-X', '-P', '-E', '-O'],
      ['-c', '-C', '-d', '-D', '-f', '-F', '-h', '-i', '-k', '-n', '-q', '-r', '-t', '-T',
        '-v', '-V', '-w', '-x', '-y', '-z', '-Z', '-ff', '-tt', '-ttt', '-qq', '-xx', '-yy'],
    ) },
    ltrace: { options: options(
      ['-a', '-A', '-D', '-e', '-F', '-l', '-n', '-o', '-p', '-s', '-u', '-w', '-x'],
      ['-b', '-c', '-C', '-d', '-f', '-h', '-i', '-L', '-r', '-S', '-t', '-tt', '-ttt', '-T', '-V'],
    ) },
    valgrind: { options: options([], ['-h', '-v', '-q', '-d', '--help', '--version']) },
    flock: { operands: 1, options: options(
      ['-w', '--wait', '--timeout', '-E', '--conflict-exit-code'],
      ['-s', '--shared', '-x', '-e', '--exclusive', '-u', '--unlock', '-n', '--nb',
        '--nonblock', '-o', '--close', '-F', '--no-fork', '--verbose', '-h', '--help',
        '-V', '--version'],
    ) },
    chroot: { operands: 1, options: options(['--userspec', '--groups', '-u', '-g', '-G'], ['--skip-chdir']) },
    time: { options: options(
      ['-o', '--output', '-f', '--format'],
      ['-p', '--portability', '-a', '--append', '-v', '--verbose', '-q', '--quiet'],
    ) },
    // Its limits take an attached value only: `-n512`, and `-n 512 id` runs `512`.
    prlimit: { options: options(
      ['-p', '--pid', '-o', '--output'],
      ['--noheadings', '--raw', '--verbose', '-c', '-d', '-e', '-f', '-i', '-l', '-m', '-n', '-q', '-r',
        '-s', '-t', '-u', '-v', '-x', '-y'],
    ) },
    unshare: { options: options(
      ['-R', '--root', '-w', '--wd', '-S', '--setuid', '-G', '--setgid', '-l', '--load-interp', '--map-user',
        '--map-users', '--map-group', '--map-groups', '--propagation', '--setgroups', '--monotonic', '--boottime'],
      ['-m', '--mount', '-u', '--uts', '-i', '--ipc', '-n', '--net', '-p', '--pid', '-U', '--user', '-C', '--cgroup',
        '-T', '--time', '-f', '--fork', '-r', '--map-root-user', '-c', '--map-current-user', '--map-auto',
        '--mount-proc', '--mount-binfmt', '--keep-caps', '--kill-child'],
    ) },
    logsave: { operands: 1, options: options([], ['-a', '-s', '-v']) },
    'ssh-agent': { options: options(['-a', '-A', '-E', '-P', '-t', '-O'], ['-c', '-D', '-d', '-k', '-s', '-T', '-U', '-u', '-V']) },
    screen: { options: options(
      ['-S', '-c', '-e', '-h', '-p', '-s', '-t', '-T', '-Logfile'],
      ['-a', '-A', '-d', '-D', '-i', '-l', '-L', '-ls', '-list', '-m', '-O', '-q', '-Q', '-r', '-R', '-RR', '-U',
        '-v', '-wipe', '-x', '-X'],
    ) },
    choom: { options: options(['-n', '--adjust', '-p', '--pid'], []) },
    uclampset: { options: options(['-m', '-M', '-p', '--pid'], ['-a', '--all-tasks', '-s', '--system', '-R', '--reset-on-fork', '-v', '--verbose']) },
    runcon: { operands: 1, operandsFirst: true, options: options(['-t', '--type', '-u', '--user', '-r', '--role', '-l', '--range'], ['-c', '--compute']) },
    faketime: { operands: 1, options: options(['-p', '--date-prog'], ['-f', '-m']) },
    'systemd-run': { options: options(
      ['-H', '--host', '-M', '--machine', '-C', '--capsule', '-E', '--setenv', '-p', '--property', '-u', '--unit',
        '--description', '--slice', '--uid', '--gid', '--nice', '--working-directory', '--service-type',
        '--on-active', '--on-boot', '--on-startup', '--on-unit-active', '--on-unit-inactive', '--on-calendar',
        '--path-property', '--socket-property', '--timer-property', '--job-mode', '--background'],
      ['-h', '--help', '--version', '-r', '--remain-after-exit', '-d', '--same-dir', '-P', '--pipe', '-S', '--shell', '-q', '--quiet',
        '-G', '--collect', '-t', '--pty', '-T', '--pty-late', '-v', '--verbose', '--user', '--system', '--scope',
        '--wait', '--no-block', '--no-ask-password', '--send-sighup', '--slice-inherit', '--ignore-failure'],
    ) },
    'systemd-inhibit': { options: options(
      ['--what', '--who', '--why', '--mode'], ['--list', '--no-pager', '--no-legend', '--no-ask-password'],
    ) },
    'systemd-cat': { options: options(
      ['-t', '--identifier', '-p', '--priority', '--stderr-priority', '--level-prefix', '--namespace'], [],
    ) },
    // The namespaces take an attached file only.
    nsenter: { options: options(
      ['-t', '--target', '-S', '--setuid', '-G', '--setgid', '-W', '--wdns', '-N', '--net-socket'],
      ['-a', '--all', '-m', '--mount', '-u', '--uts', '-i', '--ipc', '-n', '--net', '-p', '--pid', '-C', '--cgroup',
        '-U', '--user', '-T', '--time', '-r', '--root', '-w', '--wd', '-e', '--env', '-F', '--no-fork',
        '-c', '--join-cgroup', '-Z', '--follow-context', '--preserve-credentials', '--keep-caps', '--user-parent',
        '-h', '--help', '-V', '--version'],
      'mnuipCUTrw',
    ) },
    setarch: { operands: 1, operandsFirst: true, options: SETARCH_OPTIONS },
    ...Object.fromEntries(SETARCH_NAMES.map((name): [string, Wrapper] => [name, { options: SETARCH_OPTIONS }])),
  } satisfies Record<string, Wrapper>,
);

/** The wrapper of that folded name, if it is one. */
export function wrapperNamed(name: string): Wrapper | undefined {
  return WRAPPERS[name];
}

/** Whether an option word of a wrapper takes the next word as its value: yes, no, or not known here. */
export function wrapperOptionTakesValue(wrapper: string, word: string): boolean | undefined {
  // `--name=value` carries its own value; `--` ends the options.
  if (word === '--' || (word.startsWith('--') && word.includes('='))) return false;
  const grammar = WRAPPERS[wrapper]?.options;
  if (grammar === undefined) return undefined;
  if (grammar.takesValue.has(word)) return true;
  if (grammar.takesNone.has(word)) return false;
  if (word.startsWith('--')) return undefined;
  // `nice -5`, `head -5`: a number as the option itself.
  if (/^-\d+$/.test(word)) return false;
  // A short-option cluster, read the way getopt reads it: switches until the
  // first flag that takes a value, which takes the rest of the word if there is
  // any (`stdbuf -oL`, `timeout -s9`) and the next word if not (`flock -nw 5`).
  for (let k = 1; k < word.length; k++) {
    const flag = `-${word[k]}`;
    if (grammar.takesValue.has(flag)) return k === word.length - 1;
    if (grammar.attaches.includes(word[k])) return false;
    if (!grammar.takesNone.has(flag)) return undefined;
  }
  return false;
}

/**
 * What is attached to `letter` in a word of a wrapper's short options, behind any of its
 * switches (`-tpUser=root`); '' when it is the last letter, null when it is not there.
 */
export function attachedToLetter(wrapper: string, word: string, letter: string): string | null {
  const grammar = WRAPPERS[wrapper]?.options;
  if (!/^-[^-]/.test(word)) return null;
  for (let k = 1; k < word.length; k++) {
    if (word[k] === letter) return word.slice(k + 1);
    if (grammar?.takesNone.has(`-${word[k]}`) !== true || grammar.attaches.includes(word[k])) return null;
  }
  return null;
}

/**
 * The words behind `words[index]`, a `wrapper`, that may be its options and their values,
 * under the reading that goes furthest: an option not known here is taken to have a value,
 * unless what follows it is an option too.
 */
export function ownOptions(wrapper: string, words: string[], index: number): string[] {
  let end = index + 1;
  while (end < words.length && words[end].startsWith('-') && words[end] !== '--') {
    const takesNext = wrapperOptionTakesValue(wrapper, words[end]) ?? !words[end + 1]?.startsWith('-');
    end += takesNext ? 2 : 1;
  }
  return words.slice(index + 1, end);
}
