import { couldNameFamily } from './never-allowed-writes.js';
import { globbedNames, hasGlob } from './shell-word.js';

/**
 * The verbs whose argv names the file they write, and which of their words those are.
 *
 * A closed list, on purpose. Every other verb is a documented residual: a guess about an
 * unrecognised binary's operands must not reach the never-allowed list (the
 * `speculativeOperands: false` ruling), and #230's decision 1 already ruled that
 * extracting paths from shell text can never be complete, so the README lists these
 * forms and names the rest as governed by class and approval instead.
 *
 * Where a word's part is not certain, it is read as every part it may have. An option of
 * `cp`, `mv` or `install` that takes a value on one system takes none on another (`cp -S`
 * is a suffix to GNU and a flag to BSD, `-Z` took a value in older coreutils), GNU
 * permutes its argv and BSD does not, and `nullglob` drops a glob that matches nothing.
 * Reading too many destinations only refuses more.
 */

/** A path a verb may write, and the names of what may be copied into it if it is a directory. */
export interface WriteTarget {
  path: string;
  bases: readonly string[];
}

/** What a short option letter does with a word after it. */
type LetterKind = 'flag' | 'value' | 'varies' | 'target' | 'directory';

interface CopyVerb {
  /** The letters that take no value on any system. */
  flags: string;
  /** The letters that take a value wherever they exist. */
  values: string;
}

/**
 * From GNU coreutils 9, BusyBox and the BSD and macOS manuals. A letter in neither list
 * may take a value or not (`install -M` is a flag to older BSDs), and so may one nobody
 * listed.
 */
const COPY_VERBS: ReadonlyMap<string, CopyVerb> = new Map([
  ['cp', { flags: 'abcdfiHlLnNpPrRsTuvxX', values: '' }],
  ['mv', { flags: 'bfhinTuv', values: '' }],
  ['install', { flags: 'bcCpsUv', values: 'fghlmNo' }],
]);

/**
 * The long options common enough to be worth reading exactly, spelled whole: true when
 * the next word is its value. Any other long option may take the next word or not.
 */
const LONG_OPTIONS: ReadonlyMap<string, boolean> = new Map([
  ...['archive', 'attributes-only', 'backup', 'compare', 'debug', 'dereference', 'force', 'interactive', 'link',
    'no-clobber', 'no-dereference', 'no-target-directory', 'one-file-system', 'parents', 'preserve',
    'preserve-timestamps', 'recursive', 'reflink', 'remove-destination', 'strip', 'strip-trailing-slashes',
    'symbolic-link', 'update', 'verbose'].map((name): [string, boolean] => [name, false]),
  ...['group', 'mode', 'no-preserve', 'owner', 'sparse', 'strip-program', 'suffix']
    .map((name): [string, boolean] => [name, true]),
]);

function letterKind(verb: string, letters: CopyVerb, letter: string): LetterKind {
  if (letter === 't') return 'target';
  if (letter === 'd' && verb === 'install') return 'directory';
  if (letters.flags.includes(letter)) return 'flag';
  return letters.values.includes(letter) ? 'value' : 'varies';
}

/** What one word that starts with `-` may be. */
interface OptionReading {
  /** Whether the word after it is its value: always, never, or on some systems. */
  takesNext: 'always' | 'never' | 'maybe';
  /** It may be a `-t`/`--target-directory`: the directory attached to it, or `''` for the next word. */
  target: string | null;
  /** That is what it is, on every system that has the option. */
  certainTarget: boolean;
  /** It may be `install -d`. */
  createsDirectories: boolean;
}

function readOption(verb: string, letters: CopyVerb, word: string): OptionReading {
  const plain = { target: null, certainTarget: false, createsDirectories: false };
  if (word.startsWith('--')) {
    const eq = word.indexOf('=');
    const name = word.slice(2, eq === -1 ? undefined : eq);
    const target = name !== '' && 'target-directory'.startsWith(name);
    const known = LONG_OPTIONS.get(name);
    let takesNext: OptionReading['takesNext'] = 'maybe';
    if (eq !== -1 || name === '' || known === false) takesNext = 'never';
    else if (target || known === true) takesNext = 'always';
    return {
      takesNext,
      target: target ? word.slice(eq === -1 ? word.length : eq + 1) : null,
      certainTarget: target,
      createsDirectories: verb === 'install' && name !== '' && 'directory'.startsWith(name),
    };
  }
  let createsDirectories = false;
  let certain = true;
  for (let i = 1; i < word.length; i++) {
    const kind = letterKind(verb, letters, word[i]);
    const last = i === word.length - 1;
    // Behind a letter that varies, this one may be that letter's attached value.
    const takesNext = !last ? 'never' : certain ? 'always' : 'maybe';
    if (kind === 'target') {
      return {
        takesNext,
        target: word.slice(i + 1),
        certainTarget: certain,
        createsDirectories,
      };
    }
    if (kind === 'value') return { ...plain, takesNext, createsDirectories };
    if (kind === 'varies') {
      certain = false;
      if (last) return { ...plain, takesNext: 'maybe', createsDirectories };
    }
    if (kind === 'directory') createsDirectories = true;
  }
  return { ...plain, takesNext: 'never', createsDirectories };
}

/** The name a source is copied under: its last segment, separators after it left out. */
function baseOf(source: string): string {
  const separator = (i: number): boolean => source[i] === '/' || source[i] === '\\';
  let end = source.length;
  while (end > 0 && separator(end - 1)) end--;
  let start = end;
  while (start > 0 && !separator(start - 1)) start--;
  return source.slice(start, end);
}

/** The names that may be copied into a directory and make it a protected path, each once. */
function basesOf(words: readonly string[], wholePaths: boolean): string[] {
  const names = new Set<string>();
  for (const word of words) {
    const base = baseOf(word);
    if (couldNameFamily(base)) names.add(base);
    // `cp --parents` copies a source under its whole path.
    if (wholePaths && word.split('/').some(couldNameFamily)) names.add(word);
  }
  return [...names];
}

/**
 * The words of a `cp`, `mv` or `install` that may be its destination.
 *
 * A `-t` that comes before anything uncertain decides it: its directory, and nothing
 * else. Otherwise every word that may be a `-t`'s directory is one, and so is the last
 * operand, found from the end: the last word, and the word before it for as long as the
 * current one may not be an operand after all — an option, a word that may be the value
 * of the option before it, or a glob, which `nullglob` drops when nothing matches it.
 * The first operand is a destination only when it is a glob, which can expand to a
 * source and a destination by itself.
 *
 * Each destination is read with every other word as a source, one list for all of them:
 * more than its own sources, which can only refuse more.
 */
function copyTargets(verb: string, letters: CopyVerb, args: string[]): WriteTarget[] {
  const options = args.map((arg, i): OptionReading | null => {
    if (arg.length < 2 || !arg.startsWith('-')) return null;
    const option = readOption(verb, letters, arg);
    // A glob may match a file named like any other option, or nothing.
    if (hasGlob(arg)) return { ...option, takesNext: 'maybe', certainTarget: false };
    // A value `nullglob` may drop leaves the option to take the word after it.
    return option.takesNext === 'always' && hasGlob(args[i + 1] ?? '') ? { ...option, takesNext: 'maybe' } : option;
  });
  // Beside the rest, not instead of it: after an operand, a `-d` is one itself to BSD.
  const targets: WriteTarget[] = options.some((option) => option?.createsDirectories)
    ? args.map((path) => ({ path, bases: [] })) : [];

  const wholePaths = args.some((arg) => arg.startsWith('--p') && 'parents'.startsWith(arg.slice(2)))
    || args.includes('--path');

  /** The first word that is not an option, nor the value of one on every system: no destination before it. */
  let first = 0;
  /** A `-t` before anything uncertain. */
  let certain = false;
  // After an option that may take the next word, that word may be no option.
  let sure = true;
  for (let option = options[0]; first < args.length && option !== null; option = options[first]) {
    if (args[first] === '--') { first++; break; }
    certain ||= sure && option.certainTarget;
    sure &&= option.takesNext !== 'maybe';
    first += sure && option.takesNext === 'always' ? 2 : 1;
  }

  const directories = new Set<string>();
  /** The end of the last run of words read for a `-t`: one that starts inside it ends there too. */
  let taken = 0;
  options.forEach((option, i) => {
    if (option === null || option.target === null) return;
    // A `-t` with an empty word after it names nothing.
    if (option.target !== '') { directories.add(option.target); return; }
    if (i + 1 < taken) return;
    // The next word, and the one after each glob, which `nullglob` may have dropped.
    for (let k = i + 1; k < args.length; k++) {
      if (args[k] !== '') directories.add(args[k]);
      taken = k + 1;
      if (!hasGlob(args[k])) break;
    }
  });
  if (certain) {
    const bases = basesOf(args, wholePaths);
    for (const path of directories) targets.push({ path, bases });
    return targets;
  }

  /** For each word, the nearest word before it that `nullglob` cannot drop, or -1. */
  const before: number[] = [];
  args.forEach((_, i) => { before.push(i === 0 ? -1 : hasGlob(args[i - 1]) && options[i - 1] === null ? before[i - 1] : i - 1); });
  const mayTakeNext = (i: number): boolean => i >= 0 && options[i] !== null && options[i]?.takesNext !== 'never';
  const mayBeValue = (i: number): boolean => {
    const option = before[i];
    // The word after a certain `-t` is its directory, or the last operand when an option
    // before took the `-t` for its value: what stands before it is a source either way.
    return mayTakeNext(option) && options[option]?.certainTarget !== true;
  };
  const destinations = new Set<string>();
  for (let i = args.length - 1; i >= 0; i--) {
    const glob = hasGlob(args[i]);
    if (args[i] !== '' && (i > first || glob)) destinations.add(args[i]);
    if (!glob && options[i] === null && !mayBeValue(i)) break;
  }
  const bases = basesOf(args.slice(0, -1), wholePaths);
  for (const path of destinations) targets.push({ path, bases });
  if (directories.size > 0) {
    const all = basesOf(args, wholePaths);
    for (const path of directories) targets.push({ path, bases: all });
  }
  return targets;
}

/**
 * Each verb with the reader of its targets. `tee` writes every operand (its options name
 * no protected path), `dd` the value of `of=`, and `cp`, `mv` and `install` their
 * destination, so `cp authorized_keys ~/.ssh/` is caught rather than only `cp k
 * ~/.ssh/authorized_keys`.
 */
const WRITE_VERBS: ReadonlyMap<string, (args: string[]) => WriteTarget[]> = new Map([
  ['tee', (args: string[]) => args.map((path) => ({ path, bases: [] }))],
  ['dd', (args: string[]) => args.filter((a) => a.startsWith('of=')).map((a) => ({ path: a.slice(3), bases: [] }))],
  ...[...COPY_VERBS].map(([verb, letters]): [string, (args: string[]) => WriteTarget[]] =>
    [verb, (args) => copyTargets(verb, letters, args)]),
]);

/** The write verbs a command word may run: itself, or, when it is a glob, each one it can match (`/bin/c[p]`). */
export function writeVerbsOf(head: string): string[] {
  return WRITE_VERBS.has(head) ? [head] : globbedNames(head, WRITE_VERBS.keys());
}

/** What `verb`, one of `writeVerbsOf`, may write when it runs with `args`. */
export function writeTargetsOf(verb: string, args: string[]): WriteTarget[] {
  return WRITE_VERBS.get(verb)?.(args) ?? [];
}
