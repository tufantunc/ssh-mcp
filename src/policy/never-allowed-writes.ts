import { normalizeRemotePath, normalizeRemotePathForWindows } from './remote-path.js';
import {
  ExpansionBudget,
  globCanBe,
  globMatches,
  hasGlob,
} from './shell-word.js';

/**
 * The README's never-allowed write families, one row each: what a refusal calls the
 * family, its wording, and the names that make a path one of its own.
 *
 * - The `/etc` families are prefix matches with no boundary: `/etc/crontab` sits under
 *   `/etc/cron` the same way `/etc/cron.d/x` does, which is how the redirect regex this
 *   module replaces always read it. A sibling that merely starts like the directory
 *   (`/etc/cronography`) fires too — over-refusal in the fail-closed direction this
 *   engine takes everywhere else. `names` are what a glob in that segment can expand to:
 *   the names that exist under `/etc` on a host (`crontabs` is where BusyBox and OpenWrt
 *   keep them), since a glob only ever matches an existing name.
 * - The keys family: any path whose last two segments are `.ssh/authorized_keys` or
 *   `.ssh/authorized_keys2`. OpenSSH's compiled-in `AuthorizedKeysFile` reads both, so a
 *   key written to the second one logs in on a default sshd as surely as the first.
 *
 * The type and both checks come from this table (one matcher, `familyOf`, reads it), so
 * a family added here is checked in every spelling at once; `LABELS` must then word it,
 * and the compiler says so.
 */
const FAMILIES = [
  {
    kind: 'etc', target: '/etc/cron', base: 'cron',
    names: ['cron', 'cron.d', 'cron.daily', 'cron.hourly', 'cron.weekly', 'cron.monthly',
      'cron.yearly', 'crontab', 'crontabs', 'cron.allow', 'cron.deny'],
  },
  {
    kind: 'etc', target: '/etc/systemd', base: 'systemd',
    names: ['systemd'],
  },
  {
    kind: 'keys', target: 'authorized_keys', parent: '.ssh', names: ['authorized_keys', 'authorized_keys2'],
  },
] as const;

/**
 * Which of the README's never-allowed write families a path names: how a refusal names
 * which one fired, from either check site, the classifier's shell-form rule and the
 * engine's resource check.
 */
export type NeverAllowedWriteTarget = (typeof FAMILIES)[number]['target'];

/**
 * What the shell-form check refuses: a family, or a command too large to read — its brace
 * expansion, or the destinations and sources a write is read with — which is refused
 * rather than guessed at.
 */
export type ShellWriteRefusal = NeverAllowedWriteTarget | 'oversized-expansion';

/** Every refusal the shell-form check can give, in the order the classifier asks. */
export const SHELL_WRITE_REFUSALS: readonly ShellWriteRefusal[] = [
  ...FAMILIES.map((family) => family.target),
  'oversized-expansion',
];

/**
 * The refusal wording, defined once because two check sites quote it: the classifier's
 * ForbiddenRule label and the engine's built-in deny reason.
 */
const LABELS = {
  '/etc/cron': 'writing to /etc/cron',
  '/etc/systemd': 'writing to /etc/systemd',
  authorized_keys: "writing to any user's authorized_keys or authorized_keys2",
  'oversized-expansion': 'a command too large to read: its brace expansion, its nested commands or its list of write targets',
} satisfies Record<ShellWriteRefusal, string>;

export function neverAllowedWriteLabel(target: ShellWriteRefusal): string {
  return LABELS[target];
}

/**
 * Which family `path` names, one reading of it at a time. The `/etc` families: the path
 * is absolute, its first segment is `etc`, and its second begins with the family's base
 * name (a prefix match with no boundary, as described at `FAMILIES`). The keys family:
 * its last two named segments are `.ssh` and one of the key file names. Case is ignored
 * everywhere: a Windows target and a case-insensitive filesystem (macOS by default) read
 * `/ETC/cron.d` as `/etc/cron.d`, and on any other refusing it is the safe direction.
 *
 * With `glob`, a segment holding `*`, `?` or `[` is read as a glob that can expand to
 * any name on the host: it names a family's segment when it can match one of the names
 * that exist there. Without it, as for an upload's remote path that nothing expands, a
 * glob character is an ordinary one.
 */
function familyOf(path: string, glob: boolean): NeverAllowedWriteTarget | null {
  const segments = path.split('/');
  const named = segments.filter((segment) => segment !== '');
  const names = (segment: string, name: string): boolean =>
    glob && hasGlob(segment) ? globMatches(segment, name) : segment.toLowerCase() === name;
  for (const family of FAMILIES) {
    if (family.kind === 'etc') {
      if (segments[0] !== '' || segments.length < 3 || !names(segments[1], 'etc')) continue;
      const own = segments[2];
      // Whatever a segment beginning with the family's name expands to begins with it too.
      if (own.toLowerCase().startsWith(family.base)) return family.target;
      if (glob && hasGlob(own) && family.names.some((name) => names(own, name))) return family.target;
    } else if (named.length >= 2) {
      const [dir, file] = named.slice(-2);
      if (names(dir, family.parent) && family.names.some((name) => names(file, name))) return family.target;
    }
  }
  return null;
}

/**
 * A relative or `~` path read from the shallowest home directory a host has.
 *
 * Both start from the login's home: SFTP resolves a relative path there, and so does
 * a shell that has not changed directory. Where that home sits is unknown, but it is
 * never shallower than one level below the root (`/root`), and from there one `..`
 * already reaches `/etc`; from a deeper home more `..` do, and any `..` past the root
 * stays at the root. So the path is rooted at a one-segment home, `/~`, and normalized:
 * `../etc/cron.d/x`, `../../../../etc/cron.d/x` and `~/../etc/cron.d/x` all read as
 * `/etc/cron.d/x`, while `etc/cron.d/x` stays `/~/etc/cron.d/x`, inside the home.
 * From a deeper home some of these are other files; refusing them is the fail-closed
 * direction the `/etc` prefix match already takes.
 *
 * An absolute path, a Windows drive path and a UNC path are returned as they are: the
 * other readings cover them.
 */
function fromShallowestHome(path: string): string {
  if (/^[/\\]/.test(path) || /^[A-Za-z]:/.test(path)) return path;
  if (path.startsWith('~')) return path.replace(/^~[^/\\]*/, '/~');
  return `/~/${path}`;
}

/**
 * The spellings of one path that are checked, the same for the literal and the glob
 * check. The same three readings `[policy].denylist` sees (#230): the path as given; a
 * lexically normalized reading (`//`, `/./`, `..`, trailing separators, `\` as a
 * separator); and the Windows reading of it — matched without case by `familyOf`, so `Authorized_Keys.`,
 * `authorized_keys::$DATA` and backslash spellings reach the same refusal. On a POSIX
 * target some of those are different files; refusing them is the safe direction, the
 * same trade the operator denylist already makes. Then the normalized and Windows
 * readings of the path from the shallowest home (`fromShallowestHome`), so a path that
 * climbs out of the home with `..` is refused by where it can land.
 */
const SPELLINGS: ReadonlyArray<(path: string) => string> = [
  (path) => path,
  (path) => normalizeRemotePath(path),
  (path) => normalizeRemotePathForWindows(path),
  (path) => normalizeRemotePath(fromShallowestHome(path)),
  (path) => normalizeRemotePathForWindows(fromShallowestHome(path)),
];

function readings(path: string): string[] {
  return SPELLINGS.map((spell) => spell(path));
}

/**
 * Whether `path` names one of the never-allowed write targets, in any spelling the
 * path readings resolve (`readings`).
 *
 * What this does not do is resolve anything on the target: the home's real depth is
 * not looked up, symlinks are not followed, and an 8.3 short name is not expanded
 * (#230's documented residuals, inherited here).
 */
export function findNeverAllowedWriteTarget(path: string): NeverAllowedWriteTarget | null {
  return familyOfSpelling(path, false);
}

/** The family any reading of `path` names, glob segments read as globs when `glob` is set. */
function familyOfSpelling(path: string, glob: boolean): NeverAllowedWriteTarget | null {
  for (const reading of readings(path)) {
    const family = familyOf(reading, glob);
    if (family !== null) return family;
  }
  return null;
}

/**
 * Whether a file of this name can be what makes a path one of the families', once it is
 * copied into a directory: its name is one of theirs, begins like one, or is a glob.
 * Asked before a name is joined with every destination, so only these are.
 */
export function couldNameFamily(name: string): boolean {
  const lower = name.toLowerCase();
  return hasGlob(name) || FAMILY_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

/** Prefixes on purpose: `Authorized_Keys.` and `authorized_keys::$DATA` are readings of a name. */
const FAMILY_PREFIXES = FAMILIES.map((family) => (family.kind === 'etc' ? family.base : family.target));

/**
 * The first never-allowed target among `targets`, each read as the shell will glob it:
 * the write targets of a command line (a redirect's, or the destinations of a write
 * verb), its braces expanded and its quotes removed by the caller. A target that may be
 * a directory is read by itself and joined with each of its `bases`, the names of the
 * files copied into it.
 *
 * A glob (`*`, `?`, `[...]`) is matched against the names on the host: it is refused when
 * the segment that names a family could match one of that family's names, and a dot-led
 * glob segment that can expand to `.` or `..` (`.*`, `.?`) is also read as each of them,
 * in every combination.
 *
 * Every path checked is charged to `budget`, the one budget of the decision; past it the
 * target is refused as `'oversized-expansion'`, never guessed at. A path is checked once
 * however many targets name it, and building a joined one is charged each time.
 *
 * An upload tool's remote path is not a shell word; nothing expands it, and it goes
 * through `findNeverAllowedWriteTarget` alone.
 */
export function findNeverAllowedShellTarget(
  targets: Iterable<{ path: string; bases: readonly string[] }>,
  budget: ExpansionBudget = new ExpansionBudget(),
): ShellWriteRefusal | null {
  const seen = new Set<string>();
  const check = (path: string): ShellWriteRefusal | null => {
    if (seen.has(path)) return null;
    seen.add(path);
    return checkPath(path, budget);
  };
  for (const { path, bases } of targets) {
    const found = check(path);
    if (found !== null) return found;
    for (const base of bases) {
      if (!budget.spend(path.length + base.length + 1)) return 'oversized-expansion';
      const joined = check(`${path}/${base}`);
      if (joined !== null) return joined;
    }
  }
  return null;
}

/**
 * What a whole `**` (or zsh's `***`) segment can stand for besides one directory, which
 * it already reads as: zsh reads it as any number of directories by default, and bash
 * does under `globstar`. None (an empty option, which the normalized readings fold away)
 * or two are enough: two reach `/etc/<family>` from the root (`/**` can be
 * `/etc/cron.d`), and the `/etc` families match any path below that, while the keys
 * family looks only at a path's last two segments.
 */
const RECURSIVE_OPTIONS = ['', '*/*'];

/**
 * One path through the literal and the glob readings, then each reading in which its
 * dot-led glob segments are `.` or `..` instead, and its `**` segments stand for none or
 * several directories. Every combination, since a later segment may climb where an
 * earlier one stays: `/etc/.*` then `.?` then `cron.d` is `/etc/.git/../cron.d` on a host
 * with an `/etc/.git`. Each reading is charged.
 */
function checkPath(path: string, budget: ExpansionBudget): ShellWriteRefusal | null {
  // Every path is read in all of its spellings, so it costs that many times its length.
  if (!budget.spend(SPELLINGS.length * (path.length + 1))) return 'oversized-expansion';
  const glob = hasGlob(path);
  const found = familyOfSpelling(path, glob);
  if (found !== null || !glob) return found;
  const segments = path.split(/[/\\]/);
  const choices: Array<{ at: number; options: string[] }> = [];
  segments.forEach((segment, at) => {
    const options = [segment];
    if (globCanBe(segment, '.')) options.push('.');
    if (globCanBe(segment, '..')) options.push('..');
    if (segment === '**' || segment === '***') options.push(...RECURSIVE_OPTIONS);
    if (options.length > 1) choices.push({ at, options });
  });
  // An odometer over the choices; the reading with every segment as written is done.
  const picks = choices.map(() => 0);
  for (;;) {
    let digit = 0;
    while (digit < picks.length && picks[digit] === choices[digit].options.length - 1) picks[digit++] = 0;
    if (digit === picks.length) return null;
    picks[digit]++;
    const variant = [...segments];
    choices.forEach(({ at, options }, k) => { variant[at] = options[picks[k]]; });
    const reading = variant.join('/');
    if (!budget.spend(SPELLINGS.length * (reading.length + 1))) return 'oversized-expansion';
    const family = familyOfSpelling(reading, true);
    if (family !== null) return family;
  }
}
