import { normalizeRemotePath, normalizeRemotePathForWindows } from './remote-path.js';

/**
 * Which of the README's never-allowed write families a path names.
 *
 * The README sentence covers three targets — writes to `/etc/cron`, `/etc/systemd`
 * and `authorized_keys` — and this type is how a refusal names which one fired,
 * from either check site: the classifier's shell-form rule and the engine's
 * resource check.
 */
export type NeverAllowedWriteTarget = '/etc/cron' | '/etc/systemd' | 'authorized_keys';

/**
 * The `/etc` families are prefix matches with no boundary: `/etc/crontab` sits under
 * `/etc/cron` the same way `/etc/cron.d/x` does, which is how the redirect regex this
 * module replaces always read it. A sibling that merely starts like the directory
 * (`/etc/cronography`) fires too — over-refusal in the fail-closed direction this
 * engine takes everywhere else.
 */
const NEVER_DIRS = ['/etc/cron', '/etc/systemd'] as const;

/**
 * The keys family: any path whose last two segments are `.ssh/authorized_keys` or
 * `.ssh/authorized_keys2`. OpenSSH's compiled-in `AuthorizedKeysFile` reads both, so
 * a key written to the second one logs in on a default sshd as surely as the first.
 */
const KEYS_TAILS = ['/.ssh/authorized_keys', '/.ssh/authorized_keys2'] as const;

/**
 * The refusal wording for a family, defined once because two check sites quote it:
 * the classifier's ForbiddenRule label and the engine's built-in deny reason.
 */
export function neverAllowedWriteLabel(target: NeverAllowedWriteTarget): string {
  switch (target) {
    case '/etc/cron': return 'writing to /etc/cron';
    case '/etc/systemd': return 'writing to /etc/systemd';
    case 'authorized_keys': return "writing to any user's authorized_keys or authorized_keys2";
  }
}

function familyOf(path: string): NeverAllowedWriteTarget | null {
  for (const dir of NEVER_DIRS) {
    if (path.startsWith(dir)) return dir;
  }
  for (const tail of KEYS_TAILS) {
    if (path.endsWith(tail) || path === tail.slice(1)) return 'authorized_keys';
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
 * Whether `path` names one of the never-allowed write targets, in any spelling the
 * path readings resolve.
 *
 * The same three readings `[policy].denylist` sees (#230): the path as given; a
 * lexically normalized reading (`//`, `/./`, `..`, trailing separators, `\` as a
 * separator); and the Windows reading of it, case-insensitively — so `Authorized_Keys.`,
 * `authorized_keys::$DATA` and backslash spellings reach the same refusal. On a POSIX
 * target some of those are different files; refusing them is the safe direction, the
 * same trade the operator denylist already makes.
 *
 * Unlike the operator denylist, it also reads a relative or `~` path from the
 * shallowest home directory (`fromShallowestHome`), so a path that climbs out of the
 * home with `..` is refused by where it can land, not by how it is spelled.
 *
 * What this does not do is resolve anything on the target: the home's real depth is
 * not looked up, symlinks are not followed, and an 8.3 short name is not expanded
 * (#230's documented residuals, inherited here).
 */
export function findNeverAllowedWriteTarget(path: string): NeverAllowedWriteTarget | null {
  const rooted = fromShallowestHome(path);
  return familyOf(path)
    ?? familyOf(normalizeRemotePath(path))
    ?? familyOf(normalizeRemotePathForWindows(path).toLowerCase())
    ?? familyOf(normalizeRemotePath(rooted))
    ?? familyOf(normalizeRemotePathForWindows(rooted).toLowerCase());
}
