/**
 * Where another command may stand on the line of one no table lists
 * (GHSA-c6jf-wvpc-9rj9).
 *
 * `unknownwrap sudo id` was `safe`, because the operands of a binary nobody listed were
 * read by nobody. A list of wrappers cannot be complete, so the places a command stands
 * in for a wrapper are looked at whatever the binary is called. It is a guess: what is
 * found there makes the line `destructive`, never more, and never refuses it.
 *
 * Few places, because most words of most commands are names: `apt install sudo`,
 * `docker restart web`, `git checkout su`.
 */

/**
 * Commands whose first operand is a name or a file by design, and which run neither:
 * `usermod sudo`, `man reboot`, `rm sudo`, `service docker restart`. Beside the readers
 * the classifier vouches for already.
 */
export const OPERANDS_ARE_NAMES: ReadonlySet<string> = new Set([
  // Packages
  'dpkg', 'rpm', 'pacman', 'apt', 'apt-get', 'yum', 'dnf', 'apk', 'zypper', 'pip', 'pip3',
  'dpkg-query', 'apt-cache', 'apt-mark', 'apt-file', 'aptitude', 'debsums', 'debconf-show',
  // Accounts
  'usermod', 'useradd', 'userdel', 'adduser', 'deluser', 'groupadd', 'groupmod', 'groupdel', 'addgroup', 'delgroup',
  'gpasswd', 'groups', 'getent', 'chage', 'passwd', 'last', 'lastlog', 'lastb', 'finger',
  // Manuals and names
  'man', 'whatis', 'apropos', 'type', 'hash', 'compgen', 'locate', 'namei',
  // Searching, reading and editing a file
  'egrep', 'fgrep', 'zgrep', 'bzgrep', 'xzgrep', 'rg', 'ag', 'ack', 'findstr', 'less', 'more', 'most', 'bat', 'nano', 'emacs',
  'zcat', 'bzcat', 'xzcat', 'zless', 'zdiff', 'cmp', 'tree', 'tac', 'nl', 'od', 'xxd', 'hexdump',
  // Checksums, binaries, attributes and the audit log
  'sha256sum', 'md5sum', 'sha1sum', 'sha224sum', 'sha384sum', 'sha512sum', 'b2sum', 'cksum', 'shasum',
  'ldd', 'readelf', 'objdump', 'nm', 'strings', 'getcap', 'lsattr', 'chcon', 'restorecon', 'ausearch', 'auditctl', 'aureport',
  // Messages, processes and services
  'logger', 'wall', 'notify-send', 'pgrep', 'pkill', 'killall', 'pidof', 'service', 'rc-service', 'chkconfig',
  'update-rc.d', 'invoke-rc.d', 'update-alternatives',
  // Files
  'rm', 'cp', 'mv', 'ln', 'touch', 'mkdir', 'install', 'rsync', 'tar', 'chattr', 'setfacl', 'chmod', 'chown',
  'mysqladmin', 'redis-cli', 'virsh', 'curl', 'wget', 'git',
]);

/**
 * Commands whose first operand is their own verb (`vagrant halt`, `npm install -g rm`), and
 * which run what stands behind an `exec` or a `--` all the same (`npm exec -- CMD`).
 */
export const FIRST_OPERAND_IS_A_VERB: ReadonlySet<string> = new Set([
  'systemctl', 'supervisorctl', 'vagrant', 'qm', 'pct', 'npm', 'brew',
]);

/** Of these, the ones that hand what follows a `--` to a script or take it for names, but behind these words. */
const DASHES_END_OPTIONS: ReadonlySet<string> = new Set(['npm', 'brew']);
const RUNS_OPERANDS: ReadonlySet<string> = new Set(['exec', 'x']);

/** More places than this in one command are not followed: it is then not known what it runs. */
export const MOST_PLACES = 32;

/**
 * The indexes in `args` where a command may start, a few more than `MOST_PLACES` at most:
 *
 *  - the first word with only options before it, and every word that may be the value of
 *    one (`-n 5 CMD`, `-v CMD`);
 *  - the word after a lone `--`;
 *  - after each `exec`, the same again, with one name allowed before the command (`bundle
 *    exec CMD`, `docker exec -it NAME CMD`, `ip netns exec NAME CMD`). Any of them may be
 *    the subcommand: `docker --config exec exec NAME CMD`.
 *
 * @param head The command `args` are the operands of.
 */
export function commandPlaces(head: string, args: string[]): number[] {
  const places = new Set<number>();
  const walk = (from: number, names: number): void => {
    let left = names;
    /** The option before may take this word as its value. */
    let owed = false;
    for (let i = from; i < args.length && left > 0 && args[i] !== '--' && places.size <= MOST_PLACES; i++) {
      if (args[i].startsWith('-')) {
        owed = !args[i].includes('=');
        continue;
      }
      places.add(i);
      if (!owed) left--;
      owed = false;
    }
  };
  if (!FIRST_OPERAND_IS_A_VERB.has(head)) walk(0, 1);
  const dashes = args.indexOf('--');
  const isCommand = !DASHES_END_OPTIONS.has(head) || args.slice(0, dashes).some((word) => RUNS_OPERANDS.has(word));
  if (dashes !== -1 && dashes + 1 < args.length && isCommand) places.add(dashes + 1);
  for (let i = 0; i < args.length && places.size <= MOST_PLACES; i++) {
    if (args[i] === 'exec') walk(i + 1, 2);
  }
  return [...places];
}
