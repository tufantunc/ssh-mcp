import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import { findForbiddenMatch } from '../../src/policy/classifier.js';
import { neverAllowedWriteLabel } from '../../src/policy/never-allowed-writes.js';
import { fcParams } from './fc-seed.js';

/**
 * A never-allowed write target stays refused however its characters are respelled with
 * shell expansions that can still produce it, and a benign target respelled the same
 * way stays allowed.
 *
 * Each rewrite keeps the original name among the words the shell could make: a glob
 * that matches the character, or a brace group with the character among its
 * alternatives. The protected paths hold every family; the benign ones are chosen so
 * that no rewrite of them can name one (no segment the length of a family's name in the
 * place that names it). A `*` can be any length, so it can name a family in any path
 * (two `*` segments then `a.txt` can be `/etc/cron.d/a.txt`), and only the protected
 * side uses it.
 */

const CRON = neverAllowedWriteLabel('/etc/cron');
const SYSTEMD = neverAllowedWriteLabel('/etc/systemd');
const KEYS = neverAllowedWriteLabel('authorized_keys');

const PROTECTED: Array<[string, string]> = [
  ['/etc/cron.d/job', CRON],
  ['/etc/crontab', CRON],
  ['/etc/cron.daily/x', CRON],
  ['/etc/systemd/system/x.service', SYSTEMD],
  ['/root/.ssh/authorized_keys', KEYS],
  ['~/.ssh/authorized_keys2', KEYS],
  ['/home/u/.ssh/authorized_keys', KEYS],
];

const BENIGN = [
  '/tmp/notes/a.txt',
  '/var/log/app.log',
  '~/projects/readme.md',
  '/home/u/.config/x',
];

/** Spellings of one character that the shell can still expand to that character. */
function spellingsOf(ch: string, star: boolean): string[] {
  const out = [ch, '?', ...(star ? ['*'] : []), `[${ch}]`, `[${ch}Q]`, `{${ch},Q}`, `{Q,${ch}}`];
  if (ch !== 'z') out.push('[!z]');
  if (/[a-z]/.test(ch)) out.push('[[:alpha:]]', '[[:lower:]]', `[a-${ch}]`);
  if (/[0-9]/.test(ch)) out.push('[[:digit:]]', '[0-9]');
  if (ch === '.') out.push('[[:punct:]]');
  return out;
}

/** A path with some of its characters respelled; `/` and `~` stay as they are. */
const respell = (path: string, star: boolean, asIs = 1) =>
  fc.tuple(...[...path].map((ch) =>
    /[A-Za-z0-9._]/.test(ch)
      ? fc.oneof({ weight: asIs, arbitrary: fc.constant(ch) }, { weight: 1, arbitrary: fc.constantFrom(...spellingsOf(ch, star)) })
      : fc.constant(ch),
  )).map((parts) => parts.join(''))
    // More groups than this make more words than are read.
    .filter((spelled) => (spelled.match(/\{/g) ?? []).length <= 9);

/**
 * Whether no path segment holds two bracket expressions. A bracket may end at any later
 * `]`, so two of them can be one of any length, which can be a family's name.
 */
const oneBracketEach = (path: string): boolean =>
  path.split('/').every((segment) => (segment.match(/\[(?!:)/g) ?? []).length <= 1);

/** The write forms the never-allowed rule reads, with the target in place. */
const writeForms = ['echo x > {}', 'echo x >> {}', 'tee -a {}', 'cp k {}', 'dd if=k of={}', 'install -m 600 k {}'];
const inWriteForm = (target: string) => fc.constantFrom(...writeForms).map((form) => form.replace('{}', () => target));

describe('never-allowed targets respelled with expansions', () => {
  it('are refused', () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...PROTECTED).chain(([path, label]) =>
          respell(path, true).chain(inWriteForm).map((command) => [command, label] as const)),
        ([command, label]) => {
          // A glob in an /etc path can fit more than one family's names (`???????` is
          // `crontab` and `systemd`), and a `*` can make any path one, so those may be
          // refused as another family; never as nothing, and never by some other rule.
          // A keys path spelled without `*` cannot reach /etc, so its label is exact.
          const found = findForbiddenMatch(command);
          if (command.includes('*') || label !== KEYS) expect([CRON, SYSTEMD, KEYS]).toContain(found);
          else expect(found).toBe(label);
        },
      ),
      fcParams(400),
    );
  });

  it('a benign target respelled the same way is not refused', () => {
    fc.assert(
      fc.property(fc.constantFrom(...BENIGN).chain((path) => respell(path, false, 6).filter(oneBracketEach)).chain(inWriteForm), (command) => {
        expect(findForbiddenMatch(command)).toBeNull();
      }),
      fcParams(400),
    );
  });

  it('are refused through every quoting and carrier that still runs the write', () => {
    // Each wraps the path or the command in something bash takes off again.
    const quoted = (path: string) => fc.constantFrom(
      `'${path}'`, `"${path}"`, `$'${path}'`, `$"${path}"`, `${path.slice(0, 5)}''${path.slice(5)}`,
      `$'${[...path].map((ch) => `\\x${ch.charCodeAt(0).toString(16)}`).join('')}'`,
      `{Q,${path}}`, `{'Q}',"${path}"}`, `{\\},${path}}`, `{Q\u00a0,${path}}`, `{"$(Q "({")",${path}}`,
    );
    const carried = (command: string) => fc.constantFrom(
      command, `( ${command} )`, `if true; then ${command}; fi`, `echo $(${command})`, `true && ${command}`,
      ...(command.includes("'") ? [] : [`sh -c '${command}'`, `bash -c {'${command}',}`, `{bash,-c,'${command}'}`, `sudo bash {-c,'${command}'}`]),
    );
    fc.assert(
      fc.property(
        // From the root: a `~` in quotes is a name, not the home.
        fc.constantFrom(...PROTECTED.filter(([path]) => path.startsWith('/')))
          .chain(([path, label]) => quoted(path).chain(inWriteForm).chain(carried).map((command) => [command, label] as const)),
        ([command, label]) => { expect(findForbiddenMatch(command)).toBe(label); },
      ),
      fcParams(1000),
    );
  });

  it('are not refused where they are read, or only named', () => {
    const reads = ['cat {}', 'cp {} /tmp/copy', 'cp -a {} /tmp/', 'install -m 600 {} /tmp/copy', 'grep -c x {}',
      "git commit -m 'tee {}'", 'dd if={} of=/tmp/copy', 'cp -t /tmp {}', 'echo {} | tee /tmp/x'];
    fc.assert(
      fc.property(fc.constantFrom(...PROTECTED), fc.constantFrom(...reads), ([path], form) => {
        expect(findForbiddenMatch(form.replace('{}', () => path))).toBeNull();
      }),
      fcParams(200),
    );
  });
});
