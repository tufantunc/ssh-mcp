import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import { writeTargetsOf } from '../../src/policy/write-verbs.js';
import { copiesOf, destinationsOf, SYSTEMS } from '../unit/policy/copy-argv-oracle.js';
import { fcParams } from './fc-seed.js';

/**
 * Whatever word one of the systems in `copy-argv-oracle.ts` writes to, `writeTargetsOf`
 * names: the permuting getopt and the one that stops at the first operand, each system's
 * own options, and the argv with any of its globs dropped, as `nullglob` drops them. And
 * whatever name a source with a protected one is copied under, it names too.
 */
const operand = fc.constantFrom('a', 'b', '/d', '/e/f', '-', '600', 'x*', '/y?', 'cron.d', '/s/authorized_keys', 'systemd//');
const option = fc.oneof(
  fc.tuple(fc.string({ unit: fc.constantFrom(...'abcdDfgmopRsStTvZBhlMNU'), minLength: 1, maxLength: 3 }), fc.constantFrom('', '', '/v'))
    .map(([letters, value]) => `-${letters}${value}`),
  fc.constantFrom('--', '-t', '-t/w', '-S', '-m', '-d', '--target-directory', '--targ=/w', '--t', '--suffix', '--suf=.b', '--mode', '--mo',
    '--verbose', '--backup', '--backup=t', '--no-preserve', '--sparse', '--strip-program', '--owner', '--gr'),
);
// Runs of `-t` and globs: the word one of them takes may be the next one.
const targetRun = fc.array(fc.constantFrom('-t', 'x*', '-?t', '/d'), { minLength: 2, maxLength: 4 });
const argv = fc.array(fc.oneof(
  { weight: 4, arbitrary: operand.map((arg) => [arg]) }, { weight: 4, arbitrary: option.map((arg) => [arg]) }, { weight: 1, arbitrary: targetRun },
), { minLength: 1, maxLength: 7 }).map((parts) => parts.flat().slice(0, 9));

/** The argv with each subset of its globs gone. */
function nullglobbed(args: string[]): string[][] {
  return args.reduce<string[][]>(
    (made, arg) => made.flatMap((words) => (/[*?]/.test(arg) ? [words, [...words, arg]] : [[...words, arg]])), [[]]);
}

describe('the destination of cp, mv and install', () => {
  it.each(['cp', 'mv', 'install'])('%s: every one a system writes is read', (verb) => {
    const runs = 4000;
    let wrote = 0;
    let copied = 0;
    fc.assert(
      fc.property(argv, (args) => {
        const targets = writeTargetsOf(verb, args);
        const read = new Set(targets.map(({ path }) => path));
        const joined = new Set(targets.flatMap(({ path, bases }) => bases.map((base) => `${path}/${base}`)));
        for (const system of SYSTEMS) {
          for (const words of nullglobbed(args)) {
            const written = destinationsOf(system, verb, words);
            if (written.length > 0) wrote++;
            for (const path of written) {
              expect(read, `${system.name} writes ${path}: ${verb} ${words.join(' ')}`).toContain(path);
            }
            for (const copy of copiesOf(system, verb, words)) {
              if (!/\/(?:cron|systemd|authorized_keys)[^/]*$/.test(copy)) continue;
              copied++;
              expect(joined, `${system.name} makes ${copy}: ${verb} ${words.join(' ')}`).toContain(copy);
            }
          }
        }
      }),
      fcParams(runs),
    );
    expect(wrote).toBeGreaterThan(runs / 2);
    expect(copied).toBeGreaterThan(runs / 4);
  });
});
