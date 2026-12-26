import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import { ExpansionBudget, expandBraces } from '../../src/policy/shell-word.js';
import { bashBraceExpand } from '../unit/policy/bash-brace-oracle.js';
import { fcParams } from './fc-seed.js';

/**
 * The classifier's brace expansion gives the words bash gives, read from the raw word:
 * compared against a line-by-line transliteration of bash 5.2's braces.c written apart
 * from it (`bash-brace-oracle.ts`).
 *
 * The words come from a grammar of brace syntax, near misses included, because a random
 * run of the same characters almost never expands: of four thousand of those, eight did,
 * and no sequence was among them. Each run also counts how many of its words expanded
 * and how many held a sequence that did, so a generator that stops reaching either fails.
 */
const text = fc.constantFrom('a', 'b', 'x', '0', '.', '..', '-', '/', '$', '', "''", '""', "'{'", '"}"', "','", '\\{', '\\}', '\\,', "'a,b'",
  '"{a,b}"', '\\ ', '" "', '{}', '{', '}', ',', '${', '${x}', '`');
const endpoint = fc.oneof(
  fc.integer({ min: -12, max: 12 }).map(String),
  fc.constantFrom('01', '-03', '007', '+2', 'a', 'e', 'Z', ' 1', '1 ', '', "'1'", '9223372036854775807', '-9223372036854775808', '99999999999999999999'),
);
const step = fc.constantFrom('', '', '', '..1', '..2', '..-3', '..0', '..+2', '.. 2', '..x', '..', '..9223372036854775807', '..-9223372036854775808');
/** The spans of the huge endpoints are only listed in huge steps, or not at all. */
const HUGE = /\d{19}/;
const sequence = fc.tuple(endpoint, endpoint, step)
  .filter(([from, to, by]) => !(HUGE.test(from) || HUGE.test(to)) || HUGE.test(by))
  .map(([from, to, by]) => `{${from}..${to}${by}}`);

const { word } = fc.letrec<{ word: string; group: string }>((tie) => ({
  word: fc.array(fc.oneof({ depthSize: 'small' }, { weight: 3, arbitrary: text }, { weight: 1, arbitrary: sequence },
    { weight: 2, arbitrary: tie('group') }), { minLength: 1, maxLength: 5 }).map((parts) => parts.join('')),
  group: fc.array(tie('word'), { minLength: 1, maxLength: 3 }).map((words) => `{${words.join(',')}}`),
}));

describe('brace expansion against a transliteration of braces.c', () => {
  it('makes the same words, in the same order', () => {
    const runs = 4000;
    let expanded = 0;
    let sequences = 0;
    fc.assert(
      fc.property(word.filter((candidate) => candidate.length <= 80), (candidate) => {
        const ours = expandBraces(candidate, new ExpansionBudget());
        const theirs = bashBraceExpand(candidate);
        if (theirs.length > 1) expanded++;
        if (theirs.length > 1 && /\{[^,{}]*\.\.[^,{}]*\}/.test(candidate) && !candidate.includes(',')) sequences++;
        expect(ours).toEqual(theirs);
        // Read for any shell, a word with no sequence is the same.
        if (!candidate.includes('..')) {
          expect(expandBraces(candidate, new ExpansionBudget(), { quoting: true, anyShell: true })).toEqual(theirs);
        }
      }),
      fcParams(runs),
    );
    expect(expanded).toBeGreaterThan(runs / 4);
    expect(sequences).toBeGreaterThan(runs / 50);
  });
});
