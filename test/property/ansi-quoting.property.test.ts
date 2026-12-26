import { describe, expect, it } from 'vitest';
import fc from 'fast-check';
import { decodeAnsi } from '../../src/policy/bash-rewrite.js';
import { ansicstr } from '../unit/policy/bash-ansi-oracle.js';
import { fcParams } from './fc-seed.js';

/**
 * The text of a `$'…'` string is what bash makes of it: compared with a transliteration of
 * bash 5.2's `ansicstr` written apart from it (`bash-ansi-oracle.ts`). The decoder keeps
 * characters outside ASCII apart from the bytes bash makes of them, so a run of those is
 * compared as one mark.
 *
 * The strings come from a grammar of escapes, cut-off and overlong ones included. `\?`
 * after `\c` is the one ASCII difference, between two control characters no path holds.
 */
const hex = (min: number, max: number) => fc.array(fc.constantFrom(...'0123456789abcdefABCDEF'), { minLength: min, maxLength: max }).map((d) => d.join(''));
const piece = fc.oneof(
  { weight: 3, arbitrary: fc.constantFrom('a', 'c', '/', '7', 'f', '{', '}', 'x', 'u', '\\\\', "\\'", '\\"', '\\?', '\\n', '\\t', '\\e', '\\E', '\\q', '\\ ') },
  { weight: 2, arbitrary: hex(0, 3).map((d) => `\\x${d}`) },
  { weight: 4, arbitrary: fc.tuple(hex(0, 20), fc.constantFrom('}', '}', '')).map(([d, close]) => `\\x{${d}${close}`) },
  { weight: 2, arbitrary: fc.tuple(fc.constantFrom('u', 'U'), fc.constantFrom('', '00', '000000'), hex(0, 4)).map(([u, zeros, d]) => `\\${u}${zeros}${d}`) },
  { weight: 1, arbitrary: hex(5, 8).map((d) => `\\U${d}`) },
  { weight: 1, arbitrary: fc.constantFrom('\\U10ffff', '\\U110000', '\\U7fffffff', '\\U80000000', '\\Uffffffff') },
  { weight: 2, arbitrary: fc.integer({ min: 0, max: 0o777 }).map((n) => `\\${n.toString(8)}`) },
  { weight: 2, arbitrary: fc.constantFrom('\\cA', '\\ca', '\\c@', '\\c\\\\', '\\c\\n', "\\c\\'", '\\c{') },
);
const marked = (text: string): string => text.replace(/[^\0-\x7f]+/g, '\u00ff');

describe('$\'…\' against a transliteration of ansicstr', () => {
  it('decodes to the same text', () => {
    const runs = 4000;
    let braced = 0;
    fc.assert(
      fc.property(fc.array(piece, { minLength: 1, maxLength: 6 }).map((parts) => parts.join('')), (inside) => {
        if (/\\x\{(?:[0-9A-Fa-f]{3,}|[0-9A-Fa-f]*(?![0-9A-Fa-f}]))/.test(inside)) braced++;
        expect(marked(decodeAnsi(inside))).toBe(marked(ansicstr(inside)));
      }),
      fcParams(runs),
    );
    // A value over one byte, or a brace that never closes: the forms a guess gets wrong.
    expect(braced).toBeGreaterThan(runs / 4);
  });
});
