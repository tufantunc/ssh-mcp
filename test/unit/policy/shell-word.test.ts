import { describe, expect, it } from 'vitest';
import {
  ExpansionBudget,
  expandBraces,
  globCanBe,
  globMatches,
  globbedNames,
  hasGlob,
} from '../../../src/policy/shell-word.js';
import { cpuMs } from './cpu-cost.js';

/**
 * How the shell rewrites a word before using it, read from the text alone: brace
 * expansion, and glob matching against a given name. Nothing here knows which paths
 * are protected; `never-allowed-writes.ts` asks these questions of its own names.
 */

const expand = (word: string, budget = new ExpansionBudget()) => expandBraces(word, budget);

describe('ExpansionBudget', () => {
  it('never takes a cost that is not a number, and keeps what it had', () => {
    const budget = new ExpansionBudget(10);
    expect(budget.spend(Number.NaN)).toBe(false);
    expect(budget.spend(10)).toBe(true);
    expect(budget.spend(1)).toBe(false);
  });
});

describe('expandBraces', () => {
  it('returns a word with nothing to expand as it is', () => {
    expect(expand('/etc/hosts')).toEqual(['/etc/hosts']);
    expect(expand('')).toEqual(['']);
  });

  it('expands comma lists in the order bash prints them', () => {
    expect(expand('a{b,c}d')).toEqual(['abd', 'acd']);
    expect(expand('{a,b}{1,2}')).toEqual(['a1', 'a2', 'b1', 'b2']);
    expect(expand('{,}')).toEqual(['', '']);
    expect(expand('x{,y}')).toEqual(['x', 'xy']);
  });

  it('expands nested lists', () => {
    expect(expand('{a,{b,c}}')).toEqual(['a', 'b', 'c']);
    expect(expand('/etc/{a,{b,cron.d}}/x')).toEqual(['/etc/a/x', '/etc/b/x', '/etc/cron.d/x']);
  });

  it('leaves a brace pair with neither a comma nor a sequence as written', () => {
    expect(expand('{x}')).toEqual(['{x}']);
    expect(expand('{}')).toEqual(['{}']);
    expect(expand('{a{b,c}}')).toEqual(['{ab}', '{ac}']);
    expect(expand('{1..a}')).toEqual(['{1..a}']);
  });

  it('closes a group only at a `}` that follows a comma or `..` at its own level, as bash does', () => {
    // bash skips a `}` that comes before any separator and keeps looking.
    expect(expand('x{},y}')).toEqual(['x}', 'xy']);
    expect(expand('/root/.ssh/{a}b,authorized_keys}')).toEqual(['/root/.ssh/a}b', '/root/.ssh/authorized_keys']);
    expect(expand('{x{},y}')).toEqual(['x{}', 'y']);
    // A `{` that opens a word and is followed by `}` is never a group.
    expect(expand('{},a}')).toEqual(['{},a}']);
    expect(expand('a{b,c}{},d}')).toEqual(['ab{},d}', 'ac{},d}']);
  });

  it('drops the braces of a group whose only comma is nested', () => {
    expect(expand('{1..2{a,b}}')).toEqual(['1..2a', '1..2b']);
  });

  it('leaves `${` to parameter expansion', () => {
    expect(expand('${x}{a,b}')).toEqual(['${x}a', '${x}b']);
    expect(expand('${a,b}')).toEqual(['${a,b}']);
  });

  it('reads the raw word: a quoted or escaped character is text, and stays in the words', () => {
    expect(expand("/root/.ssh/{x'}',authorized_keys}")).toEqual(["/root/.ssh/x'}'", '/root/.ssh/authorized_keys']);
    expect(expand("'{a,b}'")).toEqual(["'{a,b}'"]);
    expect(expand('\\{a,b}')).toEqual(['\\{a,b}']);
    expect(expand("'$'{x,y}")).toEqual(["'$'x", "'$'y"]);
    // A quoted or escaped `..` is no separator, so the group closes at the later `}`.
    expect(expand("{'..'x},y}")).toEqual(["'..'x}", 'y']);
    expect(expand('{\\..x},y}')).toEqual(['\\..x}', 'y']);
    // A `{` after an empty quote does not start the text.
    expect(expand("''{},y}")).toEqual(["''}", "''y"]);
    // The amble's comma test skips only backslashes: a quoted comma makes it a list.
    expect(expand("{a..b','}")).toEqual(["a..b','"]);
    expect(expand('{a..b\\,}')).toEqual(['{a..b\\,}']);
  });

  it('reads quotes and backslashes as plain characters when quoting is ignored', () => {
    expect(expandBraces("'{a,b}'", new ExpansionBudget(), { quoting: false })).toEqual(["'a'", "'b'"]);
    expect(expandBraces('\\{a,b}', new ExpansionBudget(), { quoting: false })).toEqual(['\\a', '\\b']);
  });

  it('reads a backquote as a quote, and `${` inside double quotes as no level', () => {
    expect(expand('`{a,b}`')).toEqual(['`{a,b}`']);
    expect(expand('"${"{a,b}')).toEqual(['"${"a', '"${"b']);
  });

  it('reads sequence endpoints and steps as strtoimax and legal_number do', () => {
    // Blanks before an endpoint or the step, and after the left endpoint, are allowed.
    expect(expand('x{ 1..3}')).toEqual(['x1', 'x2', 'x3']);
    expect(expand('{1 ..3}')).toEqual(['1', '2', '3']);
    expect(expand('{1..5.. 2}')).toEqual(['1', '3', '5']);
    expect(expand('{1..}')).toEqual(['{1..}']);
    expect(expand('{1..3..}')).toEqual(['{1..3..}']);
    // A padded value is printed from C's int: past it, the value wraps.
    expect(expand('{02147483648..02147483648}')).toEqual(['-2147483648']);
  });

  it('passes over a command substitution whole', () => {
    expect(expand('{a,$(echo })}')).toEqual(['a', '$(echo })']);
    expect(expand('$(x,y){a,b}')).toEqual(['$(x,y)a', '$(x,y)b']);
  });

  it('reads an unclosed brace as text, expanding a closed group inside it', () => {
    expect(expand('{a,{b,c}')).toEqual(['{a,b', '{a,c']);
    expect(expand('a{b,c')).toEqual(['a{b,c']);
    expect(expand('a}b,c{')).toEqual(['a}b,c{']);
  });

  it('expands integer sequences: descending, stepped, negative, zero-padded', () => {
    expect(expand('{1..3}')).toEqual(['1', '2', '3']);
    expect(expand('{3..1}')).toEqual(['3', '2', '1']);
    expect(expand('{1..10..3}')).toEqual(['1', '4', '7', '10']);
    expect(expand('{1..10..-3}')).toEqual(['1', '4', '7', '10']);
    expect(expand('{10..1..4}')).toEqual(['10', '6', '2']);
    expect(expand('{-2..1}')).toEqual(['-2', '-1', '0', '1']);
    expect(expand('{01..03}')).toEqual(['01', '02', '03']);
    expect(expand('{1..1}')).toEqual(['1']);
  });

  it('accepts a sign on either endpoint and on the step, as bash does', () => {
    expect(expand('{+2..2}')).toEqual(['2']);
    expect(expand('{2..+2}')).toEqual(['2']);
    expect(expand('{1..3..+1}')).toEqual(['1', '2', '3']);
    expect(expand('{3..1..-1}')).toEqual(['3', '2', '1']);
  });

  it('pads to the wider endpoint, sign included, only for a leading 0 or -0', () => {
    expect(expand('{+01..3}')).toEqual(['1', '2', '3']);
    expect(expand('{-01..1}')).toEqual(['-01', '000', '001']);
    expect(expand('{01..-1}')).toEqual(['01', '00', '-1']);
  });

  it('expands letter sequences, either direction, stepped', () => {
    expect(expand('{a..c}')).toEqual(['a', 'b', 'c']);
    expect(expand('{c..a}')).toEqual(['c', 'b', 'a']);
    expect(expand('{a..e..2}')).toEqual(['a', 'c', 'e']);
  });

  it('answers over, without enumerating, when the words would not fit the budget', () => {
    expect(expand('{1..9999999}')).toBe('over');
    // Past what bash's integers hold, or longer than `mkseq` makes, a sequence is text to bash.
    expect(expand('{1..999999999999999999999}')).toEqual(['{1..999999999999999999999}']);
    expect(expand('{1..3000000000}')).toEqual(['{1..3000000000}']);
    // A step of 0 is read as 1.
    expect(expand('{1..3..0}')).toEqual(['1', '2', '3']);
    // Empty words cost something too, or `{,}` repeated would be free.
    expect(expand('{,}'.repeat(40))).toBe('over');
    expect(expand('{1..5}', new ExpansionBudget(4))).toBe('over');
  });

  it('answers over for groups nested deeper than it reads', () => {
    expect(expand(`${'{a,'.repeat(200)}b${'}'.repeat(200)}`)).toHaveLength(201);
    expect(expand(`${'{a,'.repeat(300)}b${'}'.repeat(300)}`)).toBe('over');
  });

  it('charges every call to the same budget', () => {
    const budget = new ExpansionBudget(100);
    const results = Array.from({ length: 20 }, () => expand('{a,b,c}{1,2}', budget));
    expect(results[0]).toEqual(['a1', 'a2', 'b1', 'b2', 'c1', 'c2']);
    expect(results).toContain('over');
    // What ran out was this budget: a fresh one of the same size expands the word again.
    expect(expand('{a,b,c}{1,2}', new ExpansionBudget(100))).toHaveLength(6);
  });

  it('stays cheap on long words, unclosed runs and many single-value groups', () => {
    const cases = [
      `/tmp/${'{'.repeat(100_000)}`,
      `/tmp/${'{'.repeat(50_000)}${'}'.repeat(50_000)}`,
      `/tmp/${'{1..1}'.repeat(20_000)}`,
      `/tmp/${'{a,b}'.repeat(12)}${'{'.repeat(50_000)}${'}'.repeat(50_000)}`,
    ];
    const answers = [[cases[0]], [cases[1]], [`/tmp/${'1'.repeat(20_000)}`], 'over'];
    cases.forEach((word, i) => {
      expect(expand(word)).toEqual(answers[i]);
      expect(cpuMs(() => expand(word), { samples: 1, minTotalMs: 0, maxRuns: 1 })).toBeLessThan(500);
    });
    // `{1..1}` is one word: twenty thousand of them still are.
    expect(expand(`x${'{1..1}'.repeat(20_000)}`)).toEqual([`x${'1'.repeat(20_000)}`]);
  });
});

describe('expandBraces, a sequence read for any shell', () => {
  const read = (word: string, budget = new ExpansionBudget()) =>
    expandBraces(word, budget, { quoting: true, anyShell: true });

  it('makes the ends of a sequence of integers and its one-digit values, in its order', () => {
    expect(read('{1..3}')).toEqual(['1', '2', '3']);
    expect(read('a{1..3000}')).toEqual([...'123456789', '3000'].map((n) => `a${n}`));
    expect(read('{12..-3}')).toEqual(['12', '9', '8', '7', '6', '5', '4', '3', '2', '1', '0', '-3']);
    expect(read('{-7..20..3}')).toEqual(['-7', '2', '5', '8', '20']);
    expect(read('{20..0..7}')).toEqual(['20', '6']);
    expect(read('{10..12}')).toEqual(['10', '12']);
    expect(read('{5..5}')).toEqual(['5']);
    // Padded, none is of one digit.
    expect(read('{01..12}')).toEqual(['01', '12']);
    expect(read('{0..2000000000}')).toEqual([...'0123456789', '2000000000']);
  });

  it('makes every letter, and any two characters as zsh does', () => {
    expect(read('{a..e}')).toEqual(['a', 'b', 'c', 'd', 'e']);
    expect(read('{+..-}')).toEqual(['+', ',', '-']);
    expect(read('{9..;}')).toEqual(['9', ':', ';']);
    expect(read('{;..9}')).toEqual([';', ':', '9']);
    expect(read('{ab..d}')).toEqual(['{ab..d}']);
    // Of the characters outside ASCII, the ends alone.
    expect(read('{\u00e9..\u00eb}')).toEqual(['\u00e9', '\u00eb']);
    expect(read('{|..\u00e9}')).toEqual(['|', '}', '~', '\x7f', '\u00e9']);
    expect(read('{\u{1F600}..~}')).toEqual(['\u{1F600}', '\x7f', '~']);
  });

  it('charges what it makes', () => {
    // The scan for its `}`, ten values of five digits at most, and the ten words made.
    const cost = 9 + 10 * 6 + (10 + 14);
    expect(read('{1..99999}', new ExpansionBudget(cost))).toHaveLength(10);
    expect(read('{1..99999}', new ExpansionBudget(cost - 1))).toBe('over');
    expect(read('{!..~}', new ExpansionBudget(94))).toBe('over');
  });
});

describe('expandBraces, nested', () => {
  it('charges the words of a group once for each group around it', () => {
    const word = (depth: number) => `${'{'.repeat(depth)}${'{,}'.repeat(8)}${',}'.repeat(depth)}`;
    expect(expandBraces(word(10), new ExpansionBudget(10_000))).toHaveLength(256 + 10);
    expect(expandBraces(word(100), new ExpansionBudget(10_000))).toBe('over');
  });
});

describe('globbedNames', () => {
  it('lists the names a glob can match, and none for a plain word', () => {
    expect(globbedNames('?p', ['cp', 'mv', 'p'])).toEqual(['cp']);
    expect(globbedNames('cp', ['cp'])).toEqual([]);
  });
});

describe('expandBraces around substitutions and bounds', () => {
  it('passes over a substitution whole, one inside double quotes too', () => {
    expect(expand('{"$(echo "({")",x}')).toEqual(['"$(echo "({")"', 'x']);
    expect(expand('{$(a"$(b\')\')"),x}')).toEqual(['$(a"$(b\')\')")', 'x']);
    expect(expand('{$(a,b),c}')).toEqual(['$(a,b)', 'c']);
  });

  it('leaves a sequence whose span bash cannot count as text', () => {
    const [min, max] = ['-9223372036854775808', '9223372036854775807'];
    expect(expand(`{${min}..${max}..${max}}`)).toEqual([`{${min}..${max}..${max}}`]);
    expect(expand(`{${max}..${min}..${max}}`)).toEqual([`{${max}..${min}..${max}}`]);
    expect(expand(`{0..${max}..${max}}`)).toEqual([`{0..${max}..${max}}`]);
    expect(expand('{0..9223372036854775805..9223372036854775805}')).toEqual(['0', '9223372036854775805']);
  });
});

describe('globMatches', () => {
  it('knows which text is a glob', () => {
    expect(hasGlob('a*')).toBe(true);
    expect(hasGlob('a?')).toBe(true);
    expect(hasGlob('a[b]')).toBe(true);
    expect(hasGlob('/etc/cron.d')).toBe(false);
  });

  it('matches `*` and `?`, a leading dot included', () => {
    expect(globMatches('auth*', 'authorized_keys')).toBe(true);
    expect(globMatches('*****s', 'authorized_keys')).toBe(true);
    expect(globMatches('?ssh', '.ssh')).toBe(true);
    expect(globMatches('*ssh', '.ssh')).toBe(true);
    expect(globMatches('e?c', 'etc')).toBe(true);
    expect(globMatches('e?c', 'etcx')).toBe(false);
    expect(globMatches('e?c', 'ec')).toBe(false);
    expect(globMatches('*', '')).toBe(true);
    expect(globMatches('?', '')).toBe(false);
  });

  it('ignores case', () => {
    expect(globMatches('AUTHORIZED_KEY?', 'authorized_keys')).toBe(true);
    expect(globMatches('e?c', 'ETC')).toBe(true);
  });

  it('knows which glob segments can be `.` or `..`, from a leading dot only', () => {
    expect(globCanBe('.*', '.')).toBe(true);
    expect(globCanBe('.[.]', '.')).toBe(false);
    expect(globCanBe('.?', '.')).toBe(false);
    expect(globCanBe('*', '.')).toBe(false);
    expect(globCanBe('.?', '..')).toBe(true);
    expect(globCanBe('.*', '..')).toBe(true);
    expect(globCanBe('??', '..')).toBe(false);
    expect(globCanBe('..', '..')).toBe(false);
  });

  it('reads a bracket expression as any one character, whatever is in it', () => {
    for (const inside of ['s', '!x', '^s', '!sS', '0-9', 'z-a', '[:digit:]', '[=x=]', '[.space.]', ']', '!]', 's-', '*', '\\]']) {
      expect(globMatches(`authorized_key[${inside}]`, 'authorized_keys'), inside).toBe(true);
      expect(globMatches(`authorized_key[${inside}]`, 'authorized_key'), inside).toBe(false);
      expect(globMatches(`authorized_key[${inside}]x`, 'authorized_keys'), inside).toBe(false);
    }
  });

  it('may end a bracket at any later `]`, as the quoting that decides it is gone', () => {
    expect(globMatches('[c[:x]ron[[:punct:]]d', 'cron.d')).toBe(true);
    expect(globMatches('[x]c]ron.d', 'cron.d')).toBe(true);
    expect(globMatches('authorized_key[[=x=]]s]', 'authorized_keys')).toBe(true);
    expect(globMatches('[a]b]c', 'xc')).toBe(true);
    expect(globMatches('[a]b]c', 'xb]c')).toBe(true);
    expect(globMatches('[a]b]c', 'c')).toBe(false);
  });

  it('matches no name through a bracket that never closes', () => {
    expect(globMatches('authorized_key[s', 'authorized_keys')).toBe(false);
    expect(globMatches('[etc', 'etc')).toBe(false);
  });

  it('stays cheap on star runs and bracket runs', () => {
    const patterns = [
      `${'*'.repeat(100_000)}x`, '*a'.repeat(50_000), `${'[[:'.repeat(100_000)}x]`, '['.repeat(50_000), '[a]'.repeat(30_000),
    ];
    for (const pattern of patterns) {
      expect(cpuMs(() => globMatches(pattern, 'authorized_keys'), { samples: 3, minTotalMs: 0, maxRuns: 1 })).toBeLessThan(3000);
    }
  });
});
