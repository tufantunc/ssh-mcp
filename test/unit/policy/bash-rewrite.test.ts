import { describe, expect, it } from 'vitest';
import { rewriteAsBash } from '../../../src/policy/bash-rewrite.js';
import { ExpansionBudget } from '../../../src/policy/shell-word.js';

const read = (command: string, mayWrite = true, budget = new ExpansionBudget(), runsInput = false) =>
  rewriteAsBash(command, { mayWrite: () => mayWrite, runsInput: () => runsInput }, budget);

/** Every text made, those a shell runs first. */
const rewrite = (command: string, mayWrite = true, budget = new ExpansionBudget()) => {
  const made = read(command, mayWrite, budget);
  return made === 'over' ? made : [...made.run, ...made.writes];
};

describe('rewriteAsBash: quoting', () => {
  it.each([
    ["tee $'/etc/x'", "tee '/etc/x'"],
    ['tee $"/etc/x"', 'tee "/etc/x"'],
    ["tee a$'s'b", "tee a's'b"],
    ["$'\\x63\\160' \\$'a'", "'cp' \\$'a'"],                 // an escaped dollar opens nothing
    ["tee $'\\u0063\\U00000063\\x63'", "tee 'ccc'"],
    ["tee $'a\\'b'", "tee 'a'\\''b'"],
    ["tee $'a\\\\b\\\"c\\?'", "tee 'a\\b\"c?'"],
    ["tee $'a\\x{}b'", "tee 'a'"],
    ["tee $'a\\xb'", "tee 'a\x0b'"],
    ["tee $$$'a'", "tee $$'a'"],                               // `$$` is the process id
    ['tee a\u00a0b', 'tee a\uFFFDb'],                          // a blank only to JavaScript
    ['t\\\nee "/etc\\\n/x" \'a\\\nb\'', 'tee "/etc/x" \'a\\\nb\''],   // a continued line, not in single quotes
    ['tee a\\\\\\\nb "c\\\\\nd"', 'tee a\\\\b "c\\\\\nd"'],           // an escaped backslash continues nothing
  ])('%j', (command, expected) => {
    expect(rewrite(command)).toEqual([expected]);
  });

  // The escapes bash and zsh do not read alike: a text for each.
  it.each([
    ["tee $'a\\q'", "tee 'a\\q'", "tee 'aq'"],                 // an unknown escape keeps its backslash in bash
    ["tee $'ab\\0cd'e", "tee 'ab'e", "tee 'ab'"],              // a NUL ends the string in bash, the word in zsh
    ["tee '/a'$'\\C-@'b", "tee '/a''\\C-@'b", "tee '/a'"],
    ["tee $'\\n\\q\\101'", "tee '\n\\qA'", "tee '\nqA'"],
    ["tee $'\\M-a\\C-b\\M-\\C-c'", "tee '\\M-a\\C-b\\M-\\C-c'", "tee '\uFFFD\uFFFD\uFFFD'"],
    // bash's `\x{…}` is one byte, its `}` optional, and no digits at all are a NUL.
    ["tee $'\\cA\\x{110000}'b", "tee '\x01'b", "tee 'cA'"],
    ["tee $'\\x{163}\\x{fffffffffffffffffff72}on'", "tee 'cron'", "tee ''"],
    ["tee $'\\x{73r}'", "tee 'sr}'", "tee ''"],
    ["tee $'\\c\\\\na'", "tee '\x1cna'", "tee 'c\\na'"],       // `\c\\` takes both backslashes in bash
    ["tee $'a\\c\u0140b'", "tee 'a\uFFFDb'", "tee 'ac\u0140b'"],  // no NUL, whatever its low bits are
    ["tee $'\\U80000000'a", "tee ''a", "tee '\uFFFD'a"],       // over 31 bits bash writes no byte
  ])('%j, in bash and in zsh', (command, bash, zsh) => {
    expect(read(command)).toEqual({ run: [bash, zsh], writes: [], data: [] });
  });

  it('ends a word at the NUL zsh keeps after its braces are expanded', () => {
    expect(rewrite("tee {x,y$'\\0'z}w")).toEqual(expect.arrayContaining(["tee xw 'y'", "tee 'xw' 'y'"]));
    expect(rewrite("x > {a,b}$'\\0'c")).toContain("x > 'a' >'b'");
  });

  it('reads an expansion with a blank or an operator in it as one character, where a write is decided', () => {
    for (const expansion of ['$[ 1 ; 2 > 3 ]', '$[ $x ]', '$[ $(a) ]', '$(a b)', '`a b`', '${x:-a b}', '$((1 + 2))']) {
      expect(read(`tee ${expansion}a`), expansion).toEqual({ run: [], writes: ['tee \uFFFDa'], data: [] });
      expect(rewrite(`tee "${expansion}" '${expansion}' \\${expansion.startsWith('`') ? '`' : '$'}`), expansion).toEqual([]);
    }
    expect(rewrite('tee $x ${x} $[1] `a`')).toEqual([]);
    expect(rewrite('tee /{a,$[ 1 ]}/x')).toEqual(['tee /a/x /$[ 1 ]/x', 'tee /a/x /\uFFFD/x']);
    expect(rewrite('tee $[ 1')).toEqual([]);
    expect(rewrite('tee $(a b) $(c d', true, new ExpansionBudget(3))).toBe('over');
  });

  it.each([
    'tee /etc/x',
    `echo "$'a'" '$"b"'`,          // inside quotes a dollar is a character
    "echo $$'a'",
    "echo '\u00a0' \"\u00a0\"",
    "echo $'a",                    // never closed
    "echo '{a' '{b,\\'",            // what expands to itself stays as it is written
    'echo "${x:-what\'s up}; $y"',
    'a {b} {} { x{y}z',
  ])('leaves %j as it is', (command) => {
    expect(rewrite(command)).toEqual([]);
  });
});

describe('rewriteAsBash: braces', () => {
  it.each([
    ['tee {a,b} c{1..2}', 'tee a b c1 c2'],
    ['tee {,a}', 'tee a'],                                    // an empty word is removed
    ['tee {"a b",\'c\'}', 'tee "a b" \'c\''],
    ['echo >{a,b}', 'echo >a >b'],
    ['echo x &>> {a,b} c', 'echo x &>> a &>>b c'],
    ['x>{a,b}c', 'x>ac >bc'],
    ['a{>x{1,2},', 'a{>x1, >x2,'],                            // `>` ends a word
    ['(tee {a,b});tee {c,d}|x', '(tee a b);tee c d|x'],
    ['tee {$(a,b),c}', 'tee $(a,b) c'],
    ['tee {"$(x "(,")",c}', 'tee "$(x "(,")" c'],
    ['tee {[...]}', undefined],
    ['tee {x..}', undefined],
    // zsh's sequence of any two characters. It is text to bash: the line as it was.
    ['tee a{_..a}b', "tee a_b 'a`b' aab"],
    ['tee {/../}etc', 'tee /etc'],
    ['tee {;..<}', undefined],                                // `;` ends the word
    ["tee {':'..<}", undefined],
    ['tee {:..=}', "tee : ';' '<' ="],
    // zsh's operators. `>!` is `>` and a file `!` to bash, so its words stand as both.
    ['x &>|{a,b}', 'x &>|a &>|b'],
    ['x >>& {a,b} c', 'x >>& a >>&b c'],
    ['x >! {a,b} c', 'x >! a >!b b c'],
    ['x >>! {a,b,c}', 'x >>! a >>!b b >>!c c'],
    ['x 2<>{a,b} <{c,d} <<<{e,f}', 'x 2<>a <>b <c <d <<<e <<<f'],
  ])('%j', (command, expected) => {
    const made = rewrite(command);
    if (expected === undefined) expect(made).toEqual([]);
    else expect(made[0]).toBe(expected);
  });

  it('keeps the words apart when a sequence makes a lone backslash or backtick', () => {
    // bash's quote removal takes the lone backslash away and leaves an empty word.
    expect(rewrite('tee {Z..a} {b,c}')).toEqual(["tee Z [ '' ] ^ _ '`' a b c"]);
  });

  it('reads the words that decide a write once more with their quoting ignored', () => {
    expect(read("tee '/{a,b}'")).toEqual({ run: [], writes: ["tee '/a' '/b'"], data: [] });
    expect(rewrite("tee '/{a,b}'", false)).toEqual([]);
    expect(rewrite("x > '/{a,b}'", false)).toEqual(["x > '/a' >'/b'"]);
    expect(rewrite("x < '/{a,b}'", false)).toEqual([]);
    expect(rewrite("tee {a,'b,c'}")).toEqual(["tee a 'b,c'", "tee 'a' 'b' 'c'"]);
  });

  it('takes only the backslashes bash takes when it ignores the quoting', () => {
    expect(rewrite('tee "{a\\b,\\$c}"\\{d,e}')[0]).toBe("tee 'a\\bd' 'a\\be' '$cd' '$ce'");
  });

  it('hands over whole simple commands, process substitutions and all', () => {
    const seen: string[][] = [];
    rewriteAsBash('A=1 tee <(a b) >{x,y} {c,d} <in; x | {e,f}', { mayWrite: (words) => { seen.push(words); return true; }, runsInput: () => false }, new ExpansionBudget());
    expect(seen).toEqual([['A=1', 'tee', '<(a b)', '{c,d}'], ['{e,f}']]);
  });

  it('makes a line that expands no further', () => {
    const once = rewrite('x a{_..a}b {/../}etc', false);
    expect(once).toEqual(["x a_b 'a`b' aab /etc"]);
    expect(rewrite(once[0], false)).toEqual([]);
    expect(rewrite("tee '{/../}etc'")).toEqual(["tee '/etc'"]);
  });

  it('reads on past a quote or a substitution that never closes', () => {
    expect(rewrite('tee {a,b} # don\'t {c,d}')).toEqual(['tee {a,b} ', "tee a b # don't c d"]);
    expect(rewrite("tee $(a ${b `c \"d $'e' {f,g}")).toEqual(["tee $(a ${b `c \"d 'e' f g"]);
    expect(rewrite("echo $'a {b,c}")).toEqual(["echo $'a b c"]);
  });
});

describe('rewriteAsBash: quoting read in more than one way', () => {
  it('reads a quote inside "${…}" as bash does and as its posix mode does', () => {
    // To bash the first `'` and the second are one quote, and `{a,b}` stands in it.
    const made = rewrite(`x "\${y:-'}" {a,b} "\${y:-'}" {c,d}`, false);
    expect(made).toHaveLength(2);
    expect(made).toContain(`x "\${y:-'}" a b "\${y:-'}" c d`);
    expect(rewrite(`x "\${y:-a}" {'b',c}`)).toEqual([`x "\${y:-a}" 'b' c`, `x "\${y:-a}" 'b' 'c'`]);
  });

  it('reads the inside of a substitution in a brace the same way', () => {
    expect(rewrite(`x {$(a "\${y:-'}"),b}`, false)).toContain(`x $(a "\${y:-'}") b`);
  });

});

describe('rewriteAsBash: comments and here-documents', () => {
  it.each([
    ["x # it's\ny 'a'", "x \ny 'a'", []],
    ["x '#' a#b \\# $# ${#a} # c", "x '#' a#b \\# $# ${#a} ", []],
    ["(# c\ny)", '(\ny)', []],
    ['(a)# c', '(a)', []],
    ['x=(a (b))# c\ny # d', 'x=(a (b))# c\ny ', []],          // a word goes on after an array
    ['x=(a\n# c\nb)', 'x=(a\n\nb)', []],
    ['cat <<E x\nit\'s\nE\ntee \'a\'', "cat <<E x\nE\ntee 'a'", ["it's"]],
    ["cat <<-'E'\n\tit's\n\tE\ny", "cat <<-'E'\n\tE\ny", ["it's"]],
    ["cat <<E\nit's\n\tE\nE\ny", 'cat <<E\nE\ny', ["it's\n\tE"]],   // only `<<-` strips tabs
    ["cat <<A <<B\na'\nA\nb'\nB\ny", 'cat <<A <<B\nA\nB\ny', ["a'", "b'"]],
    ["x \"${y:-'}\" # '\nz", "x \"${y:-'}\" \nz", []],
    ["x $$'\\' # b", "x $$'\\' ", []],                        // `$$` is the process id, and `'\\'` a quote
    ["x <(a)#b # c", 'x <(a)#b ', []],                         // a word goes on after a substitution
  ])('are left out: %j', (command, expected, data) => {
    const made = read(command);
    // A program of several lines is read without them and no other way.
    expect(made).toEqual({ run: [expected], writes: [], data, ...(command.includes('\n') ? { bare: expected } : {}) });
  });

  it.each([
    "cat <<E\nit's\ny",                                         // never ended
    "x <<< a\n'b'",
    "x 'a\n# b'",
  ])('leaves %j as it is', (command) => {
    expect(rewrite(command)).toEqual([]);
  });

  it('are read with the quotes around them paired', () => {
    // A comment continues nothing. To an interactive zsh it is none, but no line typed to
    // one holds a newline.
    expect(rewrite('x;# a\\\nb')).toEqual(['x;\nb']);
    expect(rewrite("x;# $'a'")).toEqual(['x;', "x;# 'a'"]);
    expect(rewrite("x $'\\'# a'\n# b")).toContain("x $'\\'# a'\n");
    expect(rewrite("x \\\n# c")).toEqual(['x \\\n']);
  });

  it('hand a body over, as text that runs where the line may give it to a shell', () => {
    const lines: string[] = [];
    const runsInput = (line: string) => { lines.push(line); return line.startsWith('sh'); };
    const made = rewriteAsBash("cat <<A\na'\nA\nsh <<B\nb'\nc\nB\nx", { mayWrite: () => true, runsInput }, new ExpansionBudget());
    expect(made).toEqual({ run: ['cat <<A\nA\nsh <<B\nB\nx', "b'\nc"], writes: [], data: ["a'"], bare: 'cat <<A\nA\nsh <<B\nB\nx' });
    expect(lines).toEqual(['cat <<A', 'sh <<B']);
  });

  it.each([
    ["cat > /srv/x.sh <<'E'", true], ['cat >>x.sh<<E', true], ['cat <<-"E" > a/b', true], ['  sudo tee -a /srv/x <<E >/dev/null', true],
    ['tee /srv/x > /dev/null <<E', true],
    ['cat <<E', false], ['tee x <<E', false], ['cat > x <<E | sh', false], ['cat > /dev/stdout <<E', false], ['cat > >(sh) <<E', false],
    ['cat > $x <<E', false], ['cat > x <<E; sh', false], ['sh > x <<E', false], ['cat > /proc/self/fd/1 <<E', false],
  ])('%j writes its here-document to a file and nothing else: %s', (line, files) => {
    const command = `${line}\nreboot\nE\nx`;
    expect(read(command)).toMatchObject(files ? { data: [], unfiled: `${line}\nE\nx` } : { data: ['reboot'] });
    if (!files) expect(read(command)).not.toHaveProperty('unfiled');
    // What the body substitutes runs, unless the delimiter is quoted.
    expect('unfiled' in (read(`${line}\n$(reboot)\nE\nx`) as object)).toBe(files && /['"]/.test(line));
  });

  it('charge each look for an end that is not there', () => {
    const line = `x${'<<E'.repeat(50)}\n${'y\n'.repeat(500)}`;
    expect(rewrite(line, true, new ExpansionBudget(900))).toBe('over');
    expect(rewrite(line, true, new ExpansionBudget(20_000))).toEqual([]);
  });
});

describe('rewriteAsBash: size', () => {
  const many = '{a,b}'.repeat(20);

  it('refuses more words than the budget holds, whatever they are for', () => {
    for (const mayWrite of [true, false]) {
      expect(rewrite(`x ${many}`, mayWrite)).toBe('over');
      expect(rewrite(`x > ${many}`, mayWrite)).toBe('over');
      expect(rewrite(`x < ${many}`, mayWrite)).toBe('over');
    }
    expect(rewrite(`x '${many}'`)).toBe('over');
    expect(rewrite(`x '${many}'`, false)).toEqual([]);
  });

  it('reads a long sequence of integers as its ends and its one-digit values', () => {
    expect(rewrite('x {1..900000}')).toEqual(['x 1 2 3 4 5 6 7 8 9 900000']);
    expect(rewrite("x '{98..100}'")).toEqual(["x '98' '100'"]);
  });

  it('charges what it makes to the budget', () => {
    const budget = new ExpansionBudget(100);
    expect(rewrite('x {1..9}', true, budget)).toEqual(['x 1 2 3 4 5 6 7 8 9']);
    expect(rewrite('x {a,b}{a,b}{a,b}{a,b}{a,b}', true, budget)).toBe('over');
  });

  it('charges each look for a quote that never closes', () => {
    // 100 of them, each looked for to the end of a line of about 5,000 characters.
    const line = `x ${'"$('.repeat(100)}${'y'.repeat(4700)}`;
    expect(rewrite(line, true, new ExpansionBudget(2_000_000))).toEqual([]);
    expect(rewrite(line, true, new ExpansionBudget(200_000))).toBe('over');
    expect(rewrite(`x ${"$'\\'".repeat(1)}${'y'.repeat(50)}`, true, new ExpansionBudget(40))).toBe('over');
  });
});
