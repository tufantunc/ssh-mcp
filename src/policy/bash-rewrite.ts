import {
  DOUBLE_QUOTE_ESCAPABLE,
  closingAnsiQuote,
  closingArithmeticBracket,
  closingBacktick,
  closingDoubleQuote,
  closingExpansion,
  closingSubstitution,
  outputRedirection,
} from './shell-grammar.js';
import { ExpansionBudget, expandBraces } from './shell-word.js';

/**
 * A command line as bash rewrites it before it splits it into words, returned as text the
 * classifier reads again like any other command.
 *
 * bash decodes `$'…'` and `$"…"` while it reads the line, splits words at a space, a tab
 * or a newline only, and expands braces on the words with their quotes still in them.
 * The classifier's own reading does none of that: it leaves the `$` in the word, splits
 * at every blank JavaScript's `\s` knows, and sees a brace group as text. Its reading
 * stays (dash and cmd.exe expand no braces); this one stands beside it.
 *
 * Handing back text rather than words is what makes one rewriting serve every rule: `dd
 * of={/dev/sda,x}`, `bash -c {"tee /etc/cron.d/x",}` and `{cp,k} /etc/cron.d/x` are each
 * read by the rule that already reads the plain spelling.
 */

/** A blank to `\s` that is an ordinary character to the shell. */
const FOREIGN_BLANK = /[^\S \t\n]/;
/** What stands for one in the rewritten text: a character no rule or tokeniser knows. */
const FOREIGN_CHAR = '\uFFFD';

/** A redirection operator that writes nothing, the longest first. */
const INPUT_REDIRECTION = /<<<|<<-|<<|<&|<(?!>)/y;

/** The redirection operator at `i`, or `''`. `<(` and `>(` are substitutions, not operators. */
function redirectionAt(text: string, i: number): string {
  if (text[i + 1] === '(') return '';
  if (text.startsWith('<>', i)) return '<>';
  INPUT_REDIRECTION.lastIndex = i;
  return INPUT_REDIRECTION.exec(text)?.[0] ?? outputRedirection(text, i);
}

const singleQuote = (text: string): string => `'${text.replace(/'/g, `'\\''`)}'`;

/** The words as one command line, for the readers that take text. */
export function asCommandLine(words: string[]): string {
  return words.map((word) => (/^[\w@%+=:,./~-]+$/.test(word) ? word : singleQuote(word))).join(' ');
}

/** One way the quoting of a line may be read, and what the reading may still cost. */
interface Quoting {
  /** A `'` in `"${x:-…}"` opens a quote, as it does unless bash runs in posix mode. */
  quoteInBrace: boolean;
  budget: ExpansionBudget;
}
/** The same, and whose rules `$'…'` is decoded by. */
interface Reading extends Quoting { shell: AnsiShell }
type AnsiShell = 'bash' | 'zsh';

/**
 * The index after the quote, escape or substitution that starts at `i`, `i` itself when
 * none does, or -1 when it never closes.
 */
function pastSpan(text: string, i: number, quoteInBrace: boolean): number {
  const ch = text[i];
  const next = text[i + 1];
  let close: number;
  if (ch === '\\') return Math.min(i + 2, text.length);
  if (ch === "'") close = text.indexOf("'", i + 1);
  else if (ch === '"') close = closingDoubleQuote(text, i, quoteInBrace);
  else if (ch === '`') close = closingBacktick(text, i, 'posix');
  else if ((ch === '$' || ch === '<' || ch === '>') && next === '(') close = closingSubstitution(text, i + 1, quoteInBrace);
  else if (ch === '$' && next === '{') close = closingExpansion(text, i + 1, quoteInBrace);
  else if (ch === '$' && next === '[') close = closingArithmeticBracket(text, i + 1);
  else return i;
  return close === -1 || close >= text.length ? -1 : close + 1;
}

/**
 * The index after the word at `i`. A quote or substitution that never closes is read as
 * the ordinary character it starts with: a line that runs has none, so this reading of the
 * quoting is wrong there, and what follows must still be read. Each such look to the end
 * of the text is charged; `'over'` when the budget is spent.
 */
function wordEnd(text: string, i: number, { quoteInBrace, budget }: Quoting): number | 'over' {
  let at = i;
  while (at < text.length) {
    const past = pastSpan(text, at, quoteInBrace);
    if (past === -1) {
      if (!budget.spend(text.length - at)) return 'over';
      at++;
    } else if (past > at) at = past;
    else if (' \t\n;&|<>()'.includes(text[at])) break;
    else at++;
  }
  return at;
}

const SIMPLE_ESCAPES: ReadonlyMap<string, string> = new Map(Object.entries({
  a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v',
  '\\': '\\', "'": "'", '"': '"', '?': '?',
}));

/**
 * `\nnn`, `\x{H…}` (its `}` optional, any number of digits, none too), `\xHH`, `\uHHHH`,
 * `\UHHHHHHHH`, `\cX` (`\c\\` takes both backslashes), or a backslash and any one character.
 */
const ANSI_ESCAPE = /\\(?:([0-7]{1,3})|x\{([0-9A-Fa-f]*)\}?|x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|c(\\\\|[^])|([^]))/g;

/**
 * The text of a `$'…'` string, by the rules of bash 5.2's `ansicstr` (lib/sh/strtrans.c).
 * An octal or `\x` escape is one byte: its value's low eight bits. A NUL ends the string,
 * as it ends the C string bash builds; an escape bash does not know keeps its backslash.
 * The characters outside ASCII are not worked out byte by byte: no rule knows any.
 */
export function decodeAnsi(inside: string): string {
  const decoded = inside.replace(ANSI_ESCAPE, (all: string, ...groups: Array<string | undefined>) => {
    const [octal, braced, hex, short, long, control, other] = groups;
    if (octal !== undefined) return String.fromCharCode(parseInt(octal, 8) & 0xff);
    // The last two digits are the low byte, however many there are.
    if (braced !== undefined) return String.fromCharCode(parseInt(braced.slice(-2) || '0', 16));
    if (hex !== undefined) return String.fromCharCode(parseInt(hex, 16));
    if (control !== undefined) {
      const code = control.charCodeAt(0);
      return code < 0x80 ? String.fromCharCode(code & 0x1f) : FOREIGN_CHAR;
    }
    if (other !== undefined) return SIMPLE_ESCAPES.get(other) ?? all;
    const code = parseInt((short ?? long) as string, 16);
    // `u32toutf8` (lib/sh/unicode.c) writes no byte at all for a value of over 31 bits.
    if (code > 0x7fffffff) return '';
    return code <= 0x10ffff ? String.fromCodePoint(code) : FOREIGN_CHAR;
  });
  const end = decoded.indexOf('\0');
  return end === -1 ? decoded : decoded.slice(0, end);
}

/**
 * `\M-x` and `\C-x`, their `-` optional and one after the other, `\nnn`, `\xHH`, `\uHHHH`,
 * `\UHHHHHHHH`, or a backslash and any one character.
 */
const ZSH_ESCAPE = /\\(?:([MC]-?(?:\\[MC]-?)*(?:\\?[^])?)|([0-7]{1,3})|x([0-9A-Fa-f]{0,2})|u([0-9A-Fa-f]{0,4})|U([0-9A-Fa-f]{0,8})|([^]))/g;

/**
 * The same text to zsh (its manual: `print` in zshbuiltins, QUOTING in zshmisc). A
 * backslash before a character that makes no escape is dropped, and a NUL stays in the
 * word: `cutAtNul` ends the word there.
 */
export function decodeZsh(inside: string): string {
  return inside.replace(ZSH_ESCAPE, (_all: string, ...groups: Array<string | undefined>) => {
    const [meta, octal, hex, short, long, other] = groups;
    // A control character, or one with its high bit set: no name a rule knows holds any.
    if (meta !== undefined) return /C-?@$/.test(meta) ? '\0' : FOREIGN_CHAR;
    if (octal !== undefined) return String.fromCharCode(parseInt(octal, 8) & 0xff);
    if (other !== undefined) return SIMPLE_ESCAPES.get(other) ?? other;
    const code = parseInt((hex ?? short ?? long) || '0', 16);
    return code <= 0x10ffff ? String.fromCodePoint(code) : FOREIGN_CHAR;
  });
}

const DECODERS: Record<AnsiShell, (inside: string) => string> = { bash: decodeAnsi, zsh: decodeZsh };

/**
 * The line with `$'…'` as the plain quotes that hold the same text, `$"…"` as `"…"`, and
 * each unquoted blank the shell does not split at as an ordinary character, and lines
 * a backslash continues joined. A line cannot be sent with a newline in it, but `bash -c
 * $'…\\\n…'` makes one. What stands in a substitution is left alone: it is read as a
 * command of its own. A quote that never closes is a character, as in `wordEnd`.
 */
function decodeQuoting(command: string, { quoteInBrace, shell, budget }: Reading): string | 'over' {
  let out = '';
  let from = 0;
  let i = 0;
  while (i < command.length) {
    const ch = command[i];
    const next = command[i + 1];
    if (ch === '$' && next === '$') { i += 2; continue; }
    if (ch === '$' && next === "'") {
      const close = closingAnsiQuote(command, i + 1);
      if (close === command.length) {
        if (!budget.spend(close - i)) return 'over';
        i += 2;
        continue;
      }
      out += command.slice(from, i) + singleQuote(DECODERS[shell](command.slice(i + 2, close)));
      i = from = close + 1;
      continue;
    }
    if (ch === '$' && next === '"') {
      out += command.slice(from, i);
      from = ++i;
      continue;
    }
    if (FOREIGN_BLANK.test(ch)) {
      out += command.slice(from, i) + FOREIGN_CHAR;
      from = ++i;
      continue;
    }
    if (ch === '\\' && next === '\n') {
      out += command.slice(from, i);
      from = i += 2;
      continue;
    }
    const past = pastSpan(command, i, quoteInBrace);
    if (past === -1) {
      if (!budget.spend(command.length - i)) return 'over';
      i++;
      continue;
    }
    const span = command.slice(i, past);
    if (ch === '"' && span.includes('\\\n')) {
      out += command.slice(from, i) + span.replace(/\\([^])/g, (all, escaped: string) => (escaped === '\n' ? '' : all));
      from = past;
    }
    i = past > i ? past : i + 1;
  }
  return out + command.slice(from);
}

/**
 * The line with each unquoted expansion the tokeniser would split (`$(date +%s)`, `$[ $x ]`,
 * `${x:-a b}`) as one ordinary character, so that the word it stands in is the one word
 * it is. What a substitution runs is read from the line as it was.
 */
function expansionsAsOneWord(text: string, { quoteInBrace, budget }: Quoting): string | 'over' {
  if (!/`|\$[([{]/.test(text)) return text;
  let out = '';
  let from = 0;
  for (let i = 0; i < text.length;) {
    const past = pastSpan(text, i, quoteInBrace);
    if (past === -1 && !budget.spend(text.length - i)) return 'over';
    if (past > i && '$`'.includes(text[i]) && /[\s;&|<>()]/.test(text.slice(i, past))) {
      out += text.slice(from, i) + FOREIGN_CHAR;
      from = past;
    }
    i = past > i ? past : i + 1;
  }
  return out + text.slice(from);
}

/** A raw word with its quotes and backslashes removed. */
function dequote(raw: string): string {
  if (!/["'\\]/.test(raw)) return raw;
  let out = '';
  let quote = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote === "'") { if (ch === "'") quote = ''; else out += ch; continue; }
    if (ch === '\\') {
      const next = raw[i + 1];
      if (quote === '"' && next !== undefined && !DOUBLE_QUOTE_ESCAPABLE.has(next)) out += ch;
      else { out += next ?? ''; i++; }
      continue;
    }
    if (ch === '"') quote = quote === '"' ? '' : '"';
    else if (ch === "'" && quote === '') quote = "'";
    else out += ch;
  }
  return out;
}

interface Word { start: number; end: number; raw: string }
/** A word after a redirection operator, and the operator. */
interface Target extends Word { operator: string }
interface Simple { words: Word[]; targets: Target[] }

/** The simple commands of a line. */
function readSimpleCommands(text: string, reading: Quoting): Simple[] | 'over' {
  const commands: Simple[] = [];
  let current: Simple = { words: [], targets: [] };
  let operator = '';
  const end = (): void => {
    if (current.words.length + current.targets.length > 0) commands.push(current);
    current = { words: [], targets: [] };
    operator = '';
  };
  for (let i = 0; i < text.length;) {
    const ch = text[i];
    if (ch === ' ' || ch === '\t') { i++; continue; }
    const redirection = redirectionAt(text, i);
    if (redirection !== '') {
      operator = redirection;
      i += operator.length;
      continue;
    }
    if (';&|()\n'.includes(ch)) { end(); i++; continue; }
    const stop = wordEnd(text, i, reading);
    if (stop === 'over') return 'over';
    const word = { start: i, end: stop, raw: text.slice(i, stop) };
    if (operator === '') current.words.push(word);
    else current.targets.push({ ...word, operator });
    operator = '';
    i = stop;
  }
  end();
  return commands;
}

/** One replacement of a stretch of the line. */
interface Edit { start: number; end: number; text: string }

function applyEdits(text: string, edits: Edit[]): string {
  let out = '';
  let from = 0;
  for (const edit of edits.sort((a, b) => a.start - b.start)) {
    out += text.slice(from, edit.start) + edit.text;
    from = edit.end;
  }
  return out + text.slice(from);
}

/**
 * A word expansion made, as it can stand in the line: itself, unless reading it alone
 * would stop short of its end or run past it (the lone backslash of `{Z..a}`, zsh's `;`
 * of `{:..<}`), and then its text, quoted.
 */
function standing(word: string, quoteInBrace: boolean): string {
  if (!/["'\\`$<>;&|() \t\n]/.test(word)) return word;
  // With nothing to spend, a word with a quote left open has no end.
  const closed = wordEnd(word, 0, { quoteInBrace, budget: new ExpansionBudget(0) }) === word.length && !/(?:^|[^\\])(?:\\\\)*\\$/.test(word);
  return closed ? word : singleQuote(dequote(word));
}

/**
 * The words after a redirection operator as they can stand in its place, each with an
 * operator of its own: several words after one are an error to bash and as many targets
 * to zsh. bash knows no operator that ends in `!`: there the `!` is the target and the
 * words are arguments, so each stands as both.
 */
function targetsText(words: string[], operator: string): string {
  const both = operator.endsWith('!');
  return words.map((word, i) => (i === 0 ? word : `${operator}${word}${both ? ` ${word}` : ''}`)).join(' ');
}

/** Each word with a NUL in it, which only zsh keeps, cut there: so is the name of a file, or a program's argument. */
function cutAtNul(text: string, reading: Quoting): string | 'over' {
  if (!text.includes('\0')) return text;
  const commands = readSimpleCommands(text, reading);
  if (commands === 'over') return 'over';
  const cut = commands.flatMap(({ words, targets }) => [...words, ...targets])
    .filter(({ raw }) => raw.includes('\0'))
    .map(({ start, end, raw }) => {
      const word = dequote(raw);
      return { start, end, text: singleQuote(word.slice(0, word.indexOf('\0'))) };
    });
  return applyEdits(text, cut);
}

/** A line in both readings of its quotes: as bash reads them, and ignored where a write is decided. */
interface Rewritten { quoted: string; unquoted: string }

function rewriteLine(
  line: string, mayWrite: (words: string[]) => boolean, reading: Reading,
): Rewritten | 'over' {
  const { budget, quoteInBrace } = reading;
  const decoded = decodeQuoting(line, reading);
  if (decoded === 'over') return 'over';
  // Before the braces are expanded too, for a word that holds none.
  const text = decoded.includes('{') ? decoded : cutAtNul(decoded, reading);
  if (text === 'over') return 'over';
  if (!text.includes('{')) {
    const unquoted = expansionsAsOneWord(text, reading);
    return unquoted === 'over' ? 'over' : { quoted: text, unquoted };
  }
  const commands = readSimpleCommands(text, reading);
  if (commands === 'over') return 'over';
  const quoted: Edit[] = [];
  const unquoted: Edit[] = [];
  /** Expands one word into both readings; false when it does not fit. */
  const expand = ({ start, end, raw }: Word, writes: boolean, join: (words: string[]) => string): boolean => {
    if (!raw.includes('{')) return true;
    // An unquoted word that expands to nothing is removed from the argv, and one that
    // expands to itself stays as it is written.
    const edit = (made: string[], from: string, stand: (word: string) => string): Edit[] =>
      (made.length === 1 && made[0] === from ? [] : [{ start, end, text: join(made.filter((word) => word !== '').map(stand)) }]);
    const words = expandBraces(raw, budget, { quoting: true, quoteInBrace, anyShell: true });
    if (words === 'over') return false;
    const bash = edit(words, raw, (word) => standing(word, quoteInBrace));
    quoted.push(...bash);
    if (!writes || !/["'\\]/.test(raw)) { unquoted.push(...bash); return true; }
    const plain = dequote(raw);
    const ignoring = expandBraces(plain, budget, { quoting: false, anyShell: true });
    if (ignoring === 'over') return false;
    unquoted.push(...edit(ignoring, plain, singleQuote));
    return true;
  };
  for (const { words, targets } of commands) {
    if (words.some(({ raw }) => raw.includes('{'))) {
      const writes = mayWrite(words.map(({ raw }) => dequote(raw)));
      for (const word of words) if (!expand(word, writes, (made) => made.join(' '))) return 'over';
    }
    for (const target of targets) {
      const writes = target.operator.includes('>');
      if (!expand(target, writes, (made) => targetsText(made, target.operator))) return 'over';
    }
  }
  const made = [applyEdits(text, quoted), applyEdits(text, unquoted)].map((line) => cutAtNul(line, reading));
  const oneWord = expansionsAsOneWord(made[1], reading);
  return made.includes('over') || oneWord === 'over' ? 'over' : { quoted: made[0], unquoted: oneWord };
}

/** Where a word can start, and so a comment. */
const WORD_START = ' \t\n;&|()<>';

interface Heredoc { delimiter: string; stripTabs: boolean }

/** The body of a here-document that starts at `from`, and where the line that ends it starts and ends, or null when none does. */
function heredocBody(command: string, from: number, { delimiter, stripTabs }: Heredoc): { body: string; last: number; end: number } | null {
  const lines: string[] = [];
  for (let at = from; at < command.length;) {
    const eol = command.indexOf('\n', at);
    const end = eol === -1 ? command.length : eol;
    const line = stripTabs ? command.slice(at, end).replace(/^\t+/, '') : command.slice(at, end);
    if (line === delimiter) return { body: lines.join('\n'), last: at, end };
    lines.push(line);
    at = end + 1;
  }
  return null;
}

const FILE = String.raw`(?!\S*(?:dev|proc)/)[\w./~+@:-]+`;
const HEREDOC = String.raw`<<-?[ \t]*['"\\]?\w+['"]?`;
/** A line that does nothing with its here-document but write it to a file: `cat > f <<'E'`, `sudo tee f <<E >/dev/null`. */
const FILES_ITS_INPUT = new RegExp(String.raw`^[ \t]*(?:sudo[ \t]+)?(?:cat[ \t]*(?:>>?[ \t]*${FILE}[ \t]*${HEREDOC}|${HEREDOC}[ \t]*>>?[ \t]*${FILE})`
  + String.raw`|tee[ \t]+(?:-a[ \t]+)?${FILE}[ \t]*(?:>[ \t]*/dev/null[ \t]*${HEREDOC}|${HEREDOC}[ \t]*>[ \t]*/dev/null))[ \t]*$`);

/**
 * The command without its comments and what its here-documents hold, whose apostrophes open
 * no quote, and with it each here-document's body: in `run` where the line that holds it
 * names a shell (`runsInput`), in neither where the line only writes it to a file, else in
 * `data`. A here-document that never ends is left where it is. `unfiled` is the command
 * without the bodies that only go to a file, and nothing else taken out.
 */
function withoutData(
  command: string, runsInput: (line: string) => boolean, { quoteInBrace, budget }: Quoting,
): { text: string; run: string[]; data: string[]; unfiled: string } | 'over' {
  const run: string[] = [];
  const data: string[] = [];
  const filed: Edit[] = [];
  // Whether each `(` still open began an array, whose `)` ends no word.
  const arrays: boolean[] = [];
  let out = '';
  let from = 0;
  let lineStart = 0;
  let atWord = true;
  let heredocs: Heredoc[] = [];
  let i = 0;
  while (i < command.length) {
    const ch = command[i];
    const next = command[i + 1];
    if (ch === '#' && atWord) {
      const eol = command.indexOf('\n', i);
      out += command.slice(from, i);
      from = i = eol === -1 ? command.length : eol;
      continue;
    }
    if (ch === '\n') {
      const line = heredocs.length > 0 ? command.slice(lineStart, i) : '';
      const runs = line !== '' && runsInput(line);
      const files = FILES_ITS_INPUT.test(line);
      for (const heredoc of heredocs) {
        const read = heredocBody(command, i + 1, heredoc);
        if (read === null) {
          if (!budget.spend(command.length - i)) return 'over';
          break;
        }
        // What a body substitutes runs, unless its delimiter is quoted.
        if (files && (/["'\\]/.test(line) || !/[`$]/.test(read.body))) filed.push({ start: i + 1, end: read.last, text: '' });
        else if (read.body !== '') (runs ? run : data).push(read.body);
        // The line that ends it stays, or what follows would be read as its body.
        out += command.slice(from, i + 1);
        from = read.last;
        i = read.end;
      }
      heredocs = [];
      lineStart = ++i;
      atWord = true;
      continue;
    }
    if (ch === '$' && next === '$') { i += 2; atWord = false; continue; }
    if (ch === '$' && next === "'") {
      const close = closingAnsiQuote(command, i + 1);
      if (close === command.length && !budget.spend(close - i)) return 'over';
      i = close === command.length ? i + 2 : close + 1;
      atWord = false;
      continue;
    }
    const redirection = redirectionAt(command, i);
    if (redirection !== '') {
      i += redirection.length;
      atWord = true;
      if (redirection !== '<<' && redirection !== '<<-') continue;
      while (command[i] === ' ' || command[i] === '\t') i++;
      const end = wordEnd(command, i, { quoteInBrace, budget });
      if (end === 'over') return 'over';
      heredocs.push({ delimiter: dequote(command.slice(i, end)), stripTabs: redirection === '<<-' });
      i = end;
      continue;
    }
    const past = pastSpan(command, i, quoteInBrace);
    if (past === -1 && !budget.spend(command.length - i)) return 'over';
    if (ch === '(') arrays.push(command[i - 1] === '=');
    const endsArray = ch === ')' && arrays.pop() === true;
    // A line a backslash continues goes on where it was.
    if (ch !== '\\' || next !== '\n') atWord = WORD_START.includes(ch) && past <= i && !endsArray;
    i = past > i ? past : i + 1;
  }
  return { text: out + command.slice(from), run, data, unfiled: applyEdits(command, filed) };
}

/** Whether a `'` may stand in a `${…}` inside double quotes, where bash's posix mode reads it as a character. */
function quoteMayBeInBrace(command: string): boolean {
  const quote = command.indexOf('"');
  return quote !== -1 && holdsAfter(command.slice(quote), '${', "'");
}

/** Whether `second` stands anywhere after the first `first`: one pass, where a pattern would start again at each `first`. */
function holdsAfter(command: string, first: string, second: string): boolean {
  const at = command.indexOf(first);
  return at !== -1 && command.includes(second, at + first.length);
}

/** What `rewriteAsBash` asks its caller about a command. */
export interface CommandFacts {
  /** Whether these words, dequoted, are a command that may write a file it names. */
  mayWrite(words: string[]): boolean;
  /** Whether a line may hand its input to a shell. */
  runsInput(line: string): boolean;
}

/** The texts a shell may make of a command, each different from it. */
export interface Rewrites {
  /** Read by every rule: what one of the shells runs. */
  run: string[];
  /**
   * With the quoting of the words that decide a write ignored, and an expansion as one
   * character. No shell runs these: they can only find more of what is never allowed, and
   * say nothing about a command's class.
   */
  writes: string[];
  /**
   * The here-documents no shell is seen to read. The reader may be one no list has, so a
   * write that is never allowed is looked for in them; a mail that says `reboot` is not.
   */
  data: string[];
  /** The command without the here-documents it only writes to a file, if it holds one. */
  unfiled?: string;
  /** A program of several lines without its comments and here-documents, if it holds any. */
  bare?: string;
}

/**
 * The texts bash or zsh makes of `command`, each only where it differs from it: the line
 * with its quoting decoded and its braces expanded, and the command without its comments
 * and here-documents. `'over'` when that does not fit in `budget`.
 *
 * Where the quoting itself can be read in more than one way, there is a text for each. A
 * `'` in `"${x:-…}"` is a quote to bash and a character to its posix mode (`sh` where that
 * is bash); the escapes of `$'…'` are not the same in bash and zsh; and an apostrophe in a
 * comment or a here-document opens nothing, but `#` is a word in an interactive zsh. No
 * line typed to one holds a newline: a text that does is a program, and is rewritten
 * without its comments and here-documents, which are not commands.
 */
export function rewriteAsBash(command: string, facts: CommandFacts, budget: ExpansionBudget): Rewrites | 'over' {
  const run = new Set<string>();
  const writes = new Set<string>();
  const data = new Set<string>();
  const read: Pick<Rewrites, 'unfiled' | 'bare'> = {};
  const shells: AnsiShell[] = holdsAfter(command, "$'", '\\') ? ['bash', 'zsh'] : ['bash'];
  const holdsData = command.includes('#') || holdsAfter(command, '<<', '\n');
  for (const quoteInBrace of quoteMayBeInBrace(command) ? [true, false] : [true]) {
    if (holdsData) {
      const bare = withoutData(command, facts.runsInput, { quoteInBrace, budget });
      if (bare === 'over') return 'over';
      for (const text of [bare.text, ...bare.run]) run.add(text);
      for (const text of bare.data) data.add(text);
      if (bare.unfiled !== command) read.unfiled = bare.unfiled;
      if (bare.text !== command && command.includes('\n')) {
        read.bare ??= bare.text;
        continue;
      }
    }
    for (const shell of shells) {
      const made = rewriteLine(command, facts.mayWrite, { quoteInBrace, shell, budget });
      if (made === 'over') return 'over';
      run.add(made.quoted);
      writes.add(made.unquoted);
    }
  }
  run.delete(command);
  return { run: [...run], writes: [...writes].filter((text) => text !== command && !run.has(text)), data: [...data], ...read };
}
