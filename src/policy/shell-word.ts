import { closingSubstitution } from './shell-grammar.js';

/**
 * How the shell rewrites a word before it uses it, read from the text alone: brace
 * expansion, and glob matching against a name the caller supplies.
 *
 * Nothing here knows which paths are protected (`never-allowed-writes.ts` asks these
 * questions of its own names) and nothing here runs anything. It all runs before the
 * approval gate, on a command whose length `commandMaxChars = 0` leaves unbounded, so
 * every function is bounded: brace expansion by an `ExpansionBudget` the caller shares
 * across one decision, glob matching by the length of the names it is matched against.
 */

/** The work one decision may spend expanding words, counted as `ExpansionBudget` counts it. */
const EXPANSION_BUDGET_CHARS = 1 << 20;

/**
 * Work left for expanding words, counted in the characters produced: each word costs
 * its length plus one, so a run of empty words is not free. One budget is shared by
 * every word of one decision, so a command cannot multiply the bound by repeating a word.
 */
export class ExpansionBudget {
  private left: number;

  constructor(chars: number = EXPANSION_BUDGET_CHARS) {
    this.left = chars;
  }

  /** Takes `cost`, or nothing and false when that much is not left. NaN is never left. */
  spend(cost: number): boolean {
    if (!(cost <= this.left)) return false;
    this.left -= cost;
    return true;
  }
}

/**
 * The deepest nesting of brace groups read. Reading and enumerating recurse once per
 * level, and a word nested deeper than this is not one anybody types.
 */
const MAX_BRACE_DEPTH = 256;

type Part = string | Group;
interface Group { alternatives: Part[][] }

/** One alternative being built: its parts, and how many words of how many characters it makes. */
interface Run { parts: Part[]; count: number; length: number }

const newRun = (): Run => ({ parts: [], count: 1, length: 0 });

function addText(run: Run, text: string): void {
  if (text === '') return;
  const last = run.parts.length - 1;
  if (typeof run.parts[last] === 'string') run.parts[last] += text;
  else run.parts.push(text);
  run.length += run.count * text.length;
}

function addGroup(run: Run, alternatives: Run[]): void {
  let count = 0;
  let length = 0;
  for (const alternative of alternatives) {
    count += alternative.count;
    length += alternative.length;
  }
  // Every word of this run is followed by every word of the group.
  run.length = run.length * count + length * run.count;
  run.count *= count;
  run.parts.push({ alternatives: alternatives.map((alternative) => alternative.parts) });
}

/** `brace_whitespace`: a blank, or the end of the text being expanded (C's NUL). */
const isBraceSpace = (ch: string | undefined): boolean => ch === undefined || ch === ' ' || ch === '\t' || ch === '\n';

/**
 * How a word is read: as bash reads it, its quotes and backslashes still in it (brace
 * expansion runs before quote removal, so a quoted or escaped character is text to it),
 * or with them read as plain characters — the reading that ignores quoting, which can
 * only find more.
 */
export interface BraceReading {
  quoting: boolean;
  /** As in `closingSubstitution`: off in bash's posix mode. */
  quoteInBrace?: boolean;
  /**
   * Read a sequence for what any shell can name with it, not for every word bash makes.
   * A long one of integers stands as its ends and its one-digit values: no rule asks
   * about a number in between, and a command cannot hide a word behind ten thousand of
   * them. And zsh's `{_../}`, of any two characters, is a sequence (bash leaves it as text,
   * so it stands as that too).
   */
  anyShell?: boolean;
}

/** The text `brace_expand` is working on: a slice of the word, its end read as C's NUL. */
interface Text {
  word: string;
  start: number;
  end: number;
  reading: BraceReading;
  /** Where each substitution read so far closes, by where it opens. */
  closes: Map<number, number>;
}

const at = (text: Text, i: number): string | undefined => (i < text.end ? text.word[i] : undefined);

/**
 * Where `$(`, `<(` or `>(` at `i` ends: its matching `)`, or the end of the text. bash
 * skips a command or process substitution whole (`extract_command_subst`); its text is
 * never brace syntax. Each is looked for once, however often the word is scanned.
 */
function skipSubstitution(text: Text, i: number): number {
  let close = text.closes.get(i);
  if (close === undefined) {
    close = closingSubstitution(text.word, i + 1, text.reading.quoteInBrace);
    text.closes.set(i, close);
  }
  return Math.min(close, text.end - 1);
}

/**
 * bash's `brace_gobbler`: from `from`, the index of the character that answers `satisfy`
 * (`{`, `}` or `,`), or -1 at the end of the text. Quoted and escaped characters are
 * skipped, `${` is read as an escaped `{` that nests, and a substitution is passed over
 * whole. A `{` at the start of the text or after a blank, followed by a blank or `}`, is
 * passed over. A `}` closes a group only after a `,` or a `..` (not just before a `}`)
 * at the group's own level; a `,` splits an amble at its own level.
 */
function gobble(text: Text, from: number, satisfy: '{' | '}' | ','): number {
  const { quoting } = text.reading;
  let level = 0;
  let quoted = '';
  let separators = satisfy === '}' ? 0 : 1;
  for (let i = from; i < text.end; i++) {
    const ch = text.word[i];
    if (quoting && ch === '\\' && (quoted === '' || quoted === '"' || quoted === '`')) { i++; continue; }
    if (ch === '$' && at(text, i + 1) === '{' && quoted !== "'") {
      if (quoted === '') level++;
      i++;
      continue;
    }
    if (quoted !== '') {
      if (ch === quoted) quoted = '';
      else if (quoted === '"' && ch === '$' && at(text, i + 1) === '(') i = skipSubstitution(text, i);
      continue;
    }
    if (quoting && (ch === '"' || ch === "'" || ch === '`')) { quoted = ch; continue; }
    if ((ch === '$' || ch === '<' || ch === '>') && at(text, i + 1) === '(') { i = skipSubstitution(text, i); continue; }
    if (ch === satisfy && level === 0 && separators > 0) {
      const next = at(text, i + 1);
      if (ch === '{' && (i === text.start || isBraceSpace(text.word[i - 1])) && (isBraceSpace(next) || next === '}')) continue;
      return i;
    }
    if (ch === '{') level++;
    else if (ch === '}' && level > 0) level--;
    else if (satisfy === '}' && level === 0 && ch === ',') separators++;
    else if (satisfy === '}' && level === 0 && ch === '.' && at(text, i + 1) === '.' && at(text, i + 2) !== '}') separators++;
  }
  return -1;
}

/**
 * Where the closing braces and the characters that can be separators are, counted from
 * the word's start, so a candidate `{` with neither after it is passed over without a
 * scan. It counts every `,` and `..`, quoted or not: more than `gobble` counts, so it only
 * ever skips a scan that cannot succeed.
 */
interface BraceIndex { closes: Int32Array; separators: Int32Array }

function indexBraces(word: string): BraceIndex {
  const closes = new Int32Array(word.length + 1);
  const separators = new Int32Array(word.length + 1);
  for (let i = 0; i < word.length; i++) {
    closes[i + 1] = closes[i] + (word[i] === '}' ? 1 : 0);
    const separator = word[i] === ',' || (word[i] === '.' && word[i + 1] === '.');
    separators[i + 1] = separators[i] + (separator ? 1 : 0);
  }
  return { closes, separators };
}

/** Whether the amble has a comma bash's own scan counts: any one not after a backslash. */
function hasComma(text: Text): boolean {
  for (let i = text.start; i < text.end; i++) {
    if (text.reading.quoting && text.word[i] === '\\') { i++; continue; }
    if (text.word[i] === ',') return true;
  }
  return false;
}

/** `strtoimax` on `s` from `i`: blanks, a sign, digits. The value and where it stopped, or null with no digits. */
function readInteger(s: string, i: number, leadingSpace: boolean): { value: bigint; end: number } | null {
  let j = i;
  if (leadingSpace) while (j < s.length && ' \t\n\v\f\r'.includes(s[j])) j++;
  const from = j;
  if (s[j] === '+' || s[j] === '-') j++;
  const digits = j;
  while (j < s.length && s[j] >= '0' && s[j] <= '9') j++;
  if (j === digits) return null;
  const value = BigInt(s.slice(from, j));
  return value > INTMAX_MAX || value < -INTMAX_MAX - 1n ? null : { value, end: j };
}

const INTMAX_MAX = (1n << 63n) - 1n;
const isLetter = (ch: string | undefined): boolean => ch !== undefined && /^[A-Za-z]$/.test(ch);
const isDigit = (ch: string | undefined): boolean => ch !== undefined && ch >= '0' && ch <= '9';

/** One endpoint pair and step of a sequence body, as bash's `expand_seqterm` reads it, or null. */
interface Sequence { from: bigint; to: bigint; step: bigint; letters: boolean; width: number }

function readSequence(body: string): Sequence | null {
  const dots = body.indexOf('..');
  if (dots === -1) return null;
  const lhs = body.slice(0, dots);
  const rhs = body.slice(dots + 2);
  // `legal_number`: the whole of lhs, blanks around it allowed.
  const left = readInteger(lhs, 0, true);
  let lhsEnd = left?.end ?? 0;
  while (lhs[lhsEnd] === ' ' || lhs[lhsEnd] === '\t') lhsEnd++;
  const lhsInt = left !== null && lhsEnd === lhs.length;
  const lhsLetter = !lhsInt && isLetter(lhs[0]) && lhs.length === 1;
  let right: bigint;
  let rhsEnd: number;
  let rhsInt: boolean;
  if (isDigit(rhs[0]) || ((rhs[0] === '+' || rhs[0] === '-') && isDigit(rhs[1]))) {
    const read = readInteger(rhs, 0, false);
    if (read === null || (read.end < rhs.length && rhs[read.end] !== '.')) return null;
    right = read.value;
    rhsEnd = read.end;
    rhsInt = true;
  } else if (isLetter(rhs[0]) && (rhs.length === 1 || rhs[1] === '.')) {
    right = BigInt(rhs.charCodeAt(0));
    rhsEnd = 1;
    rhsInt = false;
  } else {
    return null;
  }
  let step = 1n;
  if (rhsEnd < rhs.length) {
    if (rhs[rhsEnd] !== '.' || rhs[rhsEnd + 1] !== '.') return null;
    const read = readInteger(rhs, rhsEnd + 2, true);
    if (read === null || read.end !== rhs.length) return null;
    step = read.value;
  }
  if (rhsInt ? !lhsInt : !lhsLetter) return null;
  if (!rhsInt) return { from: BigInt(lhs.charCodeAt(0)), to: right, step, letters: true, width: 0 };
  // Zero padding when an endpoint is written `0…` or `-0…`, to the longer endpoint.
  const padded = (s: string): boolean => (s.length > 1 && s[0] === '0') || (s.length > 2 && s[0] === '-' && s[1] === '0');
  const rhsText = rhs.slice(0, rhsEnd);
  const width = padded(lhs) || padded(rhsText) ? Math.max(lhs.length, rhsText.length) : 0;
  return { from: left!.value, to: right, step, letters: false, width };
}

/**
 * bash's `mkseq` refuses a sequence longer than this (`INT_MAX - 3`), and one whose ends
 * are further apart than an `intmax_t` counts, and the braces stay text.
 */
const MAX_SEQUENCE = 2147483644n;

/**
 * The words of a sequence (`1..10`, `10..1..3`, `01..10`, `+2..2`, `a..e..2`), as bash's
 * `mkseq` makes them, charged to `budget` before any is made: null when the body is not a
 * sequence, `'over'` when the words do not fit. The step's sign follows the direction and
 * 0 is read as 1; a padded value is printed `%0*d`, its sign within the width, from C's
 * `int`. With `anyShell`, only the values `BraceReading` says are made.
 */
function sequenceValues(body: string, budget: ExpansionBudget, { anyShell = false }: BraceReading): string[] | null | 'over' {
  const sequence = readSequence(body);
  if (sequence === null) return anyShell ? characterRange(body) : null;
  const { from, to, letters, width } = sequence;
  let step = sequence.step === 0n ? 1n : sequence.step;
  if ((from > to && step > 0n) || (from < to && step < 0n)) step = -step;
  const span = from > to ? from - to : to - from;
  const steps = span / (step < 0n ? -step : step);
  if (span > INTMAX_MAX - 2n || steps > MAX_SEQUENCE) return null;
  const widest = Math.max(width, String(from).length, String(to).length);
  const print = (n: bigint): string => {
    if (letters) return String.fromCharCode(Number(n));
    if (width === 0) return n.toString();
    const v = BigInt.asIntN(32, n);
    return v < 0n ? `-${(-v).toString().padStart(width - 1, '0')}` : v.toString().padStart(width, '0');
  };
  if (anyShell && !letters) {
    const made = (n: bigint): boolean => (step > 0n ? n >= from && n <= to : n <= from && n >= to) && (n - from) % step === 0n;
    const digits = width === 0 ? DIGITS.filter(made) : [];
    const few = new Set([from, ...(step > 0n ? digits : digits.reverse()), from + steps * step]);
    return budget.spend(few.size * (widest + 1)) ? [...few].map(print) : 'over';
  }
  if (!budget.spend(Number(steps + 1n) * (widest + 1))) return 'over';
  const values: string[] = [];
  for (let k = 0n; k <= steps; k++) values.push(print(from + k * step));
  return values;
}

const DIGITS = [0n, 1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n, 9n];

/**
 * zsh's `{c1..c2}` of any two characters, or null. It is text to bash, which the line as it
 * was already holds: put among these words it would be the first, and hide the command
 * zsh runs. Of the characters outside ASCII only the ends are made: no name a rule knows
 * holds one.
 */
function characterRange(body: string): string[] | null {
  const ends = /^([^])\.\.([^])$/u.exec(body);
  if (ends === null) return null;
  const [from, to] = [ends[1], ends[2]].map((end) => end.codePointAt(0) as number);
  const ascii: string[] = [];
  for (let code = Math.min(from, to); code <= Math.min(Math.max(from, to), 0x7f); code++) ascii.push(String.fromCharCode(code));
  return [...new Set([ends[1], ...(from > to ? ascii.reverse() : ascii), ends[2]])];
}

/**
 * The text read as bash's `brace_expand` reads it, into a `Run`. The first `{` a `}`
 * answers opens a group: an amble with a comma (`hasComma`) splits at the commas
 * `gobble` finds into alternatives, each read the same way; one without is a sequence or,
 * failing that, text with its braces; what follows the group is read as a text of its
 * own. The scan for a closing `}`, the one that can start again at every `{` of a run,
 * is charged to `budget`, so a word built to make the scans quadratic is refused rather
 * than read; the scans for a `{` never cover a character twice at one level.
 */
function readBraces(text: Text, index: BraceIndex, budget: ExpansionBudget, depth: number): Run | 'over' {
  if (depth > MAX_BRACE_DEPTH) return 'over';
  const { word, end } = text;
  const run = newRun();
  let rest: Text = text;
  for (;;) {
    let open = -1;
    let close = -1;
    for (let from = rest.start; ;) {
      const candidate = gobble(rest, from, '{');
      if (candidate === -1) break;
      const viable = index.closes[end] - index.closes[candidate + 1] > 0
        && index.separators[end] - index.separators[candidate + 1] > 0;
      const found = viable ? gobble(rest, candidate + 1, '}') : -1;
      if (viable && !budget.spend((found === -1 ? end : found) - candidate)) return 'over';
      if (found !== -1) { open = candidate; close = found; break; }
      from = candidate + 1;
    }
    if (open === -1) break;
    addText(run, word.slice(rest.start, open));
    const amble: Text = { ...text, start: open + 1, end: close };
    if (hasComma(amble)) {
      const alternatives: Run[] = [];
      for (let start = amble.start; ;) {
        const cut = gobble(amble, start, ',');
        const piece = readBraces({ ...text, start, end: cut === -1 ? close : cut }, index, budget, depth + 1);
        if (piece === 'over') return 'over';
        // Its words are built once for every group around it, and may be as short as none.
        if (piece.count > 1 && !budget.spend(piece.count + piece.length)) return 'over';
        alternatives.push(piece);
        if (cut === -1) break;
        start = cut + 1;
      }
      addGroup(run, alternatives);
    } else {
      const values = sequenceValues(word.slice(open + 1, close), budget, text.reading);
      if (values === 'over') return 'over';
      if (values === null) addText(run, word.slice(open, close + 1));
      else if (values.length === 1) addText(run, values[0]);
      else addGroup(run, values.map((value) => { const one = newRun(); addText(one, value); return one; }));
    }
    rest = { ...text, start: close + 1 };
  }
  addText(run, word.slice(rest.start, end));
  return run;
}

/**
 * Brace expansion as bash 5.2's `brace_expand` does it: comma lists, nested ones too, and
 * `{a..b}` / `{a..b..step}` sequences of integers (signed, zero padding kept, either
 * direction) or single letters, in the order bash makes the words. The word is the raw
 * one, its quotes and backslashes still in it: what is quoted or escaped is text, as it
 * is to bash, and stays in the words for the caller to remove. `reading` changes that
 * (`BraceReading`).
 *
 * `'over'` when the scans or the words would not fit in what `budget` has left; the words'
 * count and length are known before any is built.
 */
export function expandBraces(word: string, budget: ExpansionBudget, reading: BraceReading = { quoting: true }): string[] | 'over' {
  if (!word.includes('{')) return budget.spend(word.length + 1) ? [word] : 'over';
  const text: Text = { word, start: 0, end: word.length, reading, closes: new Map() };
  const root = readBraces(text, indexBraces(word), budget, 0);
  if (root === 'over' || !budget.spend(root.count + root.length)) return 'over';
  return enumerate(root.parts);
}

function enumerate(parts: Part[]): string[] {
  let words = [''];
  for (const part of parts) {
    if (typeof part === 'string') {
      words = words.map((w) => w + part);
    } else {
      const tails = part.alternatives.flatMap((alternative) => enumerate(alternative));
      words = words.flatMap((w) => tails.map((tail) => w + tail));
    }
  }
  return words;
}

/** Whether `text` holds a glob character the shell would match. */
export function hasGlob(text: string): boolean {
  return /[*?[]/.test(text);
}

/** The `names` a command word that is a glob can match, any of which may be what runs. */
export function globbedNames(word: string, names: Iterable<string>): string[] {
  return hasGlob(word) ? [...names].filter((name) => globMatches(word, name)) : [];
}

/**
 * Whether the glob `pattern` can match `name`, ignoring case, a leading `.` included:
 * `nocaseglob` and `dotglob` may be on, and reading them that way only matches more.
 *
 * A bracket expression stands for any one character, and may end at any later `]`. What
 * is in one, and where it ends, is where shells and locales differ (`[[:alpha:]]`,
 * `[[=e=]]`, `[!x]`, a quoted `]`), and the quoting is gone from the text by the time it
 * is asked about; so its inside is not read. That refuses `authorized_key[0-9]`, which no
 * shell would match, and misses nothing. An unclosed `[` is text, which no name asked
 * about holds.
 *
 * One pass over the pattern for the set of name prefixes matched so far, outside and
 * inside a bracket, so the cost is the pattern's length times the name's, and the names
 * asked about here are short.
 */
export function globMatches(pattern: string, name: string): boolean {
  const text = name.toLowerCase();
  const n = text.length;
  let outside: boolean[] = [true, ...Array<boolean>(n).fill(false)];
  const inside = Array<boolean>(n + 1).fill(false);
  for (const ch of pattern.toLowerCase()) {
    const next = Array<boolean>(n + 1).fill(false);
    for (let j = 0; j <= n; j++) {
      if (ch === '*') next[j] = outside[j] || (j > 0 && next[j - 1]);
      else if (j > 0) next[j] = (outside[j - 1] && (ch === '?' || ch === text[j - 1])) || (ch === ']' && inside[j - 1]);
    }
    if (ch === '[') outside.forEach((reached, j) => { inside[j] ||= reached; });
    outside = next;
  }
  return outside[n];
}

/**
 * Whether a glob path segment can expand to `.` or `..`. The shell matches them only
 * with a dot written at the start of the segment, `dotglob` or not, so `.?`, `.*` and
 * `.[x]` (a bracket is any character here) can be `..`, `.*` can be `.`, and `*` and `??`
 * can be neither. (bash 5.2's `globskipdots` never matches them at all; dash and older
 * bash do.)
 */
export function globCanBe(segment: string, name: '.' | '..'): boolean {
  return segment.startsWith('.') && hasGlob(segment) && globMatches(segment, name);
}
