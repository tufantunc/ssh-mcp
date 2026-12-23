/**
 * A test-only transliteration of bash 5.2's brace expansion (braces.c: `brace_expand`,
 * `expand_amble`, `brace_gobbler`, `expand_seqterm`, `mkseq`), kept line for line close to
 * the C so it can be checked against the source by eye, and written apart from
 * `src/policy/shell-word.ts` so the two can be compared. It reads the raw word, quotes and
 * backslashes still in it, as bash does: brace expansion runs before quote removal.
 *
 * Not ported: command substitution inside a word (`$(`, `<(`, `>(`), which the generators
 * that use this never produce, and multibyte characters. Only for small inputs: it
 * recurses on every postamble and builds every word.
 */

/** `brace_whitespace`: a blank, or the end of the text (C's NUL). */
const braceWhitespace = (c: string | undefined): boolean => c === undefined || c === ' ' || c === '\t' || c === '\n';

/** `brace_gobbler`: the index of the character that satisfies `satisfy`, or -1 at the end of the text. */
function braceGobbler(text: string, start: number, satisfy: string): number {
  let level = 0;
  let quoted = '';
  let passNext = false;
  let commas = satisfy === '}' ? 0 : 1;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    if (passNext) { passNext = false; continue; }
    if (c === '\\' && (quoted === '' || quoted === '"' || quoted === '`')) { passNext = true; continue; }
    if (c === '$' && text[i + 1] === '{' && quoted !== "'") {
      passNext = true;
      if (quoted === '') level++;
      continue;
    }
    if (quoted !== '') {
      if (c === quoted) quoted = '';
      continue;
    }
    if (c === '"' || c === "'" || c === '`') { quoted = c; continue; }
    if (c === satisfy && level === 0 && commas > 0) {
      if (c === '{' && (i === 0 || braceWhitespace(text[i - 1])) && (braceWhitespace(text[i + 1]) || text[i + 1] === '}')) {
        continue;
      }
      return i;
    }
    if (c === '{') level++;
    else if (c === '}' && level > 0) level--;
    else if (satisfy === '}' && c === ',' && level === 0) commas++;
    else if (satisfy === '}' && text.startsWith('..', i) && text[i + 2] !== satisfy && level === 0) commas++;
  }
  return -1;
}

const isDigit = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '9';
const isAlpha = (c: string | undefined): boolean => c !== undefined && /^[A-Za-z]$/.test(c);
const INTMAX_MAX = (1n << 63n) - 1n;
const INTMAX_MIN = -(1n << 63n);

/** `strtoimax(s, &ep, 10)`: the value and where it stopped, or null when nothing was read or it overflowed. */
function strtoimax(s: string): { value: bigint; end: number } | null | 'none' {
  let i = 0;
  while (i < s.length && ' \t\n\v\f\r'.includes(s[i])) i++;
  let j = i;
  if (s[j] === '+' || s[j] === '-') j++;
  const digitsAt = j;
  while (isDigit(s[j])) j++;
  if (j === digitsAt) return 'none';
  const value = BigInt(s.slice(i, j));
  if (value > INTMAX_MAX || value < INTMAX_MIN) return null;
  return { value, end: j };
}

/** `legal_number`: the whole string is an integer, blanks around it allowed. */
function legalNumber(s: string): bigint | null {
  const read = strtoimax(s);
  if (read === null || read === 'none') return null;
  let ep = read.end;
  while (s[ep] === ' ' || s[ep] === '\t') ep++;
  return s !== '' && ep === s.length ? read.value : null;
}

/** `mkseq`, with `%0*d` given C's int truncation. */
function mkseq(start: bigint, end: bigint, incrIn: bigint, type: 'int' | 'zint' | 'char', width: number): string[] | null {
  let incr = incrIn === 0n ? 1n : incrIn;
  if (start > end && incr > 0n) incr = -incr;
  else if (start < end && incr < 0n) incr = -incr;
  // SUBOVERFLOW (end, start, INTMAX_MIN+3, INTMAX_MAX-2)
  if (end - start < INTMAX_MIN + 3n || end - start > INTMAX_MAX - 2n) return null;
  const prevn = end - start < 0n ? start - end : end - start;
  const absIncr = incr < 0n ? -incr : incr;
  if (prevn / absIncr > 2147483647n - 3n) return null;
  const result: string[] = [];
  let n = start;
  for (;;) {
    if (type === 'int') result.push(n.toString());
    else if (type === 'zint') {
      const arg = BigInt.asIntN(32, n);
      const digits = (arg < 0n ? -arg : arg).toString();
      result.push(arg < 0n ? `-${digits.padStart(width - 1, '0')}` : digits.padStart(width, '0'));
    } else result.push(String.fromCharCode(Number(n)));
    n += incr;
    if ((incr < 0n && n < end) || (incr > 0n && n > end)) break;
  }
  return result;
}

/** `expand_seqterm`: the words of a sequence body, or null when it is not one. */
function expandSeqterm(text: string): string[] | null {
  const t = text.indexOf('..');
  if (t === -1) return null;
  const lhs = text.slice(0, t);
  const rhs = text.slice(t + 2);
  if (lhs === '' || rhs === '') return null;
  const tl = legalNumber(lhs);
  let lhsT: 'int' | 'char' | 'bad' = tl !== null ? 'int' : (isAlpha(lhs[0]) && lhs.length === 1 ? 'char' : 'bad');
  let rhsT: 'int' | 'char' | 'bad';
  let ep: number | null = null;
  let tr = 0n;
  if (isDigit(rhs[0]) || ((rhs[0] === '+' || rhs[0] === '-') && isDigit(rhs[1]))) {
    rhsT = 'int';
    const read = strtoimax(rhs);
    if (read === null || read === 'none') rhsT = 'bad';
    else {
      tr = read.value;
      ep = read.end;
      if (ep < rhs.length && rhs[ep] !== '.') rhsT = 'bad';
    }
  } else if (isAlpha(rhs[0]) && (rhs.length === 1 || rhs[1] === '.')) {
    rhsT = 'char';
    ep = 1;
  } else {
    rhsT = 'bad';
  }
  let incr = 1n;
  let rhsL = rhs.length;
  if (rhsT !== 'bad' && ep !== null) {
    const oep = ep;
    if (rhs[ep] === '.' && rhs[ep + 1] === '.' && ep + 2 < rhs.length) {
      const read = strtoimax(rhs.slice(ep + 2));
      if (read === null) rhsT = 'bad';
      else if (read === 'none') { /* endptr stays at ep + 2, which is not the end */ rhsT = 'bad'; }
      else { incr = read.value; ep = ep + 2 + read.end; }
    }
    if (rhsT !== 'bad' && ep < rhs.length) rhsT = 'bad';
    rhsL = oep;
  }
  if (lhsT !== rhsT || lhsT === 'bad' || rhsT === 'bad') return null;
  if (lhsT === 'char') return mkseq(BigInt(lhs.charCodeAt(0)), BigInt(rhs.charCodeAt(0)), incr, 'char', 1);
  const lhsL = lhs.length;
  let width = 0;
  let type: 'int' | 'zint' = 'int';
  if (lhsL > 1 && lhs[0] === '0') { width = lhsL; type = 'zint'; }
  if (lhsL > 2 && lhs[0] === '-' && lhs[1] === '0') { width = lhsL; type = 'zint'; }
  if (rhsL > 1 && rhs[0] === '0' && width < rhsL) { width = rhsL; type = 'zint'; }
  if (rhsL > 2 && rhs[0] === '-' && rhs[1] === '0' && width < rhsL) { width = rhsL; type = 'zint'; }
  if (width < lhsL && type === 'zint') width = lhsL;
  if (width < rhsL && type === 'zint') width = rhsL;
  return mkseq(tl as bigint, tr, incr, type, width);
}

/** `array_concat`: every word of `a` followed by every word of `b`. */
const concat = (a: string[], b: string[]): string[] => a.flatMap((x) => b.map((y) => x + y));

/** `expand_amble`: the amble split at its commas, each piece brace-expanded. */
function expandAmble(text: string): string[] {
  const result: string[] = [];
  let start = 0;
  for (;;) {
    const i = braceGobbler(text, start, ',');
    const end = i === -1 ? text.length : i;
    result.push(...bashBraceExpand(text.slice(start, end)));
    if (i === -1) return result;
    start = i + 1;
  }
}

/** `brace_expand`: the words bash makes of `text`, quoting still in them. */
export function bashBraceExpand(text: string): string[] {
  let i = 0;
  let c = '';
  for (;;) {
    const open = braceGobbler(text, i, '{');
    if (open === -1) { i = text.length; c = ''; break; }
    i = open;
    if (braceGobbler(text, i + 1, '}') === -1) { i++; continue; }
    c = '{';
    break;
  }
  const preamble = text.slice(0, i);
  if (c !== '{') return [text];
  const start = ++i;
  i = braceGobbler(text, i, '}');
  if (i === -1) return [text];
  const amble = text.slice(start, i);
  let j = 0;
  while (j < amble.length) {
    if (amble[j] === '\\') { j += 2; continue; }
    if (amble[j] === ',') break;
    j++;
  }
  let tack: string[];
  if (j >= amble.length) {
    const seq = expandSeqterm(amble);
    if (seq !== null) tack = seq;
    else if (i + 1 < text.length) tack = [text.slice(start - 1, i + 1)];
    else return [text];
  } else {
    tack = expandAmble(amble);
  }
  let result = concat([preamble], tack);
  const postamble = text.slice(i + 1);
  if (postamble !== '') result = concat(result, bashBraceExpand(postamble));
  return result;
}
