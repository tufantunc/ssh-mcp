/**
 * bash 5.2's `ansicstr` (lib/sh/strtrans.c) with the flags `$'…'` passes it (2), moved to
 * TypeScript branch by branch and kept apart from `decodeAnsi`, so the two can be compared.
 * It works on bytes, as the C does, and returns the C string: what stands before the
 * first NUL. Not the code to improve: change it only where it differs from the C.
 *
 * `TOCTRL` is `c == '?' ? 0x7f : toupper(c) & 0x1f`, and `u32cconv` writes UTF-8 with
 * `u32toutf8` (lib/sh/unicode.c), which knows six lengths and writes nothing past them. The
 * `CTLESC` bytes bash puts before 0x01 and 0x7f are its own quoting, removed before
 * the word is used, so they are left out.
 */
const isHex = (c: number | undefined): c is number => c !== undefined && /[0-9A-Fa-f]/.test(String.fromCharCode(c));
const isOctal = (c: number | undefined): c is number => c !== undefined && c >= 0x30 && c <= 0x37;
const hexValue = (c: number): number => parseInt(String.fromCharCode(c), 16);
const ch = (s: string): number => s.charCodeAt(0);

/** `u32toutf8`: a value past Unicode's last is written like any other, one past 31 bits is not. */
function u32toutf8(wc: number): number[] {
  const tail = (shift: number): number => ((wc >>> shift) & 0x3f) | 0x80;
  if (wc < 0x80) return [wc];
  if (wc < 0x800) return [(wc >>> 6) | 0xc0, tail(0)];
  if (wc < 0x10000) return [(wc >>> 12) | 0xe0, tail(6), tail(0)];
  if (wc < 0x200000) return [(wc >>> 18) | 0xf0, tail(12), tail(6), tail(0)];
  if (wc < 0x4000000) return [(wc >>> 24) | 0xf8, tail(18), tail(12), tail(6), tail(0)];
  if (wc < 0x80000000) return [(wc >>> 30) | 0xfc, tail(24), tail(18), tail(12), tail(6), tail(0)];
  return [];
}

export function ansicstr(text: string): string {
  const s = [...Buffer.from(text, 'utf8')];
  const r: number[] = [];
  let p = 0;
  while (p < s.length) {
    let c = s[p++];
    if (c !== ch('\\') || p === s.length) { r.push(c); continue; }
    c = s[p++];
    switch (String.fromCharCode(c)) {
      case 'a': c = 0x07; break;
      case 'v': c = 0x0b; break;
      case 'b': c = 0x08; break;
      case 'e': case 'E': c = 0x1b; break;
      case 'f': c = 0x0c; break;
      case 'n': c = 0x0a; break;
      case 'r': c = 0x0d; break;
      case 't': c = 0x09; break;
      case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': {
        let temp = 2;
        for (c -= 0x30; isOctal(s[p]) && temp-- > 0; p++) c = c * 8 + (s[p] - 0x30);
        c &= 0xff;
        break;
      }
      case 'x': {
        let braced = false;
        if (s[p] === ch('{')) { braced = true; p++; }
        let temp = 2;
        for (c = 0; isHex(s[p]) && temp > 0; p++, temp--) c = c * 16 + hexValue(s[p]);
        if (braced) {
          // C's `int` keeps the low bits; `& 0xff` each time keeps the ones that count.
          for (; isHex(s[p]); p++) c = (c * 16 + hexValue(s[p])) & 0xff;
          if (s[p] === ch('}')) p++;
        } else if (temp === 2) {
          r.push(ch('\\'));
          c = ch('x');
        }
        c &= 0xff;
        break;
      }
      case 'u': case 'U': {
        const most = c === ch('u') ? 4 : 8;
        let temp = most;
        let v = 0;
        for (; isHex(s[p]) && temp > 0; p++, temp--) v = v * 16 + hexValue(s[p]);
        if (temp === most) { r.push(ch('\\')); break; }
        if (v <= 0x7f) { c = v; break; }
        r.push(...u32toutf8(v));
        continue;
      }
      case '\\': case "'": case '"': case '?': break;
      case 'c':
        if (p === s.length) { r.push(ch('\\')); break; }
        c = s[p++];
        if (c === ch('\\') && c === s[p]) p++;
        c = c === ch('?') ? 0x7f : ch(String.fromCharCode(c).toUpperCase()) & 0x1f;
        break;
      default: r.push(ch('\\')); break;
    }
    r.push(c);
  }
  const end = r.indexOf(0);
  return Buffer.from(end === -1 ? r : r.slice(0, end)).toString('latin1');
}
