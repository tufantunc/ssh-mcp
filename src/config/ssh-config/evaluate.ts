import type { Cond, Entry } from './reader.js';
import { SshConfigError } from './parse.js';

/** `seq` is the entry's position in the flattened config; the lower one was obtained first. */
export interface Value { args: string[]; file: string; line: number; seq: number }
export interface Evaluated {
  first: Map<string, Value>;
  all: Map<string, Value[]>;
  matchedSpecific: boolean;
}

const ACCUMULATING = new Set(['identityfile', 'certificatefile']);
const WITH_LIST = new Set(['host', 'originalhost', 'user', 'localuser']);

function matchPattern(pattern: string, value: string, caseInsensitive: boolean): boolean {
  const body = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${body}$`, caseInsensitive ? 'is' : 's').test(value);
}

/** ok: no negated pattern matches and some positive one does; specific: that positive pattern was not a bare `*`. */
function matchList(patterns: string[], value: string, ci: boolean): { ok: boolean; specific: boolean } {
  let ok = false;
  let specific = false;
  for (const p of patterns) {
    if (p.startsWith('!')) {
      if (matchPattern(p.slice(1), value, ci)) return { ok: false, specific: false };
    } else if (matchPattern(p, value, ci)) {
      ok = true;
      if (p !== '*') specific = true;
    }
  }
  return { ok, specific };
}

interface Criterion { name: string; negate: boolean; arg: string | null }

/** One Match token: `!` prefix, lowercase name, and the argument when written as `key=value`. */
function splitToken(token: string): { negate: boolean; name: string; inline: string | null } {
  const negate = token.startsWith('!');
  const t = negate ? token.slice(1) : token;
  const eq = t.indexOf('=');
  return eq < 0
    ? { negate, name: t.toLowerCase(), inline: null }
    : { negate, name: t.slice(0, eq).toLowerCase(), inline: t.slice(eq + 1) };
}

const NO_ARG = new Set(['all', 'canonical', 'final']);

function parseCriteria(cond: Extract<Cond, { kind: 'match' }>): Criterion[] {
  const out: Criterion[] = [];
  const { args, file, line } = cond;
  if (args.length === 0) throw new SshConfigError(file, line, 'Match needs a criterion');
  for (let i = 0; i < args.length; i++) {
    const { negate, name, inline } = splitToken(args[i]!);
    if (NO_ARG.has(name)) {
      if (inline !== null || (name === 'all' && negate)) throw new SshConfigError(file, line, 'Match criterion not supported');
      out.push({ name, negate, arg: null });
    } else if (WITH_LIST.has(name) || name === 'exec') {
      const arg = inline ?? args[++i];
      if (arg === undefined || arg === '') throw new SshConfigError(file, line, 'Match criterion needs an argument');
      out.push({ name, negate, arg });
    } else {
      throw new SshConfigError(file, line, 'Match criterion not supported');
    }
  }
  if (out.some((c) => c.name === 'all') && out.length > 1) {
    throw new SshConfigError(file, line, 'Match all cannot be combined');
  }
  return out;
}

/** OpenSSH re-matches everything in a second pass when any `Match final` exists; that pass is not implemented, so refuse it anywhere. */
function refuseFinal(entries: Entry[]): void {
  for (const e of entries) {
    if (e.type !== 'cond' || e.cond.kind !== 'match') continue;
    const { args, file, line } = e.cond;
    for (let i = 0; i < args.length; i++) {
      const { name, inline } = splitToken(args[i]!);
      if (name === 'final') throw new SshConfigError(file, line, 'Match final cannot be evaluated');
      if (inline === null && !NO_ARG.has(name)) i++;
    }
  }
}

export function evaluate(entries: Entry[], ctx: { alias: string; localUser: string }): Evaluated {
  refuseFinal(entries);
  const first = new Map<string, Value>();
  const all = new Map<string, Value[]>();
  const results = new Map<number, boolean>();
  let matchedSpecific = false;

  const outerTrue = (outer: number[]): boolean => outer.every((id) => results.get(id) === true);

  const currentHostname = (): string => {
    const h = first.get('hostname')?.args[0];
    return h === undefined ? ctx.alias : h.replace(/%[h%]/g, (t) => (t === '%h' ? ctx.alias : '%'));
  };

  function evalMatch(cond: Extract<Cond, { kind: 'match' }>): { ok: boolean; specific: boolean } {
    const criteria = parseCriteria(cond);
    let specific = false;
    for (const c of criteria) {
      let r: { ok: boolean; specific: boolean };
      switch (c.name) {
        case 'all': r = { ok: true, specific: false }; break;
        case 'host': r = matchList(c.arg!.split(','), currentHostname(), true); break;
        case 'originalhost': r = matchList(c.arg!.split(','), ctx.alias, true); break;
        case 'user': r = { ok: matchList(c.arg!.split(','), first.get('user')?.args[0] ?? ctx.localUser, false).ok, specific: false }; break;
        case 'localuser': r = { ok: matchList(c.arg!.split(','), ctx.localUser, false).ok, specific: false }; break;
        default: throw new SshConfigError(cond.file, cond.line, `Match ${c.name} cannot be evaluated`);
      }
      if (c.negate ? r.ok : !r.ok) return { ok: false, specific: false };
      if (r.specific) specific = true;
    }
    return { ok: true, specific };
  }

  for (const [seq, e] of entries.entries()) {
    if (e.type === 'cond') {
      let value = false;
      if (outerTrue(e.outer)) {
        if (e.cond.kind === 'host') {
          const r = matchList(e.cond.patterns, ctx.alias, false);
          value = r.ok;
          if (r.ok && r.specific) matchedSpecific = true;
        } else {
          const m = evalMatch(e.cond);
          value = m.ok;
          if (m.ok && m.specific) matchedSpecific = true;
        }
      }
      results.set(e.cond.id, value);
      continue;
    }
    if (e.keyword === 'include') continue;
    if (!outerTrue(e.outer)) continue;
    if (e.block !== null && results.get(e.block) !== true) continue;
    const v: Value = { args: e.args, file: e.file, line: e.line, seq };
    if (ACCUMULATING.has(e.keyword)) {
      const list = all.get(e.keyword) ?? [];
      list.push(v);
      all.set(e.keyword, list);
    } else if (!first.has(e.keyword)) {
      first.set(e.keyword, v);
    }
  }
  return { first, all, matchedSpecific };
}
