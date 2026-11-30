import type { Cond, Entry } from './reader.js';
import { SshConfigError } from './parse.js';

export interface Value { args: string[]; file: string; line: number }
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

/** ok: no negated pattern matches and some positive one does; wild: that positive pattern was not a bare `*`. */
function matchList(patterns: string[], value: string, ci: boolean): { ok: boolean; wild: boolean } {
  let ok = false;
  let wild = false;
  for (const p of patterns) {
    if (p.startsWith('!')) {
      if (matchPattern(p.slice(1), value, ci)) return { ok: false, wild: false };
    } else if (matchPattern(p, value, ci)) {
      ok = true;
      if (p !== '*') wild = true;
    }
  }
  return { ok, wild };
}

interface Criterion { name: string; negate: boolean; arg: string | null }

function parseCriteria(cond: Extract<Cond, { kind: 'match' }>): Criterion[] {
  const out: Criterion[] = [];
  const { args, file, line } = cond;
  if (args.length === 0) throw new SshConfigError(file, line, 'Match needs a criterion');
  for (let i = 0; i < args.length; i++) {
    let name = args[i]!.toLowerCase();
    const negate = name.startsWith('!');
    if (negate) name = name.slice(1);
    if (name === 'all') {
      if (negate) throw new SshConfigError(file, line, 'Match criterion not supported');
      out.push({ name, negate, arg: null });
    } else if (WITH_LIST.has(name) || name === 'exec') {
      const arg = args[++i];
      if (arg === undefined) throw new SshConfigError(file, line, 'Match criterion needs an argument');
      out.push({ name, negate, arg });
    } else if (name === 'canonical' || name === 'final') {
      out.push({ name, negate, arg: null });
    } else {
      throw new SshConfigError(file, line, 'Match criterion not supported');
    }
  }
  if (out.some((c) => c.name === 'all') && out.length > 1) {
    throw new SshConfigError(file, line, 'Match all cannot be combined');
  }
  return out;
}

export function evaluate(entries: Entry[], ctx: { alias: string; localUser: string }): Evaluated {
  const first = new Map<string, Value>();
  const all = new Map<string, Value[]>();
  const results = new Map<number, boolean>();
  let matchedSpecific = false;

  const outerTrue = (outer: number[]): boolean => outer.every((id) => results.get(id) === true);

  const currentHostname = (): string => {
    const h = first.get('hostname')?.args[0];
    return h === undefined ? ctx.alias : h.replace(/%[h%]/g, (t) => (t === '%h' ? ctx.alias : '%'));
  };

  function evalMatch(cond: Extract<Cond, { kind: 'match' }>): boolean {
    const criteria = parseCriteria(cond);
    for (const c of criteria) {
      let result: boolean;
      switch (c.name) {
        case 'all': result = true; break;
        case 'host': result = matchList(c.arg!.split(','), currentHostname(), true).ok; break;
        case 'originalhost': result = matchList(c.arg!.split(','), ctx.alias, true).ok; break;
        case 'user': result = matchList(c.arg!.split(','), first.get('user')?.args[0] ?? ctx.localUser, false).ok; break;
        case 'localuser': result = matchList(c.arg!.split(','), ctx.localUser, false).ok; break;
        default: throw new SshConfigError(cond.file, cond.line, `Match ${c.name} cannot be evaluated`);
      }
      if (c.negate) result = !result;
      if (!result) return false;
    }
    if (criteria.some((c) => c.name !== 'all')) matchedSpecific = true;
    return true;
  }

  for (const e of entries) {
    if (e.type === 'cond') {
      let value = false;
      if (outerTrue(e.outer)) {
        if (e.cond.kind === 'host') {
          const r = matchList(e.cond.patterns, ctx.alias, true);
          value = r.ok;
          if (r.ok && r.wild) matchedSpecific = true;
        } else {
          value = evalMatch(e.cond);
        }
      }
      results.set(e.cond.id, value);
      continue;
    }
    if (e.keyword === 'include') continue;
    if (!outerTrue(e.outer)) continue;
    if (e.block !== null && results.get(e.block) !== true) continue;
    const v: Value = { args: e.args, file: e.file, line: e.line };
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
