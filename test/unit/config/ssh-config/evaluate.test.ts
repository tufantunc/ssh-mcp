import { describe, it, expect } from 'vitest';
import { evaluate } from '../../../../src/config/ssh-config/evaluate.js';
import { parseSshConfig, SshConfigError } from '../../../../src/config/ssh-config/parse.js';
import type { Cond, Entry } from '../../../../src/config/ssh-config/reader.js';

const FILE = '/home/u/.ssh/config';

/** Mirrors the reader for one file: cond ids in order, `block` = latest cond, `outer` given. */
function flatten(text: string, file = FILE, startId = 0, outer: number[] = []): Entry[] {
  const entries: Entry[] = [];
  let nextId = startId;
  let block: number | null = null;
  for (const l of parseSshConfig(text, file)) {
    if (l.keyword === 'host' || l.keyword === 'match') {
      const id = nextId++;
      const cond: Cond = l.keyword === 'host'
        ? { id, kind: 'host', patterns: l.args, file: l.file, line: l.line }
        : { id, kind: 'match', args: l.args, file: l.file, line: l.line };
      entries.push({ type: 'cond', cond, outer });
      block = id;
    } else {
      entries.push({ type: 'dir', keyword: l.keyword, args: l.args, file: l.file, line: l.line, outer, block });
    }
  }
  return entries;
}

const ev = (text: string, alias = 'web1', localUser = 'me') => evaluate(flatten(text), { alias, localUser });
const firstOf = (r: ReturnType<typeof ev>, k: string) => r.first.get(k)?.args[0];

describe('evaluate', () => {
  it('first value wins across blocks', () => {
    const r = ev('Host web1\nUser a\nHost *\nUser b\nPort 2200');
    expect(firstOf(r, 'user')).toBe('a');
    expect(firstOf(r, 'port')).toBe('2200');
  });

  it('accumulates IdentityFile in order', () => {
    const r = ev('Host web1\nIdentityFile k1\nHost *\nIdentityFile k2');
    expect(r.all.get('identityfile')!.map((v) => v.args[0])).toEqual(['k1', 'k2']);
  });

  it('honours negated host patterns', () => {
    const t = 'Host *.example.com !bad.example.com\nUser x';
    expect(firstOf(ev(t, 'a.example.com'), 'user')).toBe('x');
    expect(firstOf(ev(t, 'bad.example.com'), 'user')).toBeUndefined();
  });

  it('matches Host case-sensitively', () => {
    expect(firstOf(ev('Host WEB1\nUser x'), 'user')).toBeUndefined();
    expect(firstOf(ev('Host web1\nUser x'), 'user')).toBe('x');
  });

  it('anchors Host patterns and escapes regex characters', () => {
    expect(ev('Host web1\nUser x', 'web10').first.has('user')).toBe(false);
    expect(ev('Host web1\nUser x', 'xweb1').first.has('user')).toBe(false);
    expect(ev('Host web.1\nUser x', 'webX1').first.has('user')).toBe(false);
    expect(ev('Host web.1\nUser x', 'web.1').first.has('user')).toBe(true);
  });

  it('refuses Match final after a key=value criterion in an unreached nested block', () => {
    for (const c of ['host=x', 'exec=x']) {
      const entries: Entry[] = [
        ...flatten('Host other'),
        ...flatten(`Match ${c} final`, '/home/u/.ssh/inc', 1, [0]),
      ];
      expect(() => evaluate(entries, { alias: 'web1', localUser: 'me' })).toThrow(/Match final cannot be evaluated/);
    }
  });

  it('pins the argument counts: canonical and all take none', () => {
    expect(() => ev('Match canonical final')).toThrow(/Match final cannot be evaluated/);
    expect(() => ev('Match all final')).toThrow(/Match final cannot be evaluated/);
  });

  it('accepts key=value Match criteria', () => {
    expect(firstOf(ev('Match host=web1\nPort 1'), 'port')).toBe('1');
    expect(firstOf(ev('Match host=other\nPort 1'), 'port')).toBeUndefined();
    expect(firstOf(ev('Match !host=web1\nPort 1'), 'port')).toBeUndefined();
    expect(firstOf(ev('Match originalhost=web1 localuser=me\nPort 1'), 'port')).toBe('1');
    expect(firstOf(ev('Match user=me\nPort 1', 'web1', 'me'), 'port')).toBe('1');
    expect(() => ev('Match exec=x')).toThrow(/Match exec cannot be evaluated/);
    expect(() => ev('Match canonical=x')).toThrow(/Match criterion not supported/);
    expect(() => ev('Match tagged=x')).toThrow(/Match criterion not supported/);
    expect(() => ev('Match host=')).toThrow(/Match criterion needs an argument/);
  });

  it('refuses Match final anywhere, even unreached', () => {
    expect(() => ev('Host web1\nHostName 10.0.0.5\nHost 10.0.0.5\nUser ops\nMatch host other final')).toThrow(/Match final cannot be evaluated at .*:5/);
    expect(() => ev('Host other\nMatch final\nUser a')).toThrow(/Match final cannot be evaluated/);
    expect(() => ev('Match host other !FINAL')).toThrow(/Match final cannot be evaluated/);
    expect(() => ev('Match exec final\nUser a', 'web1')).toThrow(/Match exec cannot be evaluated/);
  });

  it('Match host is case-insensitive, user is case-sensitive, lists are comma-separated', () => {
    expect(firstOf(ev('Match host WEB1\nPort 1'), 'port')).toBe('1');
    expect(firstOf(ev('Match originalhost WEB1\nPort 1'), 'port')).toBe('1');
    expect(firstOf(ev('Match host a,web1,b\nPort 1'), 'port')).toBe('1');
    expect(firstOf(ev('Match host a,b\nPort 1'), 'port')).toBeUndefined();
  });

  it('Match user reads the current User', () => {
    expect(firstOf(ev('Host web1\nUser alice\nMatch user alice\nPort 7'), 'port')).toBe('7');
  });

  it('Match originalhost ignores HostName', () => {
    expect(firstOf(ev('Host web1\nHostName 10.0.0.5\nMatch originalhost 10.0.0.5\nPort 7'), 'port')).toBeUndefined();
  });

  it('expands %% in the HostName used by Match host', () => {
    expect(firstOf(ev('Host web1\nHostName a%%b\nMatch host a%b\nPort 7'), 'port')).toBe('7');
  });

  it('rejects an empty Match and !all', () => {
    expect(() => ev('Match')).toThrow(/Match needs a criterion/);
    expect(() => ev('Match !all')).toThrow(/Match criterion not supported/);
  });

  it('sets matchedSpecific for Match only through a non-negated host/originalhost non-star pattern', () => {
    expect(ev('Match host web1\nUser a').matchedSpecific).toBe(true);
    expect(ev('Match host *\nUser a').matchedSpecific).toBe(false);
    expect(ev('Match originalhost *\nUser a').matchedSpecific).toBe(false);
    expect(ev('Match !host x\nUser a').matchedSpecific).toBe(false);
    expect(ev('Match user me\nUser a', 'web1', 'me').matchedSpecific).toBe(false);
    expect(ev('Match localuser me\nUser a', 'web1', 'me').matchedSpecific).toBe(false);
  });

  it('applies Include-in-block lines only when the block matches (focus 1)', () => {
    const outerEntries = flatten('Host other');
    const included = flatten('User x', '/home/u/.ssh/inc', 1, [0]);
    const r = evaluate([...outerEntries, ...included], { alias: 'web1', localUser: 'me' });
    expect(r.first.has('user')).toBe(false);
    const r2 = evaluate([...outerEntries, ...included], { alias: 'other', localUser: 'me' });
    expect(firstOf(r2, 'user')).toBe('x');
  });

  it('does not evaluate a nested cond whose outer is false', () => {
    const entries: Entry[] = [
      ...flatten('Host other'),
      ...flatten('Match host web1 exec x\nUser x', '/home/u/.ssh/inc', 1, [0]),
    ];
    const r = evaluate(entries, { alias: 'web1', localUser: 'me' });
    expect(r.first.has('user')).toBe(false);
    expect(r.matchedSpecific).toBe(false);
  });

  it('Match host sees the HostName obtained so far (focus 2)', () => {
    const r = ev('Host web1\nHostName 10.0.0.5\nMatch host 10.0.0.*\nUser ops');
    expect(firstOf(r, 'user')).toBe('ops');
  });

  it('expands %h in the HostName used by Match host', () => {
    const r = ev('Host web1\nHostName %h.lan\nMatch host web1.lan\nUser ops');
    expect(firstOf(r, 'user')).toBe('ops');
  });

  it('does not refuse an unevaluated Match exec, refuses a reached one (focus 3)', () => {
    expect(() => ev('Match host other exec "x"\nUser a')).not.toThrow();
    expect(() => ev('Match host web1 exec "x"\nUser a')).toThrow(/Match exec cannot be evaluated at .*:1/);
  });

  it('applies Match all', () => {
    const r = ev('Match all\nUser x');
    expect(firstOf(r, 'user')).toBe('x');
    expect(r.matchedSpecific).toBe(false);
  });

  it('Match user falls back to the local user, case-sensitively', () => {
    expect(firstOf(ev('Match user root\nPort 1', 'web1', 'root'), 'port')).toBe('1');
    expect(firstOf(ev('Match user root\nPort 1', 'web1', 'Root'), 'port')).toBeUndefined();
  });

  it('refuses Match canonical when evaluated, with the line', () => {
    expect(() => ev('Host *\nUser a\nMatch canonical\nPort 1')).toThrow(/Match canonical cannot be evaluated at .*:3/);
    expect(() => ev('Match final')).toThrow(SshConfigError);
  });

  it('short-circuits exec after a false criterion', () => {
    expect(() => ev('Match localuser x exec y', 'web1', 'other')).not.toThrow();
  });

  it('negates a criterion with !', () => {
    expect(firstOf(ev('Match !host other\nUser x'), 'user')).toBe('x');
    expect(firstOf(ev('Match !host web1\nUser x'), 'user')).toBeUndefined();
  });

  it('rejects malformed Match lines', () => {
    expect(() => ev('Match all host x')).toThrow(/Match all cannot be combined/);
    expect(() => ev('Match host')).toThrow(/Match criterion needs an argument/);
    expect(() => ev('Match bogus x')).toThrow(/Match criterion not supported/);
  });

  it('Host * alone does not set matchedSpecific; a non-star Host pattern or Match host does', () => {
    expect(ev('Host *\nUser a').matchedSpecific).toBe(false);
    expect(ev('Host web?\nUser a').matchedSpecific).toBe(true);
    expect(ev('Host other\nUser a').matchedSpecific).toBe(false);
  });

  it('ignores include entries', () => {
    const entries: Entry[] = [{ type: 'dir', keyword: 'include', args: ['x'], file: FILE, line: 1, outer: [], block: null }];
    expect(evaluate(entries, { alias: 'a', localUser: 'u' }).first.size).toBe(0);
  });

  it('Match host and user start from the config.toml host and user, as with ssh -o', () => {
    const toml = (text: string, o: { hostname?: string; user?: string }) => evaluate(flatten(text), { alias: 'web1', localUser: 'me', ...o });
    expect(firstOf(toml('Match host 10.0.0.*\nUser ops', { hostname: '10.0.0.5' }), 'user')).toBe('ops');
    expect(firstOf(toml('Host web1\nHostName other\nMatch host 10.0.0.5\nPort 7', { hostname: '10.0.0.5' }), 'port')).toBe('7');
    expect(firstOf(toml('Match host web1\nPort 7', { hostname: '10.0.0.5' }), 'port')).toBeUndefined();
    expect(firstOf(toml('Match originalhost web1\nPort 7', { hostname: '10.0.0.5' }), 'port')).toBe('7');
    expect(firstOf(toml('Host web1\nUser cfg\nMatch user tomlu\nPort 7', { user: 'tomlu' }), 'port')).toBe('7');
    expect(firstOf(toml('Host web1\nUser cfg\nMatch user cfg\nPort 7', { user: 'tomlu' }), 'port')).toBeUndefined();
    expect(firstOf(toml('Match user me\nPort 7', { user: 'tomlu' }), 'port')).toBeUndefined();
  });

  it('evaluates Match criteria left to right and stops at the first false one', () => {
    expect(() => ev('Match host other bogus x\nUser a')).not.toThrow();
    expect(() => ev('Match host web1 bogus x\nUser a')).toThrow(/Match criterion not supported at .*:1/);
    expect(() => ev('Match host other host=\nUser a')).not.toThrow();
    expect(() => ev('Match host web1 host=\nUser a')).toThrow(/Match criterion needs an argument/);
    expect(() => ev('Match host other all\nUser a')).not.toThrow();
    expect(() => ev('Match host web1 all\nUser a')).toThrow(/Match all cannot be combined/);
    expect(() => ev('Match host other canonical\nUser a')).not.toThrow();
    expect(() => ev('Match !host web1 canonical=x\nUser a')).not.toThrow();
  });

  it('refuses an unknown criterion when an earlier one is true', () => {
    expect(() => ev('Match originalhost web1 tagged x')).toThrow(/Match criterion not supported/);
  });
});
