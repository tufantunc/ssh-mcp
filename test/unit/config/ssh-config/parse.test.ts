import { describe, it, expect } from 'vitest';
import { parseSshConfig, SshConfigError } from '../../../../src/config/ssh-config/parse.js';
import { OperatorError } from '../../../../src/errors.js';

const FILE = '/home/u/.ssh/config';

function argsOf(text: string): string[] {
  const lines = parseSshConfig(text, FILE);
  expect(lines).toHaveLength(1);
  return lines[0]!.args;
}

describe('parseSshConfig', () => {
  it('splits a Host line into keyword and arguments', () => {
    expect(parseSshConfig('Host web1 web2', FILE)).toEqual([
      { keyword: 'host', args: ['web1', 'web2'], rest: 'web1 web2', file: FILE, line: 1 },
    ]);
  });

  it('accepts keyword=value with leading whitespace', () => {
    expect(parseSshConfig('  HostName=10.0.0.5', FILE)).toEqual([
      { keyword: 'hostname', args: ['10.0.0.5'], rest: '10.0.0.5', file: FILE, line: 1 },
    ]);
  });

  it('accepts keyword = value with spaces around the equals sign', () => {
    expect(parseSshConfig('User = deploy', FILE)).toEqual([
      { keyword: 'user', args: ['deploy'], rest: 'deploy', file: FILE, line: 1 },
    ]);
  });

  it('keeps a quoted argument with spaces as one unquoted argument', () => {
    expect(parseSshConfig('IdentityFile "~/my keys/id"', FILE)).toEqual([
      { keyword: 'identityfile', args: ['~/my keys/id'], rest: '"~/my keys/id"', file: FILE, line: 1 },
    ]);
  });

  it('produces no lines for comments and blank lines', () => {
    expect(parseSshConfig('# comment\n\n   \n# another', FILE)).toEqual([]);
  });

  it('ends the line at a token that starts with #', () => {
    expect(parseSshConfig('Port 22 # trailing', FILE)).toEqual([
      { keyword: 'port', args: ['22'], rest: '22 # trailing', file: FILE, line: 1 },
    ]);
  });

  it('throws SshConfigError for an unterminated double quote, naming the line', () => {
    let caught: unknown;
    try {
      parseSshConfig('Host "a b', FILE);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(SshConfigError);
    expect(caught).toBeInstanceOf(OperatorError);
    expect((caught as Error).message).toMatch(/unterminated quote/);
    expect((caught as Error).message).toMatch(/:1/);
  });

  it('does not put the quoted text in the unterminated-quote message', () => {
    expect(() => parseSshConfig('Host "secret value', FILE)).toThrow(SshConfigError);
    let message = '';
    try {
      parseSshConfig('Host "secret value', FILE);
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).not.toContain('secret');
    expect(message).not.toContain('value');
  });

  it('throws SshConfigError for an unterminated single quote', () => {
    expect(() => parseSshConfig("IdentityFile '~/a b", FILE)).toThrow(/unterminated quote.*:1/);
  });

  it('throws SshConfigError for a line whose keyword is empty', () => {
    expect(() => parseSshConfig('=foo', FILE)).toThrow(SshConfigError);
    expect(() => parseSshConfig('=foo', FILE)).toThrow(/unreadable line/);
    expect(() => parseSshConfig('=foo', FILE)).toThrow(/:1/);
  });

  it('returns a keyword with no arguments when no value follows', () => {
    expect(parseSshConfig('ProxyJump', FILE)).toEqual([
      { keyword: 'proxyjump', args: [], rest: '', file: FILE, line: 1 },
    ]);
  });

  it('gives the same result for CRLF line endings as for LF', () => {
    const lf = 'Host web1\nUser deploy\n';
    const crlf = 'Host web1\r\nUser deploy\r\n';
    expect(parseSshConfig(crlf, FILE)).toEqual(parseSshConfig(lf, FILE));
  });

  it('reports the 1-based line number of each line', () => {
    const lines = parseSshConfig('# header\nHost web1\nUser deploy', FILE);
    expect(lines.map((l) => [l.keyword, l.line])).toEqual([
      ['host', 2],
      ['user', 3],
    ]);
  });

  // OpenSSH argv_split rules for the arguments.
  it('unescapes a backslash-escaped space outside quotes', () => {
    expect(argsOf('IdentityFile ~/my\\ keys/id')).toEqual(['~/my keys/id']);
  });

  it('unescapes a double backslash to one backslash', () => {
    expect(argsOf('IdentityFile a\\\\b')).toEqual(['a\\b']);
  });

  it('unescapes a backslash-quote to a literal quote', () => {
    expect(argsOf('IdentityFile a\\"b')).toEqual(['a"b']);
  });

  it('quotes with single quotes the same way as double quotes', () => {
    expect(argsOf("IdentityFile '~/a b'")).toEqual(['~/a b']);
  });

  it('joins adjacent quoted and unquoted text into one token', () => {
    expect(argsOf('User "a"b')).toEqual(['ab']);
    expect(argsOf('User a"b c"d')).toEqual(['ab cd']);
  });

  it('ends the line at a # only when it starts a token outside quotes', () => {
    expect(argsOf('Port 22#x')).toEqual(['22#x']);
    expect(argsOf('User "a#b" #c')).toEqual(['a#b']);
  });

  it('splits only on space and tab, not on other Unicode whitespace', () => {
    expect(argsOf('Host web1\u00a0web2')).toEqual(['web1\u00a0web2']);
    expect(argsOf('Host web1\tweb2')).toEqual(['web1', 'web2']);
  });

  it('unescapes a backslash and a quote inside double quotes only', () => {
    expect(argsOf('IdentityFile "a\\\\b\\"c\\d"')).toEqual(['a\\b"c\\d']);
  });

  // Unrecognised backslashes are kept, as OpenSSH's argv_split keeps them.
  it('keeps a backslash before an unrecognised character outside quotes', () => {
    expect(argsOf(String.raw`IdentityFile C:\Users\me`)).toEqual(['C:\\Users\\me']);
  });

  it('unescapes a backslash-single-quote inside double quotes', () => {
    expect(argsOf(String.raw`IdentityFile "a\'b"`)).toEqual(["a'b"]);
  });

  it('unescapes a backslash-double-quote inside single quotes', () => {
    expect(argsOf(String.raw`IdentityFile 'a\"b'`)).toEqual(['a"b']);
  });

  it('keeps a backslash-space inside double quotes', () => {
    expect(argsOf(String.raw`IdentityFile "a\ b"`)).toEqual(['a\\ b']);
  });

  it('keeps a trailing backslash at the end of the line', () => {
    expect(argsOf('User a\\')).toEqual(['a\\']);
  });

  it('keeps an empty quoted string as an empty argument', () => {
    expect(argsOf('User ""')).toEqual(['']);
    expect(argsOf('User "" x')).toEqual(['', 'x']);
  });
});

// The keyword is lexed as OpenSSH's strdelim does; each case was checked with `ssh -G`.
describe('parseSshConfig: the keyword', () => {
  const refused = (text: string, reason: RegExp, ...absent: string[]) => {
    let caught: unknown;
    try { parseSshConfig(text, FILE); } catch (e) { caught = e; }
    expect(caught, text).toBeInstanceOf(SshConfigError);
    expect((caught as Error).message, text).toMatch(reason);
    expect((caught as Error).message, text).toMatch(/:1$/);
    for (const a of absent) expect((caught as Error).message, text).not.toContain(a);
  };

  it('unquotes a keyword wrapped in one pair of double quotes', () => {
    expect(parseSshConfig('"Host" other', FILE)).toEqual([{ keyword: 'host', args: ['other'], rest: 'other', file: FILE, line: 1 }]);
    expect(parseSshConfig('"ProxyJump"\tjump', FILE)).toEqual([{ keyword: 'proxyjump', args: ['jump'], rest: 'jump', file: FILE, line: 1 }]);
    expect(parseSshConfig('  "HostName"', FILE)).toEqual([{ keyword: 'hostname', args: [], rest: '', file: FILE, line: 1 }]);
  });

  it('refuses an unterminated quote in the keyword without quoting the line', () => {
    refused('"Host other', /unterminated quote/, 'other', 'Host');
  });

  it('refuses any other quote, a backslash or an empty quoted keyword', () => {
    // OpenSSH reads the first as Host, the second as Host with patterns `name` and `x`,
    // the third as HostName with the value `=evil`, and the fourth as `HostName evil`.
    refused('Ho"st" evil', /unreadable keyword/, 'evil');
    refused('"Host"name evil', /unreadable keyword/, 'evil');
    refused('"HostName"=evil', /unreadable keyword/, 'evil');
    refused('"" HostName evil', /unreadable line/, 'evil');
    refused('Ho\\st evil', /unreadable keyword/, 'evil');
    refused('"Ho\\st" evil', /unreadable keyword/, 'evil');
  });

  it('refuses a keyword that is not plain letters and digits, as OpenSSH fails on it', () => {
    refused('HostName\u00a0evil', /unreadable keyword/, 'evil');
    refused('\u00a0Host web1', /unreadable keyword/, 'web1');
    refused('\ufeffHost web1', /unreadable keyword/, 'web1');
  });

  it('separates the keyword with spaces, tabs and one = only', () => {
    const one = (t: string) => { const l = parseSshConfig(t, FILE); expect(l, t).toHaveLength(1); return [l[0]!.keyword, ...l[0]!.args]; };
    expect(one('Host\tweb1')).toEqual(['host', 'web1']);
    expect(one('Host=web1')).toEqual(['host', 'web1']);
    expect(one('\tHostName  =  a')).toEqual(['hostname', 'a']);
    expect(one('HostName==a')).toEqual(['hostname', '=a']);
    expect(one('Host = = web1')).toEqual(['host', '=', 'web1']);
    expect(one('Port 22\f')).toEqual(['port', '22']);
  });
});
