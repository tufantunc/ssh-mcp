import { describe, it, expect } from 'vitest';
import { parseSshConfig, SshConfigError } from '../../../../src/config/ssh-config/parse.js';
import { OperatorError } from '../../../../src/errors.js';

const FILE = '/home/u/.ssh/config';

describe('parseSshConfig', () => {
  it('splits a Host line into keyword and arguments', () => {
    expect(parseSshConfig('Host web1 web2', FILE)).toEqual([
      { keyword: 'host', args: ['web1', 'web2'], file: FILE, line: 1 },
    ]);
  });

  it('accepts keyword=value with leading whitespace', () => {
    expect(parseSshConfig('  HostName=10.0.0.5', FILE)).toEqual([
      { keyword: 'hostname', args: ['10.0.0.5'], file: FILE, line: 1 },
    ]);
  });

  it('accepts keyword = value with spaces around the equals sign', () => {
    expect(parseSshConfig('User = deploy', FILE)).toEqual([
      { keyword: 'user', args: ['deploy'], file: FILE, line: 1 },
    ]);
  });

  it('keeps a quoted argument with spaces as one unquoted argument', () => {
    expect(parseSshConfig('IdentityFile "~/my keys/id"', FILE)).toEqual([
      { keyword: 'identityfile', args: ['~/my keys/id'], file: FILE, line: 1 },
    ]);
  });

  it('produces no lines for comments and blank lines', () => {
    expect(parseSshConfig('# comment\n\n   \n# another', FILE)).toEqual([]);
  });

  it('ends the line at a token that starts with #', () => {
    expect(parseSshConfig('Port 22 # trailing', FILE)).toEqual([
      { keyword: 'port', args: ['22'], file: FILE, line: 1 },
    ]);
  });

  it('throws SshConfigError for an unterminated quote, naming the line', () => {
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

  it('returns a keyword with no arguments when no value follows', () => {
    expect(parseSshConfig('ProxyJump', FILE)).toEqual([
      { keyword: 'proxyjump', args: [], file: FILE, line: 1 },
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
});
