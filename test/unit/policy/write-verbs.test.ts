import { describe, expect, it } from 'vitest';
import { writeTargetsOf, writeVerbsOf } from '../../../src/policy/write-verbs.js';

/** The paths `verb` may write with the space-separated words of `line`. */
const paths = (verb: string, line: string) => writeTargetsOf(verb, line.split(' ')).map(({ path }) => path);
/** The names joined with the first of them. */
const bases = (verb: string, line: string) => writeTargetsOf(verb, line.split(' '))[0]?.bases;

describe('writeVerbsOf', () => {
  it('knows the verbs by name, and one a glob can match', () => {
    expect(writeVerbsOf('cp')).toEqual(['cp']);
    expect(writeVerbsOf('c[p]')).toEqual(['cp']);
    expect(writeVerbsOf('?p')).toEqual(['cp']);
    expect(writeVerbsOf('[cm]?')).toEqual(['dd', 'cp', 'mv']);   // a bracket is any character
    expect(writeVerbsOf('rsync')).toEqual([]);
    expect(writeVerbsOf('constructor')).toEqual([]);
  });

  it('reads every verb a word of wildcards alone can match', () => {
    expect(writeVerbsOf('*')).toEqual(['tee', 'dd', 'cp', 'mv', 'install']);
    expect(writeVerbsOf('??')).toEqual(['dd', 'cp', 'mv']);
    expect(writeVerbsOf('????')).toEqual([]);
  });
});

describe('the last operand of cp, mv and install', () => {
  it('is the last word, and only it, when nothing after it is uncertain', () => {
    expect(paths('cp', 'a b')).toEqual(['b']);
    expect(paths('cp', '-a a b c')).toEqual(['c']);
    expect(paths('install', '-m 600 a b')).toEqual(['b']);
    expect(paths('tee', '-a b')).toContain('b');
    expect(paths('dd', 'if=a of=b')).toEqual(['b']);
  });

  it('is looked for past options and what may be their values', () => {
    expect(paths('cp', 'a b -v')).toContain('b');
    expect(paths('install', 'a b -pm 600')).toContain('b');
    expect(paths('cp', 'a b --suf .bak')).toContain('b');
    expect(paths('cp', 'a b --unheard-of c')).toContain('b');
    expect(paths('cp', 'a b -S .bak')).toEqual(['.bak', '-S', 'b']);
  });

  it('is not looked for past a word that is no option\'s value', () => {
    expect(paths('cp', 'a b --reflink c')).toEqual(['c']);
    expect(paths('cp', 'a b --backup=numbered c')).toEqual(['c']);
    expect(paths('cp', 'a b -v c')).toEqual(['c']);
    expect(paths('install', 'a b -m600 c')).toEqual(['c']);
  });

  it('is never the first operand, unless that is a glob', () => {
    expect(paths('cp', 'a')).toEqual([]);
    expect(paths('cp', '-v a')).toEqual([]);
    expect(paths('install', '-m 600 a')).toEqual([]);
    expect(paths('cp', 'a /x*')).toEqual(['/x*']);
    expect(paths('cp', 'a*')).toEqual(['a*']);
    expect(paths('cp', 'a* /x*')).toEqual(['/x*', 'a*']);
  });

  it('may be the first word after an option that takes a value on one system only', () => {
    expect(paths('cp', '-S a b')).toEqual(['b']);
    expect(paths('install', '-S a b')).toEqual(['b']);
    expect(paths('install', '-fschg a b')).toEqual(['b']);
    // GNU reads `-t` as the suffix here, and `a b` as the operands.
    expect(paths('cp', '-S -t a b')).toContain('b');
  });

  it('is looked for past a glob nullglob may drop, and past an option value it stood for', () => {
    expect(paths('cp', 'a b /x*')).toContain('b');
    expect(paths('cp', 'a b -S * c')).toContain('b');
  });

  it('may start with a dash after --', () => {
    expect(paths('cp', '-- a -b')).toContain('-b');
    expect(paths('cp', '-- -a b')).toEqual(['b']);
  });
});

describe('-t and --target-directory', () => {
  it('decide the destination when nothing before them is uncertain', () => {
    for (const line of ['-t /d a', '-t/d a', '-vt /d a', '-at/d a', '--target-directory=/d a', '--targ /d a', '--t=/d a']) {
      expect(paths('cp', line), line).toEqual(['/d']);
    }
    expect(paths('install', '-m 600 -o root -t /d a')).toEqual(['/d']);
    expect(paths('cp', '--suffix .b -t /d a')).toEqual(['/d']);
  });

  it('are one reading among others behind an operand or an uncertain option', () => {
    expect(paths('cp', 'a -t /d b')).toEqual(expect.arrayContaining(['/d', 'b']));
    expect(paths('cp', '-S -t /d b')).toEqual(expect.arrayContaining(['/d', 'b']));
    expect(paths('cp', '-St /d b')).toEqual(expect.arrayContaining(['/d', 'b']));
  });

  it('decide nothing when a glob may be another option', () => {
    expect(paths('cp', '-t* a b')).toContain('b');
    expect(paths('cp', '-[t] /d b')).toContain('b');
    expect(paths('cp', '-t/etc/cron.? a b')).toEqual(expect.arrayContaining(['/etc/cron.?', 'b']));
  });

  it('decide the destination behind an option whose value every system reads', () => {
    for (const option of ['-f', '-g', '-h', '-l', '-m', '-N', '-o']) {
      expect(paths('install', `${option} v -t /d a b`), option).toEqual(['/d']);
    }
  });

  it('are one reading among others behind `install -M`, a flag to older BSDs', () => {
    expect(paths('install', '-M v -t /d a b')).toEqual(expect.arrayContaining(['/d', 'b']));
    expect(paths('install', '-M a b')).toEqual(['b']);
  });

  it('take no source for a directory when several may be one', () => {
    expect(paths('cp', '-?t *x -?t /d b c')).toEqual(['c', '*x', '-?t', '/d']);
    expect(paths('cp', '-?t /d -?t /e b c')).toEqual(['c', '/d', '/e']);
  });

  it('leave the operands before them sources', () => {
    expect(new Set(paths('cp', 'a /etc/crontab -t /d'))).toEqual(new Set(['/d']));
  });

  it('name nothing without a directory', () => {
    expect(paths('cp', '-t')).toEqual([]);
    expect(writeTargetsOf('cp', ['-t', '', 'a', 'b'])).toEqual([]);
  });

  it('take the word after a glob that may vanish', () => {
    expect(paths('cp', '-t * /d a')).toEqual(['*', '/d']);
    // The word after the glob is a `-t` with a directory of its own.
    expect(paths('cp', '-t x* -t /d a')).toEqual(expect.arrayContaining(['x*', '/d']));
    expect(paths('cp', '-?t -t /d a')).toEqual(expect.arrayContaining(['-t', '/d']));
  });
});

describe('install -d', () => {
  it('writes every operand, in a cluster and abbreviated', () => {
    for (const line of ['-dt /x /y', '-d /x /y', '-vd /x /y', '-Dd /x /y', '--dir /x /y', '--d /x /y']) {
      expect(paths('install', line), line).toEqual(expect.arrayContaining(['/x', '/y']));
    }
  });

  it('is not read out of an attached value, nor for the other verbs', () => {
    expect(paths('install', '-odaemon /x /y')).toEqual(['/y']);
    expect(paths('cp', '-d /x /y')).toEqual(['/y']);
  });
});

describe('the names copied into a destination', () => {
  it('are those that can make it a protected path', () => {
    expect(bases('cp', '/a/authorized_keys /b/cron.d notes /d')).toEqual(['authorized_keys', 'cron.d']);
    expect(bases('cp', '*.x /d')).toEqual(['*.x']);
    expect(bases('cp', '-t /d /a/authorized_keys')).toEqual(['authorized_keys']);
  });

  it('are read without the separators after them', () => {
    expect(bases('cp', '-r /tmp/cron.d/ /etc')).toEqual(['cron.d']);
    expect(bases('cp', '-r /tmp/cron.d// /etc')).toEqual(['cron.d']);
    expect(bases('cp', '-r /tmp/r/*/ /etc')).toEqual(['*']);
    expect(bases('cp', 'C:\\x\\cron.d\\ /etc')).toEqual(['cron.d']);
    expect(bases('cp', 'cron.d /// /etc')).toEqual(['cron.d']);
  });

  it('are the whole path with --parents', () => {
    expect(bases('cp', '--parents etc/cron.d/x /')).toContain('etc/cron.d/x');
    expect(bases('cp', '--par etc/cron.d/x /')).toContain('etc/cron.d/x');
    expect(bases('cp', '-p etc/cron.d/x /')).toEqual([]);
    expect(bases('cp', '--path etc/cron.d/x /')).toContain('etc/cron.d/x');
  });

  it('include an operand that starts with a dash', () => {
    expect(bases('cp', '-- -d/authorized_keys /root/.ssh')).toContain('authorized_keys');
  });
});
