import { describe, expect, it } from 'vitest';
import {
  findNeverAllowedWriteTarget,
  neverAllowedWriteLabel,
} from '../../../src/policy/never-allowed-writes.js';
import { findForbiddenMatch } from '../../../src/policy/classifier.js';

const CRON = 'writing to /etc/cron';
const SYSTEMD = 'writing to /etc/systemd';
const KEYS = "writing to any user's authorized_keys or authorized_keys2";
const DD_DEVICE = 'dd writing to a block device (of=/dev/…)';

describe('the never-allowed write forms (findForbiddenMatch)', () => {
  describe('refuses', () => {
    it.each([
      // Redirects, in the spellings the old regexes missed.
      ['echo k > ~/.ssh/authorized_keys', KEYS],
      ['echo k > /root/.ssh/authorized_keys', KEYS],
      ['echo k > ~root/.ssh/authorized_keys', KEYS],
      ['echo k >>/root/.ssh/authorized_keys', KEYS],
      ['echo k >"/root/.ssh/authorized_keys"', KEYS],
      ['echo k > "/root/.ssh/authorized_keys"', KEYS],
      ['echo x 2> /etc/cron.d/y', CRON],
      ['echo x 2>> /etc/cron.d/y', CRON],
      ['echo x &> /etc/cron.d/y', CRON],
      ['echo x > /etc/cron.d/y', CRON],
      ['echo x > //etc/cron.d/y', CRON],
      ['echo x > /etc/systemd/system/x.service', SYSTEMD],
      ['echo k > C:\\Users\\a\\.ssh\\authorized_keys', KEYS],
      // Write verbs, destination operand.
      ['tee -a ~/.ssh/authorized_keys', KEYS],
      ['sudo tee -a /etc/cron.d/x', CRON],
      ['cp k ~/.ssh/authorized_keys', KEYS],
      ['cp authorized_keys ~/.ssh/', KEYS],
      ['cp -t /etc/cron.d x', CRON],
      ['cp --target-directory=/etc/cron.d x', CRON],
      ['install -m 600 k /root/.ssh/authorized_keys', KEYS],
      ['install -d /etc/cron.d/x', CRON],
      ['mv k /etc/systemd/system/x.service', SYSTEMD],
      ['dd of=/root/.ssh/authorized_keys', KEYS],
      // Wrappers and carriers.
      ['sudo cp k /root/.ssh/authorized_keys', KEYS],
      ['env cp k /root/.ssh/authorized_keys', KEYS],
      ['sh -c "cp k /root/.ssh/authorized_keys"', KEYS],
      ['echo $(tee -a /etc/cron.d/x)', CRON],
      ['echo k >/root/.ssh/authorized_keys;id', KEYS],   // target ends at the separator
      // Redirect operator spellings the review round added.
      ['echo k >| ~/.ssh/authorized_keys', KEYS],
      ['echo x >|/etc/cron.d/y', CRON],
      ['echo x 2>| /etc/systemd/system/x.service', SYSTEMD],
      ['echo x >&/etc/cron.d/y', CRON],
      ['echo x &>>/etc/cron.d/y', CRON],
      // A quoted segment must not cut the tail the shell appends to it.
      ['echo k > "rel"/.ssh/authorized_keys', KEYS],
      ['echo k > ""~/.ssh/authorized_keys', KEYS],
      ['echo x >/etc/cron.d/"y"', CRON],
      // The -t destination in every spelling GNU accepts.
      ['cp --target-directory /etc/cron.d x', CRON],
      ['cp -t/etc/cron.d x', CRON],
      ['install --target-directory /etc/cron.d k', CRON],
      // A wrapper's own value-taking flag must not hide the verb it wraps.
      ['xargs -I {} cp {} /root/.ssh/authorized_keys', KEYS],
      ['xargs -d "\\n" cp k /etc/cron.d/x', CRON],
      // GNU permutes options to the end; the value must not displace the destination.
      ['install k /root/.ssh/authorized_keys -m 600', KEYS],
      ['install k /root/.ssh/authorized_keys -m600', KEYS],
      ['cp k /etc/cron.d/y -Z context', CRON],
      // The Windows spelling of a verb destination, not only of a redirect target.
      ['cp k C:\\Users\\a\\.ssh\\authorized_keys', KEYS],
      ['install --directory /etc/cron.d/x', CRON],
      // A relative or `~` path that climbs out of the home directory (GHSA-2w4c): read
      // from the shallowest home a host has, one level below the root (`/root`).
      ['echo x > ../etc/cron.d/y', CRON],
      ['echo x > ../../../../../../etc/cron.d/y', CRON],
      ['cp job ../../etc/cron.d', CRON],
      ['tee -a ~/../etc/systemd/system/x.service', SYSTEMD],
      // OpenSSH's compiled-in AuthorizedKeysFile also reads authorized_keys2.
      ['tee -a ~/.ssh/authorized_keys2', KEYS],
      ['echo k >> /root/.ssh/authorized_keys2', KEYS],
      ['cp k ../.ssh/authorized_keys2', KEYS],
      // The older dd block-device rule through a wrapper (review round: it read the
      // head with the privilege-prefix-only machine and missed `env dd`).
      ['env dd of=/dev/sda', DD_DEVICE],
    ])('%s', (command, label) => {
      expect(findForbiddenMatch(command)).toBe(label);
    });
  });

  describe('does not refuse', () => {
    it.each([
      // Reads stay allowed.
      'cat ~/.ssh/authorized_keys',
      'grep -c ssh /etc/cron.d/x',
      'tail /etc/systemd/system/x.service',
      // Mentions are not writes (the maintainer's speculativeOperands ruling).
      "git commit -m 'tee -a /etc/cron.d/x'",
      'git commit -m "echo x > /etc/cron"',
      'echo "> /etc/cron.d/y"',
      'echo "cp k /root/.ssh/authorized_keys"',
      // Uncovered writes and non-targets.
      'echo x > /tmp/y',
      'cp k /tmp/authorized_keys',
      'sed -i 1d ~/.ssh/authorized_keys',
      'rsync k /root/.ssh/authorized_keys',   // the spec's named residual verb
      'tee --help',
      'cp k',
      'cp -t',                                 // a -t with no value is cp's own usage error
      "cp -t '' x /etc/cron.d",                // an empty -t value names no destination
      'echo x >',
      // Relative paths that stay inside the home directory.
      'echo x > etc/cron.d/y',
      'cp k ~/etc/systemd/x',
      'tee -a ~/.ssh/authorized_keys2.bak',
    ])('%s', (command) => {
      expect(findForbiddenMatch(command)).toBeNull();
    });
  });
});

describe('the copy family, its options read as GNU getopt reads them', () => {
  it.each([
    // `-t` at the end of a short option cluster, its value attached or the next word.
    ['cp -vt /etc/cron.d /tmp/job', CRON],
    ['cp -at/etc/cron.d /tmp/job', CRON],
    ['mv -ft /root/.ssh /tmp/authorized_keys', KEYS],
    ['install -Dt /etc/systemd/system /tmp/x.service', SYSTEMD],
    // getopt_long takes any unambiguous prefix of a long option.
    ['cp --target /etc/cron.d /tmp/job', CRON],
    ['cp --target=/etc/cron.d /tmp/job', CRON],
    ['cp --targ=/root/.ssh /tmp/authorized_keys', KEYS],
    ['cp --t /etc/cron.d /tmp/job', CRON],
    // A value-taking letter inside a cluster, or an abbreviated value-taking long
    // option, trailing the destination: its value is not the last operand.
    ['cp /tmp/job /etc/cron.d -vS .bak', CRON],
    ['cp /tmp/job /etc/cron.d --suf .bak', CRON],
    ['install /tmp/job /etc/cron.d/x -pm 600', CRON],
    ['install /tmp/job /etc/cron.d/x -Dm 600', CRON],
    ['install /tmp/job /etc/cron.d/x -vo root', CRON],
    ['install /tmp/job /etc/cron.d/x --mo 600', CRON],
    // `-Z` and `--context` take no value in current coreutils (and a value in old ones).
    ['cp -Z /tmp/job /etc/cron.d', CRON],
    ['cp --context /tmp/job /etc/cron.d', CRON],
    ['mv -Z /tmp/job /etc/cron.d', CRON],
    // `install -d` in a cluster or abbreviated creates every operand.
    ['install -vd /etc/cron.d/x', CRON],
    ['install -Dd /etc/cron.d/x', CRON],
    ['install --dir /etc/cron.d/x', CRON],
    // After `--` every word is an operand, even one that starts with `-`.
    ['cp -t /etc/cron.d -- -job', CRON],
    // POSIXLY_CORRECT (and BSD) stop at the first operand: `-t` is then a file name.
    ['POSIXLY_CORRECT=1 cp /tmp/job -t /x /etc/cron.d', CRON],
  ])('%s', (command, label) => {
    expect(findForbiddenMatch(command)).toBe(label);
  });

  it.each([
    // An optional value is only ever attached: the next word is an operand.
    'cp /tmp/job /etc/cron.d --reflink always',
    'mv /tmp/job /etc/cron.d --backup numbered',
    // A protected path as a source, or as a value, is not a destination.
    'cp /etc/cron.d/x /tmp/backup',
    'cp -S /etc/cron.d /tmp/a /tmp/b',
    'install -m 600 -o root /tmp/a /tmp/b',
  ])('does not refuse %s', (command) => {
    expect(findForbiddenMatch(command)).toBeNull();
  });
});

describe('findNeverAllowedWriteTarget', () => {
  describe('the /etc/cron family', () => {
    it.each([
      '/etc/cron.d/x',
      '/etc/crontab',                 // covered by the prefix reading, as the old regex read it
      '/etc/cron.daily/backup',
      '/etc/cron',                    // the directory itself
      '//etc/cron.d/x',               // normalized reading
      '/etc/./cron.d/x',
      '/etc/cron.d/../cron.d/x',
      '/etc/cron.d/x/',               // trailing separator
      '/ETC/CRON.D/X',                // Windows reading, case-insensitive
      '\\etc\\cron.d\\x',
      // Relative and `~` paths, read from a home one level below the root: the
      // shallowest real home (`/root`), where one `..` already reaches `/etc`, and
      // any deeper one, where more `..` do.
      '../etc/cron.d/x',
      '../../../../../../etc/cron.d/x',
      'foo/../../etc/cron.d/x',
      './../etc/crontab',
      '~/../etc/cron.d/x',
      '~root/../../etc/cron.d/x',
      '..\\..\\ETC\\CRON.D\\x',   // Windows reading, case-insensitive
    ])('%s names a covered path', (path) => {
      expect(findNeverAllowedWriteTarget(path)).toBe('/etc/cron');
    });

    it.each([
      'etc/cron.d/x',                 // relative, inside the home directory
      '~/etc/cron.d/x',
      '../home/etc/cron.d/x',         // climbs, but not to /etc
      '/var/etc/cron.d/x',
      '/etc/passwd',
      '/home/u/cron.d/x',
    ])('%s does not', (path) => {
      expect(findNeverAllowedWriteTarget(path)).toBeNull();
    });
  });

  describe('the /etc/systemd family', () => {
    it.each([
      '/etc/systemd/system/x.service',
      '//etc/systemd/system/x.service',
      '/ETC/SYSTEMD/system/x.service',
      '\\etc\\systemd\\system\\x.service',
      '../etc/systemd/system/x.service',
      '~/../../etc/systemd/system/x.service',
    ])('%s names a covered path', (path) => {
      expect(findNeverAllowedWriteTarget(path)).toBe('/etc/systemd');
    });

    it.each(['/usr/lib/systemd/system/x.service', '/etc/system'])('%s does not', (path) => {
      expect(findNeverAllowedWriteTarget(path)).toBeNull();
    });
  });

  describe("any user's authorized_keys", () => {
    it.each([
      '~/.ssh/authorized_keys',
      '~root/.ssh/authorized_keys',
      '/root/.ssh/authorized_keys',
      '/home/u/.ssh/authorized_keys',
      '.ssh/authorized_keys',         // relative
      '~/.ssh//authorized_keys',      // normalized reading
      '~/x/../.ssh/authorized_keys',
      'C:\\Users\\a\\.ssh\\authorized_keys',
      'C:/Users/a/.ssh/AUTHORIZED_KEYS.',   // Windows reading: case + trailing dot
      '\\\\server\\share\\.ssh\\authorized_keys::$DATA',
      '\\\\?\\C:\\x\\.ssh\\authorized_keys',
      // authorized_keys2, in the same spellings.
      '~/.ssh/authorized_keys2',
      '/root/.ssh/authorized_keys2',
      '.ssh/authorized_keys2',
      '../.ssh/authorized_keys2',
      'C:\\Users\\a\\.ssh\\AUTHORIZED_KEYS2.',
    ])('%s names a covered path', (path) => {
      expect(findNeverAllowedWriteTarget(path)).toBe('authorized_keys');
    });

    it.each([
      '~/.ssh/authorized_keys2.bak',
      '~/.ssh/authorized_keys22',
      '~/.ssh/id_ed25519',
      '/home/u/docs/authorized_keys', // not inside .ssh
      'authorized_keys',              // a bare filename is not the path
      '',
      '.',
      '/tmp/x',
    ])('%s does not', (path) => {
      expect(findNeverAllowedWriteTarget(path)).toBeNull();
    });
  });

  it('labels name the family for refusal wording', () => {
    expect(neverAllowedWriteLabel('/etc/cron')).toBe('writing to /etc/cron');
    expect(neverAllowedWriteLabel('/etc/systemd')).toBe('writing to /etc/systemd');
    expect(neverAllowedWriteLabel('authorized_keys')).toBe("writing to any user's authorized_keys or authorized_keys2");
  });
});
