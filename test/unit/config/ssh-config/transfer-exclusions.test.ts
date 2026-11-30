import { describe, it, expect } from 'vitest';
import { sshConfigTransferExclusions } from '../../../../src/config/ssh-config/transfer-exclusions.js';

describe('sshConfigTransferExclusions', () => {
  it('is empty when no ssh config was read, whatever the include roots', () => {
    expect(sshConfigTransferExclusions([], [])).toEqual([]);
    expect(sshConfigTransferExclusions([], ['/r/orb'])).toEqual([]);
  });

  it('lists every file read and every include root, each with its reason', () => {
    const sources = [{ path: '/h/.ssh/config', sha256: 'a' }, { path: '/r/orb/config', sha256: 'b' }];
    expect(sshConfigTransferExclusions(sources, ['/r/orb', '/r/colima'])).toEqual([
      { path: '/h/.ssh/config', reason: 'an ssh config file' },
      { path: '/r/orb/config', reason: 'an ssh config file' },
      { path: '/r/orb', reason: 'an sshConfigIncludeRoots directory' },
      { path: '/r/colima', reason: 'an sshConfigIncludeRoots directory' },
    ]);
  });
});
