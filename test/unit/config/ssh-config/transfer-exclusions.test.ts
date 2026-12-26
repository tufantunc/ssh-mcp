import { describe, it, expect } from 'vitest';
import { sshConfigTransferExclusions } from '../../../../src/config/ssh-config/transfer-exclusions.js';

describe('sshConfigTransferExclusions', () => {
  it('is empty when nothing was read or configured', () => {
    expect(sshConfigTransferExclusions({ sources: [], includeRoots: [] })).toEqual([]);
  });

  it('lists every file read and every include root, each with its reason', () => {
    const sources = [{ path: '/h/.ssh/config', sha256: 'a' }, { path: '/r/orb/config', sha256: 'b' }];
    expect(sshConfigTransferExclusions({ sources, includeRoots: ['/r/orb', '/r/colima'] })).toEqual([
      { path: '/h/.ssh/config', reason: 'an ssh config file' },
      { path: '/r/orb/config', reason: 'an ssh config file' },
      { path: '/r/orb', reason: 'an sshConfigIncludeRoots directory' },
      { path: '/r/colima', reason: 'an sshConfigIncludeRoots directory' },
    ]);
  });

  // A file planted where config.toml points would be read once a profile sets sshConfigHost.
  it('lists the configured file and roots even when nothing was read yet', () => {
    expect(sshConfigTransferExclusions({ sources: [], includeRoots: ['/r/orb'], configuredPath: '/w/ssh_config' })).toEqual([
      { path: '/w/ssh_config', reason: 'an ssh config file' },
      { path: '/r/orb', reason: 'an sshConfigIncludeRoots directory' },
    ]);
  });

  it('does not repeat a configured file that was also read at that path', () => {
    const sources = [{ path: '/w/ssh_config', sha256: 'a' }];
    expect(sshConfigTransferExclusions({ sources, includeRoots: [], configuredPath: '/w/ssh_config' })).toEqual([
      { path: '/w/ssh_config', reason: 'an ssh config file' },
    ]);
  });
});
