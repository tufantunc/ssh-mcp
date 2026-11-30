/** A path the transfer root must not overlap, with the reason to report; `ForbiddenDir` in tools/local-path.ts. */
export interface SshConfigExclusion { path: string; reason: string }

/**
 * What the transfer root must stay clear of once an ssh config was read: each file read
 * (a download over one would redirect a profile at the next reload) and each
 * `sshConfigIncludeRoots` directory, where a new file can be pulled in by an `Include`.
 * Transfers write only inside the root, so a file entry overlaps exactly when the root
 * contains it; the other place an `Include` can reach, `~/.ssh`, is excluded already.
 * Empty when nothing was read: an include root nobody reads from has no authority.
 */
export function sshConfigTransferExclusions(
  sources: readonly { path: string }[],
  includeRoots: readonly string[],
): SshConfigExclusion[] {
  if (sources.length === 0) return [];
  return [
    ...sources.map((s) => ({ path: s.path, reason: 'an ssh config file' })),
    ...includeRoots.map((r) => ({ path: r, reason: 'an sshConfigIncludeRoots directory' })),
  ];
}
