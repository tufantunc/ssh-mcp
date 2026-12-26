/** A path the transfer root must not overlap, with the reason to report; `ForbiddenDir` in tools/local-path.ts. */
export interface SshConfigExclusion { path: string; reason: string }

/**
 * What the transfer root must stay clear of because of the ssh config: each file read (a
 * download over one would redirect a profile at the next reload), the file
 * `[defaults] sshConfigPath` names even before anything reads it (one planted there would be
 * read once a profile sets sshConfigHost), and each `sshConfigIncludeRoots` directory,
 * where a new file can be pulled in by an `Include`. Transfers write only inside the root,
 * so a file entry overlaps exactly when the root contains it; the other place an `Include`
 * can reach, `~/.ssh`, is excluded already, and so is the default `~/.ssh/config`.
 */
export function sshConfigTransferExclusions(ssh: {
  sources: readonly { path: string }[];
  includeRoots: readonly string[];
  configuredPath?: string;
}): SshConfigExclusion[] {
  const files = ssh.sources.map((s) => s.path);
  if (ssh.configuredPath !== undefined && !files.includes(ssh.configuredPath)) files.unshift(ssh.configuredPath);
  return [
    ...files.map((path) => ({ path, reason: 'an ssh config file' })),
    ...ssh.includeRoots.map((r) => ({ path: r, reason: 'an sshConfigIncludeRoots directory' })),
  ];
}
