import type { AppConfig } from '../types.js';
import type { SshConfigExclusion } from './ssh-config/transfer-exclusions.js';

/** An ssh config file read while loading, with the sha256 of its bytes. */
export interface SshConfigSource {
  path: string;
  sha256: string;
}

/** `; ssh config: <path> sha256 <hex>, …`, or nothing when no ssh config was read. */
export function sshConfigSuffix(sources: readonly SshConfigSource[] | undefined): string {
  if (!sources || sources.length === 0) return '';
  return `; ssh config: ${sources.map((s) => `${s.path} sha256 ${s.sha256}`).join(', ')}`;
}

/** Where the live config came from. */
export type ConfigSource = 'file' | 'unconfigured' | 'flags';

/** A loaded config, with what the reloader needs to know about where it came from. */
export interface LoadedConfig {
  config: AppConfig;
  source: ConfigSource;
  /** The file that was read, or the default path for `unconfigured` and `flags`. */
  path: string;
  /** Of the bytes that were parsed; null when no file was (`unconfigured`, `flags`). */
  sha256: string | null;
  /** The ssh config files that filled `sshConfigHost` profiles, in read order; absent or empty when none. */
  sshConfigSources?: SshConfigSource[];
  /** What the transfer root must not overlap because of those files; absent or empty when none were read. */
  sshConfigExclusions?: SshConfigExclusion[];
  /** When the config was loaded, as an ISO timestamp. */
  loadedAt: string;
}
