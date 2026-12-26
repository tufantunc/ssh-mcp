// ─── Config Types ───────────────────────────────────────────────────────────

export type AuthMethod = 'agent' | 'key' | 'password' | 'keychain';
export type ApprovalMode = 'auto' | 'ask-destructive' | 'ask-all' | 'deny' | 'client-tool';

/** See Profile.keyboardInteractive. */
export type KeyboardInteractiveMode = 'off' | 'empty' | 'password';
/** Which end of a command's output survives the `maxOutputBytes` cap. */
export type OutputTruncation = 'head' | 'tail';

export interface Profile {
  name: string;
  /** Single-line note shown to clients during profile discovery. */
  description?: string;
  host: string;
  port: number;
  user: string;
  auth: AuthMethod;
  keyRef?: string;
  keychainEntry?: string;
  /** Host alias to look up in the ssh config; fills what the profile leaves unset. */
  sshConfigHost?: string;
  /** OS keychain service/account for sudo, independent of SSH authentication. */
  sudoKeychainEntry?: string;
  via?: string;
  /** Explicit policy tier (prod | staging | dev | custom). */
  group?: string;
  workdir?: string;
  trustedHostKey?: string;
  tty: boolean;
  timeout: number;
  maxChars: number;
  maxOutputBytes: number;
  /** Keep the first (`head`) or last (`tail`) `maxOutputBytes` of a command's output. */
  outputTruncation: OutputTruncation;
  role: string;
  readOnly: boolean;
  approvalPolicy: ApprovalMode;
  cert: boolean;
  /**
   * Whether to offer the `keyboard-interactive` method, and what to answer. The config schema
   * fills in `off`; unset (a profile built outside it) means the same.
   *
   * - `off`: never offered. ssh2 only tries the method when asked, and a profile that does not
   *   need it should not send an extra attempt to a server that counts failed logins.
   * - `empty`: offered, every prompt answered with `''`. For a server that accepts the password
   *   with partial success and then runs one more round with no prompts (Dell iDRAC7/8). A real
   *   question gets `''`, so the login fails at once instead of waiting for a person.
   * - `password`: as `empty`, except that a round of exactly one hidden prompt that asks for a
   *   password is answered with the profile's password. For a server that takes passwords only
   *   through keyboard-interactive, such as VMware ESXi with `PasswordAuthentication no`.
   *   Anything else (a one-time code, several prompts, a prompt that echoes) still gets `''`, so
   *   the password never reaches a question it was not meant for.
   *
   * In `empty` and `password`, the password goes out at most once per login, by the `password`
   * method when the server lists it or else by that one prompt; a wrong one is not sent again
   * within the login. See keyboardInteractiveLogin.
   */
  keyboardInteractive?: KeyboardInteractiveMode;
  /**
   * Ceiling, in milliseconds, on connecting and logging in: 1000 to 600000, 20000 when the
   * profile sets none (DEFAULT_CONNECT_TIMEOUT_MS). Raise it for a host with a slow login: an
   * iDRAC7 took 10 to 40 s to accept one.
   */
  connectTimeoutMs?: number;
  /**
   * Send `AI_AGENT=ssh-mcp` to this host on every channel opened for a command.
   *
   * Defaults to true. Clear it for a host you do not control: the request is on
   * the wire whether or not the host set `AcceptEnv`, so it tells that host an
   * agent rather than a person is driving.
   */
  announceAgent: boolean;
  /**
   * Let `sudo` on this host ask the local SSH agent for a signature. Off unless the profile
   * asks, and only valid with `auth = "agent"`.
   *
   * It applies to `privileged-command` alone, on a connection opened for that one command:
   * OpenSSH offers a forwarded agent to every command on a connection once any of them has
   * asked for it. See SignOnlyAgent for what the host may ask.
   */
  forwardAgent?: boolean;
  sessionMaxPerConnection: number;
  sessionIdleTimeoutMs: number;
  sessionBackgroundMaxMs: number;
  /** Max commands per rolling 24h window; 0 = unlimited. */
  commandQuotaPerDay: number;
  /** Byte cap for one streaming SFTP transfer on this profile. */
  transferMaxBytes: number;
  /** Idle budget for one step of a streaming SFTP transfer on this profile. */
  transferTimeoutMs: number;
}

export interface Defaults {
  defaultProfile?: string;
  /** ssh config file to read for profiles that set sshConfigHost; default ~/.ssh/config. */
  sshConfigPath?: string;
  /** Directories an ssh config `Include` may read from besides `~/.ssh`. */
  sshConfigIncludeRoots?: string[];
  sessionMaxPerConnection: number;
  sessionIdleTimeoutMs: number;
  sessionBackgroundMaxMs: number;
  commandTimeoutMs: number;
  commandMaxChars: number;
  commandMaxOutputBytes: number;
  commandOutputTruncation: OutputTruncation;
  connectionIdleReapMs: number;
  commandQuotaPerDay: number;
  /** Lifetime of a just-in-time approval grant; 0 = always prompt. */
  approvalGrantTtlMs: number;
  approvalMode: ApprovalMode;
  /**
   * Local directory the streaming SFTP file tools are confined to. Absent means
   * those tools refuse — there is no "anywhere" setting.
   */
  transferRoot?: string;
  transferMaxBytes: number;
  transferTimeoutMs: number;
}

/**
 * The optional `[policy]` section of the config file, merged over the
 * compiled-in DEFAULT_RULES at startup by mergePolicyRules().
 *
 * Every field is optional because the merge is additive: a config that names
 * only `admin.prod` changes only that one cell of the matrix.
 */
export interface PolicyConfig {
  /** role → host group → the command classes that role may run on that tier. */
  roleBindings?: Record<string, Record<string, CommandClass[]>>;
  /**
   * Extra deny patterns, as regex source strings. Appended to the built-in
   * never-allowed list (FORBIDDEN_PATTERNS/FORBIDDEN_RULES in classifier.ts plus
   * the write-path families in policy/never-allowed-writes.ts), which always
   * applies — setting this cannot switch off the canonical protections. It
   * does replace any `denylist` on the base PolicyRules, which the compiled-in
   * defaults do not set.
   */
  denylist?: string[];
}

export interface AppConfig {
  defaults: Defaults;
  profiles: Profile[];
  policy?: PolicyConfig;
}

// ─── SSH Connection Types ───────────────────────────────────────────────────

export type ConnectionStatus = 'pending' | 'connected' | 'reconnecting' | 'error' | 'closed';

export interface ConnectionInfo {
  profile: string;
  host: string;
  port: number;
  user: string;
  status: ConnectionStatus;
  sessionCount: number;
  activeChannels: number;
  connectedAt?: Date;
  lastActivity?: Date;
}

// ─── Session Types ──────────────────────────────────────────────────────────

export type SessionType = 'interactive' | 'background';
export type SessionStatus = 'active' | 'disconnected' | 'expired' | 'closed';

export interface SessionOpts {
  name: string;
  type: SessionType;
  command?: string;
  tty?: boolean;
  ttlMs?: number;
}

export interface SessionInfo {
  id: string;
  name: string;
  profile: string;
  type: SessionType;
  status: SessionStatus;
  cwd?: string;
  createdAt: Date;
  lastActivity: Date;
  ttlMs: number;
}

// ─── Command Types ──────────────────────────────────────────────────────────

export type CommandClass = 'read-only' | 'safe' | 'destructive' | 'privileged';

export interface ExecOpts {
  tty?: boolean;
  /**
   * Internal: force a PTY-less channel even when the request or the profile asks
   * for one. Used only by the keychain sudo path, which delivers the password
   * over stdin where terminal echo and line discipline would interfere.
   */
  noPty?: boolean;
  stdin?: string;
  timeoutMs?: number;
  onProgress?: (bytesReceived: number, recentOutput: string) => void;
  /**
   * Values to scrub verbatim from the output sent with `onProgress`, the same
   * ones the caller scrubs from the final result, so a progress notification
   * never carries what the result would have redacted.
   */
  literalSecrets?: string[];
  abortSignal?: AbortSignal;
}

export interface CommandResult {
  stdout: string;
  stderr: string;
  /** Output discarded by the exec buffer, in characters (UTF-16 code units, as the cap counts them), before redaction. */
  truncation?: {
    mode: OutputTruncation;
    stdoutOmittedChars: number;
    stderrOmittedChars: number;
  };
  exitCode: number;
  durationMs: number;
  cwd?: string;
  sessionId?: string;
  profile: string;
  signal?: string;
}

/**
 * Why a reader was not credited as `read-only`. `binary` is the `READERS` key (or
 * SFTP verb) that matched — for a two-word entry, the two-word prefix.
 *
 * - `grammar`: the reader's grammar refused `word`, an argv word (or, for an
 *   operand-count/`each` violation, the offending operand; for a value flag left
 *   with nothing to consume, the flag itself).
 * - `shell-metacharacter`: `word` is the first character of the command that is in
 *   `SHELL_CONTROL_CHARS`, quoted or not; with one present the allowlist cannot vouch
 *   for the rest of the line (#224).
 */
export interface ReadOnlyRejection {
  binary: string;
  word: string;
  cause: 'grammar' | 'shell-metacharacter';
}

export interface ParsedCommand {
  binary: string;
  fullCommand: string;
  class: CommandClass;
  /**
   * Set only when `class` is the outer `safe` produced by a reader being refused
   * read-only — never when a nested or synthetic class raised the result above
   * `safe`, and never when the command was not a reader at all. See
   * `ReadOnlyRejection` and `classifyCommand` in `policy/classifier.ts`.
   */
  readOnlyRejection?: ReadOnlyRejection;
}

// ─── Policy Types ───────────────────────────────────────────────────────────

export type PolicyDecision = 'allow' | 'deny' | 'require-approval';

export interface PolicyEvaluation {
  decision: PolicyDecision;
  commandClass: CommandClass;
  binary: string;
  ruleId?: string;
  reason?: string;
  /** Copied from the parsed command's `readOnlyRejection`; see `ParsedCommand`. */
  readOnlyRejection?: ReadOnlyRejection;
}

// ─── Credential Types ───────────────────────────────────────────────────────

export interface ResolvedCredentials {
  password?: string;
  privateKey?: string;
  certificate?: string;
  passphrase?: string;
  sudoPassword?: string;
  agentSocket?: string;
}

// ─── Audit Types ────────────────────────────────────────────────────────────

export interface AuditRecord {
  timestamp: string;
  eventId: string;
  mcpRequestId: string | number;
  profile: string;
  user: string;
  command: string;
  commandClass: CommandClass;
  binary: string;
  decision: PolicyDecision;
  /** Which rule produced the decision (denylist, role-binding, approval-policy, ...). */
  ruleId?: string;
  exitCode?: number;
  durationMs?: number;
  approver?: string;
  error?: string;
}

// ─── Tool Types ─────────────────────────────────────────────────────────────

export interface ToolContext {
  requestId: string | number;
  profile?: string;
  session?: string;
}

// ─── SFTP Types ─────────────────────────────────────────────────────────────

export interface SftpUploadOpts {
  profile?: string;
  remotePath: string;
  content: string | Buffer;
  mode?: number;
}

export interface SftpDownloadOpts {
  profile?: string;
  remotePath: string;
  /** Byte cap for the download. Defaults to the profile's maxOutputBytes. */
  maxBytes?: number;
}

export interface SftpStat {
  path: string;
  size: number;
  mode: number;
  isDirectory: boolean;
  isFile: boolean;
  mtime: Date;
  atime: Date;
}
