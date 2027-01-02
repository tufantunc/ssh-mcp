import { Client, type ClientChannel, type ConnectConfig, type ExecOptions } from 'ssh2';
import type { ConnectionInfo, Profile, ResolvedCredentials, ExecOpts, CommandResult, SessionOpts } from '../types.js';
import { FROZEN_ALGORITHMS, FORWARDED_ALGORITHMS } from './algorithms.js';
import { verifyHostKey, fingerprintPublicKey, type HostKeyMode } from './host-key.js';
import type { Session, CloseOutcome } from './session.js';
import { SessionManager } from './session-manager.js';
import type { Span } from '@opentelemetry/api';
import { tracer } from '../observability/tracer.js';
import { redactText } from '../guard/redactor.js';
import { shellSingleQuote } from '../guard/sanitizer.js';
import { confirmStart, openWithRetry } from './channel-retry.js';
import { terminateChannel, waitForChannelClose, COULD_NOT_SIGNAL } from './channel-signal.js';
import { appendCapped, finalizeCapped } from './output-buffer.js';
import { OperatorError } from '../errors.js';
import { SignOnlyAgent } from './sign-only-agent.js';
import { keyboardInteractiveLogin } from './keyboard-interactive.js';
import { DEFAULT_CONNECT_TIMEOUT_MS } from '../config/schema.js';
import { sudoEnvPassword } from '../config/credential-resolver.js';

/** Fixed text: a reload-closed connection's refusal names nothing from the config. */
export const RETIRED_BY_RELOAD = 'This connection was closed by a configuration reload; retry the call.';

/** What a closed connection says to whoever was still using it. */
const CLOSED = 'The SSH connection was closed.';

/** The same for one from ConnectionRegistry.openWithAgent. */
const SERVED = 'This connection was opened for privileged commands and is closed.';

/** What ssh2 says when the server answers the forwarding request with a failure. */
const FORWARDING_REFUSED = 'Unable to request agent forwarding';

/** How long `close` waits for the channel of a command that was stopped before it had one. */
const LATE_CHANNEL_WAIT_MS = 4_000;

/** `promise`, or undefined once `ms` have passed. */
async function within<T>(promise: Promise<T>, ms: number): Promise<T | undefined> {
  let timer: NodeJS.Timeout | undefined;
  const limit = new Promise<undefined>((resolve) => { timer = setTimeout(resolve, ms, undefined).unref(); });
  try {
    return await Promise.race([promise, limit]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * What this server tells a host it is, on every channel it opens for a command.
 *
 * ssh2's `exec()` calls `reqEnv(chan, opts.env)` with no callback, so the request
 * goes out with `want_reply=0` and the server has nothing to reply to: an
 * unaccepted name cannot fail the exec. Measured against ssh2 1.17.0
 * (`lib/client.js:1230` and the `wantReply` line at `:1863`), against Dropbear,
 * and against Windows OpenSSH on a default config — the command runs, the
 * variable is simply absent, exit code unchanged.
 *
 * **The request is sent to every host, `AcceptEnv` or not.** `AcceptEnv` is the
 * server's policy about whether it *stores* the pair in the session environment;
 * it is not a client-side gate, and nothing here consults it. Measured on the
 * wire against Dropbear, which has no `AcceptEnv` mechanism at all:
 *
 *     Outbound: Sending CHANNEL_REQUEST (r:0, env: AI_AGENT=ssh-mcp)
 *     Outbound: Sending CHANNEL_REQUEST (r:0, exec: echo hi)
 *
 * So a host that never opted in still learns that an agent, not a person, is
 * driving this session. That is a disclosure, and SECURITY.md's threat model
 * includes a host tailoring its output to inject the model — which is why
 * `announceAgent = false` exists on the profile. An earlier draft of this comment
 * called the declaration "inert" on a host that had not opted in; that is true of
 * the session environment and false of the wire, and the distinction is the whole
 * reason the profile has a switch.
 *
 * Name only, deliberately — no ssh-mcp build number. The transport already
 * discloses the *library* version in its identification string (ssh2 sends
 * `SSH-2.0-ssh2js<ver>` and nothing here overrides `ident`), but that is one
 * library's version across every user of it; a per-build number for this tool
 * would narrow a hostile host to one deployment.
 *
 * `AI_AGENT` is deliberately outside this project's `SSH_MCP_*` namespace. Every
 * other environment name this repo owns is prefixed; this one is not, because it
 * is a cross-tool convention read by server-side detectors that do not know or
 * care which client sent it, and a prefixed name would defeat the only purpose it
 * has. Renaming it to `SSH_MCP_AGENT` would look like a consistency fix and would
 * silently break every consumer — hence this paragraph.
 *
 * Frozen because it is one object shared by every channel on every connection in
 * the process. Nothing mutates it today; the first per-command addition to a
 * channel's `env` would, and would leak across profiles for the life of the
 * process.
 */
const AGENT_ENV = Object.freeze({ AI_AGENT: 'ssh-mcp' });

/**
 * Stop the command behind `channel`, record why on the span, and return the sentence the
 * rejection should carry.
 *
 * Module scope rather than a closure inside `exec`: it captures nothing but the span, and
 * at module scope it is directly testable with a stub span and a fake channel. It exists
 * at all because the three settle paths used to inline this, and two of them computed the
 * "unstopped" value for the message and then dropped it before the span — so
 * `ssh.unstopped` was structurally incapable of being true for a cancelled command, which
 * is the most common way an MCP client stops one.
 */
export function stopAndDescribe(
  span: Span,
  reason: 'ssh.timedOut' | 'ssh.aborted',
  channel: ClientChannel | null,
): string {
  span.setAttribute(reason, true);
  // A null channel means the exec callback has not arrived yet. It does NOT mean nothing is
  // running — ssh2 invokes that callback on CHANNEL_SUCCESS, which OpenSSH sends after
  // forking the command — but there is nothing to warn about either: `onExecChannel` stops
  // such a late channel the moment it arrives. Warning here would put "may still be
  // running" on every timeout that races a slow channel open, and a warning that fires when
  // nothing is wrong stops being read.
  //
  // Recorded as its own attribute rather than as `ssh.unstopped: false`, which would assert
  // a clean stop this path cannot yet know about. The late-arrival handler emits the real
  // answer on its own span.
  if (channel === null) {
    span.setAttribute('ssh.stopDeferred', true);
    return '';
  }
  const dispatched = terminateChannel(channel);
  // Set on every settle path, always, so "stopped cleanly" and "ran an older build" are not
  // the same absent-attribute query.
  span.setAttribute('ssh.unstopped', !dispatched);
  return dispatched ? '' : COULD_NOT_SIGNAL;
}

export class SSHConnection {
  /** Replaced in place by a config reload; see replaceProfile. */
  private currentProfile: Profile;
  private client: Client | null = null;
  private credentials: ResolvedCredentials;
  private readonly sessions: SessionManager;
  private activeChannels = 0;
  private connecting: Promise<void> | null = null;
  /** Which connect() call currently owns `connecting`; see connect(). */
  private connectAttempt: symbol | null = null;
  private connected = false;
  private connectedAt: Date | null = null;
  private lastActivity = new Date();
  /** Calls holding this connection; see hold(). */
  private holders = 0;
  private knownHostsStore: Map<string, string>;
  private hostKeyMode: HostKeyMode;
  private bastionSock: ClientChannel | null;
  private bastionSockUsed = false;
  /** Why this connection takes no more work, once it does not: see retire() and close(). */
  private refusal: string | null = null;
  /** The close() in progress, if there is one. */
  private closing: Promise<void> | null = null;
  /** How often close() was called: work begun before one must not log in again after it. */
  private closes = 0;
  /** Set on a connection that forwards the agent; see ConnectionRegistry.openWithAgent. */
  private readonly forwardedAgent: SignOnlyAgent | null;
  /** Commands stopped by a timeout or a cancellation; each settles once its channel is gone. */
  private readonly stops = new Set<Promise<unknown>>();
  /** Rejects the connect in flight, if there is one; see close(). */
  private abandonConnect: ((reason: Error) => void) | null = null;

  constructor(
    profile: Profile,
    credentials: ResolvedCredentials,
    knownHostsStore: Map<string, string>,
    hostKeyMode: HostKeyMode = 'tofu',
    bastionSock?: ClientChannel,
    { forwardAgent = false }: { forwardAgent?: boolean } = {},
  ) {
    this.currentProfile = profile;
    this.credentials = credentials;
    this.knownHostsStore = knownHostsStore;
    this.hostKeyMode = hostKeyMode;
    this.bastionSock = bastionSock ?? null;
    if (forwardAgent && !credentials.agentSocket) {
      throw new OperatorError(
        `Profile "${profile.name}" sets forwardAgent, but SSH_AUTH_SOCK is not set, so there is no agent to forward.`,
      );
    }
    this.forwardedAgent = forwardAgent && credentials.agentSocket
      ? new SignOnlyAgent(credentials.agentSocket)
      : null;

    this.sessions = new SessionManager({
      // Live read: the profile object can be replaced after construction.
      profile: () => this.profile,
      openShell: () => this.openChannel((client, opened) => {
        client.shell(
          { term: 'xterm-256color', cols: 200, rows: 50 },
          // Three-argument form, deliberately. ssh2 reclassifies the first
          // argument as the options object when it carries `env` or `x11`
          // (lib/client.js:1260), so folding the announcement into the window
          // object above would silently drop term/cols/rows on every
          // interactive session.
          this.channelEnv(),
          opened,
        );
      }),
      openExec: (command) => this.openChannel((client, opened) => {
        client.exec(this.applyWorkdir(command), this.channelEnv(), confirmStart(opened));
      }),
      onChannelOpened: () => { this.activeChannels++; },
      onChannelClosed: () => { this.activeChannels--; },
    });
  }

  /** Read live on every use: policy is evaluated against this, per command. */
  get profile(): Profile {
    return this.currentProfile;
  }

  /**
   * The config-reload seam. Only a profile whose connection fields are unchanged may come
   * through here (the registry closes the connection otherwise). The link, SSH auth
   * credentials, and pinned host key stay valid. Policy fields and limits apply from the
   * next call.
   */
  replaceProfile(p: Profile): void {
    const hadSudoKeychainEntry = this.currentProfile.sudoKeychainEntry !== undefined;
    const hasSudoKeychainEntry = p.sudoKeychainEntry !== undefined;
    if (hadSudoKeychainEntry !== hasSudoKeychainEntry) {
      // Adding an entry clears the cached env password. Removing it resolves the env fallback.
      this.credentials.sudoPassword = sudoEnvPassword(p);
    }
    this.currentProfile = p;
  }

  /**
   * The other config-reload seam: this connection is in a reload's close list, so it is
   * terminal. A tool call that resolved it before the swap still holds it, and without
   * this, a dropped link would be redialled with the pre-reload profile into a connection
   * the registry no longer holds and no reload or reaper would ever reach. Every way in
   * that could dial or open a channel goes through `ensureConnected`, which now refuses,
   * connected or not; `close()` still works, and is what the reloader calls next.
   */
  retire(): void {
    this.refusal = RETIRED_BY_RELOAD;
  }

  /**
   * Mark this connection as in use until the returned function is called.
   *
   * `lastActivity` cannot say so: it moves when a command ends, not while one runs, a file
   * is copied or a human is asked. The idle reaper closed connections under all three. The
   * idle time counts from the release.
   */
  hold(): () => void {
    this.holders++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.holders--;
      this.lastActivity = new Date();
    };
  }

  get inUse(): boolean {
    return this.holders > 0;
  }

  /**
   * The announcement for a channel about to be opened, or nothing.
   *
   * One accessor rather than an object literal at each site. The first version of
   * this feature wrote `{ env: AGENT_ENV }` at two of the three channel-opening
   * sites and missed `openShell`, which left every command run inside an
   * interactive session unannounced while the README claimed otherwise. Three
   * literals give a site the chance to look complete while carrying nothing; a
   * missing call to this does not.
   *
   * Read live, like every other profile field here: the profile object can be
   * replaced after construction, so an operator clearing `announceAgent` is
   * honoured on the next channel rather than at the next restart.
   *
   * The return type is the intersection both callers accept — `ExecOptions` and
   * `ShellOptions` declare `env` identically — so one accessor serves `exec()`,
   * `openExec` and `openShell` without naming either API.
   */
  private channelEnv(): { env?: NodeJS.ProcessEnv } {
    return this.profile.announceAgent === false ? {} : { env: AGENT_ENV };
  }

  async ensureConnected(): Promise<void> {
    if (this.refusal || this.closing) throw this.closedError();
    if (this.isConnected()) return;
    if (this.connecting) return this.connecting;
    // The bastion's channel went with the link that ran over it. Dialling over it again gets
    // no answer, and used to wait for connectTimeoutMs each time.
    if (this.bastionSock && this.bastionSockUsed) {
      throw new Error(`The connection to "${this.profile.name}" through the bastion "${this.profile.via}" was lost; retry the call to connect again`);
    }

    this.bastionSockUsed = true;
    this.connecting = this.connect();
    return this.connecting;
  }

  private async connect(): Promise<void> {
    // Identity for this attempt, so "does this attempt still own `connecting`?"
    // can be asked without going through `this.client`.
    //
    // Those are two different questions and conflating them is #197: settle()
    // used to clear `connecting` only `if (isCurrent())`, and the disconnect
    // handler nulls `this.client` *before* it settles. `isCurrent()` was
    // therefore already false, `connecting` kept the rejected promise, and
    // `ensureConnected()` replayed it for the life of the process — every later
    // call on the profile failing instantly with a stale message, and no way
    // back even once the server recovered. Restarting the server was the only
    // exit, which is exactly how it was reported.
    //
    // Reordering the two statements would also have worked and would have left
    // the same trap for the next edit; the coupling is what had to go.
    const attempt = Symbol('connect');
    this.connectAttempt = attempt;

    return new Promise((resolve, reject) => {
      // Every handler below acts on `client`, not `this.client`, and only
      // mutates shared state while it is still the current client. A late event
      // from a superseded attempt must not tear down the connection that
      // replaced it.
      const client = new Client();
      this.client = client;
      const isCurrent = () => this.client === client;

      let settled = false;
      const settle = (fn: () => void) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeoutId);
        // Unconditional for *this* attempt: a superseded one leaves the newer
        // attempt's promise alone, and nothing else can strand it.
        if (this.connectAttempt === attempt) {
          this.connecting = null;
          this.abandonConnect = null;
        }
        fn();
      };
      this.abandonConnect = (reason) => settle(() => reject(reason));

      // Unset only on a profile that did not come through the config schema (the CLI one-shot).
      const connectTimeoutMs = this.profile.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
      const timeoutId = setTimeout(() => {
        settle(() => {
          try { client.end(); } catch { /* already gone */ }
          if (isCurrent()) this.client = null;
          reject(new Error(
            `SSH connection timeout after ${connectTimeoutMs} ms; for a host with a slow login, raise connectTimeoutMs on its profile`,
          ));
        });
      }, connectTimeoutMs);

      client.on('ready', () => {
        settle(() => {
          // Request/acknowledgement traffic (notably SFTP reads and writes) can
          // otherwise stall on Nagle/delayed ACK interactions, even on a LAN.
          // ssh2 also safely handles forwarded streams without a TCP socket.
          // This optimisation must not strand an otherwise usable connection.
          try { client.setNoDelay(true); } catch { /* socket option unavailable */ }
          this.connected = true;
          this.connectedAt = new Date();
          this.lastActivity = new Date();
          resolve();
        });
      });

      client.on('error', (err: Error) => {
        settle(() => {
          if (isCurrent()) this.client = null;
          reject(new Error(`SSH connection error: ${err.message}`));
        });
      });

      // 'end'/'close' also fire long after a successful handshake, when the
      // connection drops — that path must clear connection state but leave the
      // already-resolved promise alone.
      const onDisconnect = (reason: string) => () => {
        if (!isCurrent()) return;
        this.connected = false;
        this.sessions.markAllDisconnected();
        this.client = null;
        this.connectedAt = null;
        // Without clearing the timer here, a handshake that fails via a clean
        // TCP close left a 20s bomb armed: it would later end a *newer* client
        // mid-handshake and null its `connecting`, leaving that attempt hung.
        settle(() => reject(new Error(`SSH connection ${reason} during handshake`)));
      };

      client.on('end', onDisconnect('ended'));
      client.on('close', onDisconnect('closed'));

      const kbdLogin = keyboardInteractiveLogin(this.profile.keyboardInteractive, this.credentials.password);
      if (kbdLogin) {
        client.on('keyboard-interactive', (_name, _instructions, _lang, prompts, finish) => finish(kbdLogin.answer(prompts)));
      }

      const connectConfig: ConnectConfig = {
        host: this.profile.host,
        port: this.profile.port,
        username: this.profile.user,
        // Over a bastion's channel, chacha20 last: see FORWARDED_ALGORITHMS (#315).
        algorithms: (this.bastionSock ? FORWARDED_ALGORITHMS : FROZEN_ALGORITHMS) as ConnectConfig['algorithms'],
        hostVerifier: (key: Buffer) => {
          // The pin used to be checked here, as a `return false` ahead of
          // verifyHostKey. That made it reject-only: a *matching* pin fell
          // through and was refused anyway under `strict`, whose store can never
          // be populated. Passing it in puts one function in charge of the whole
          // decision, and `return false` gave ssh2 a generic handshake failure
          // where verifyHostKey raises a message that names what decided.
          return verifyHostKey(
            this.profile.host,
            this.profile.port,
            fingerprintPublicKey(key),
            this.knownHostsStore,
            this.hostKeyMode,
            this.profile.trustedHostKey,
          );
        },
        readyTimeout: connectTimeoutMs,
        keepaliveInterval: 15000,
        keepaliveCountMax: 3,
      };
      if (kbdLogin) {
        connectConfig.tryKeyboard = true;
        // ssh2 calls this with `null` before the first attempt, though its types say an array.
        connectConfig.authHandler = (methodsLeft: string[] | null) => kbdLogin.nextMethod(methodsLeft);
      }

      if (this.credentials.agentSocket) {
        connectConfig.agent = this.forwardedAgent?.agent ?? this.credentials.agentSocket;
        // Enough on its own: ssh2 then asks for forwarding with the first command it runs here.
        if (this.forwardedAgent) connectConfig.agentForward = true;
      }
      if (this.credentials.privateKey) {
        connectConfig.privateKey = this.credentials.certificate
          ? this.credentials.privateKey + '\n' + this.credentials.certificate
          : this.credentials.privateKey;
        if (this.credentials.passphrase) {
          connectConfig.passphrase = this.credentials.passphrase;
        }
      }
      if (this.credentials.password) {
        connectConfig.password = this.credentials.password;
      }
      if (this.bastionSock) {
        connectConfig.sock = this.bastionSock;
      }

      client.connect(connectConfig);
    });
  }

  isConnected(): boolean {
    return this.connected && this.client !== null;
  }

  getClient(): Client {
    if (!this.client) throw new Error('SSH connection not established');
    return this.client;
  }

  /**
   * Whether every command on this connection gets the agent, or only the first. ssh2 asks for
   * it once per connection. OpenSSH then offers it to every command; Dropbear takes it back
   * with the first (measured on 2024.85). Any other server counts as the latter.
   */
  get agentOutlivesCommand(): boolean {
    // Not in ssh2's types: the software version from the server's identification line.
    const software = (this.client as unknown as { _remoteVer?: string } | null)?._remoteVer;
    return !!software?.startsWith('OpenSSH_');
  }

  private closedError(): Error {
    return this.refusal ? new OperatorError(this.refusal) : new Error(CLOSED);
  }

  /**
   * Open a channel, with the retries of openWithRetry.
   *
   * Connected per attempt, not just before the first: Dropbear drops the whole connection
   * under channel churn rather than merely refusing the channel, and a retry on the dead
   * client fails the same way every time.
   *
   * Not once close() was called, though. That fails the open too, and a retry would log in
   * again on a connection nothing holds any more, and start the work there. `wanted` is the
   * caller's own reason to stop trying.
   */
  openChannel<T>(
    open: (client: Client, opened: (err: Error | undefined, channel: T) => void) => void,
    wanted: () => boolean = () => true,
  ): Promise<T> {
    const closes = this.closes;
    const check = () => {
      if (this.closes !== closes) throw this.closedError();
      if (!wanted()) throw new Error('no longer wanted');
    };
    return openWithRetry(async () => {
      check();
      await this.ensureConnected();
      check();
      return new Promise<T>((resolve, reject) => {
        open(this.getClient(), (err, channel) => (err ? reject(err) : resolve(channel)));
      });
    });
  }

  getSudoPassword(): string | undefined {
    return this.credentials.sudoPassword;
  }

  /**
   * Prefix a command with the profile's working directory, if configured.
   * Applied here rather than at the tool layer so the string the policy engine
   * classified is never the string that carries the `&&`.
   */
  private applyWorkdir(command: string): string {
    if (!this.profile.workdir) return command;
    return `cd ${shellSingleQuote(this.profile.workdir)} && ${command}`;
  }

  async exec(rawCommand: string, opts: ExecOpts = {}): Promise<CommandResult> {
    await this.ensureConnected();
    const command = this.applyWorkdir(rawCommand);
    const timeoutMs = opts.timeoutMs ?? this.profile.timeout;
    const startTime = Date.now();

    const span = tracer.startSpan('ssh.exec');
    span.setAttribute('ssh.host', this.profile.host);
    span.setAttribute('ssh.port', this.profile.port);
    span.setAttribute('ssh.command', redactText(command));

    if (opts.abortSignal?.aborted) {
      span.setAttribute('ssh.aborted', true);
      span.end();
      throw new Error('Command aborted before execution');
    }

    // The host can use the agent from here until the promise settles, whatever settles it.
    const withholdAgent = this.forwardedAgent?.serve();

    return new Promise((resolve, reject) => {
      let activeStream: ClientChannel | null = null;
      let resolved = false;

      /** False if the promise had already settled. */
      const settle = (): boolean => {
        if (resolved) return false;
        resolved = true;
        withholdAgent?.();
        clearTimeout(timeoutId);
        opts.abortSignal?.removeEventListener('abort', onAbort);
        return true;
      };
      const stop = (reason: 'ssh.timedOut' | 'ssh.aborted', message: string) => {
        if (!settle()) return;
        const note = stopAndDescribe(span, reason, activeStream);
        // Nothing to wait for when nothing could be asked of the host.
        if (!note) this.trackStop(opened);
        span.end();
        reject(new Error(`${message}${note}`));
      };
      const timeoutId = setTimeout(() => stop('ssh.timedOut', `Command timed out after ${timeoutMs}ms`), timeoutMs);
      // From here, not from when the channel opens: a host that withholds its answer must not
      // be able to hold off a cancellation.
      const onAbort = () => stop('ssh.aborted', 'Command aborted');
      opts.abortSignal?.addEventListener('abort', onAbort, { once: true });

      const execOpts: ExecOptions = { ...this.channelEnv() };
      // `noPty` is the internal escape for the credential-bearing sudo path, which
      // delivers the password over stdin; every other caller keeps the historical
      // `||` semantics: a PTY when the request or the profile asks for one.
      if (!opts.noPty && (opts.tty || this.profile.tty)) {
        execOpts.pty = { term: 'xterm-256color', cols: 200, rows: 50 };
      }

      // Retried: some servers (Dropbear especially) intermittently refuse a
      // channel right after a previous one was released. Only what comes before
      // the command is retried: once it has been sent, nothing here sends it again.
      // Nor is a command started whose caller was already told that it was stopped.
      const opened = this.openChannel<ClientChannel>(
        (client, done) => { client.exec(command, execOpts, confirmStart(done)); },
        () => !resolved,
      );

      const onExecChannel = (err: Error | undefined, stream: ClientChannel) => {
        if (err) {
          if (settle()) {
            span.end();
            reject(this.forwardedAgent && err.message === FORWARDING_REFUSED
              ? new OperatorError(
                `The host refused agent forwarding, which forwardAgent on profile "${this.profile.name}" asks for; ` +
                'the command was not run. Check AllowAgentForwarding in its sshd_config.',
              )
              : new Error(`SSH exec error: ${err.message}`));
          }
          return;
        }
        // The promise may already have settled — the timeout or a cancellation can come while
        // the channel is still being opened, and ssh2 only invokes this callback once
        // the server has replied CHANNEL_SUCCESS, which OpenSSH sends *after* forking
        // the command. Without this the command ran to completion on the host after the
        // caller had been told it timed out, holding a channel and discarding its
        // output: #146 exactly, in the one path the first fix did not cover.
        if (resolved) {
          // On its own span: the exec span was ended when the promise settled, and an
          // attribute set on an ended span is silently dropped. Without this the one
          // outcome `stopAndDescribe` deferred would be unobservable — the shape this
          // whole change exists to remove.
          const late = tracer.startSpan('ssh.exec.lateStop');
          late.setAttribute('ssh.host', this.profile.host);
          late.setAttribute('ssh.unstopped', !terminateChannel(stream));
          late.end();
          // Unread output would keep its 'close' from coming, which close() waits for.
          stream.resume();
          stream.stderr.resume();
          return;
        }

        activeStream = stream;
        this.activeChannels++;

        let stdout = '';
        let stderr = '';
        // Count decoded text independently of the bounded buffers. The cap is
        // measured in UTF-16 code units, not the wire-byte progress counter.
        let stdoutChars = 0;
        let stderrChars = 0;
        const maxOutput = this.profile.maxOutputBytes;
        // Read once per command, like maxOutput: a reload mid-stream applies to the
        // next command, not to a buffer already trimmed the other way.
        const truncation = this.profile.outputTruncation;
        // Progress reports what arrived, not the buffer's length: in tail mode the
        // buffer shrinks on every trim, and MCP progress must not go backwards.
        let received = 0;
        let lastProgressSent = 0;
        const PROGRESS_INTERVAL = 500;

        if (opts.stdin) {
          try { stream.write(opts.stdin); } catch { /* */ }
        }
        try { stream.end(); } catch { /* */ }

        stream.on('data', (data: Buffer) => {
          received += data.length;
          const chunk = data.toString();
          stdoutChars += chunk.length;
          stdout = appendCapped(stdout, chunk, maxOutput, truncation);
          if (opts.onProgress && Date.now() - lastProgressSent >= PROGRESS_INTERVAL) {
            lastProgressSent = Date.now();
            let tail = stdout;
            for (let i = 0; i < 3; i++) {
              const idx = tail.lastIndexOf('\n', tail.length - 2);
              if (idx < 0) break;
              tail = tail.substring(idx + 1);
            }
            opts.onProgress(received, redactText(tail.trim(), { entropyScan: true, literalSecrets: opts.literalSecrets }));
          }
        });
        stream.stderr.on('data', (data: Buffer) => {
          const chunk = data.toString();
          stderrChars += chunk.length;
          stderr = appendCapped(stderr, chunk, maxOutput, truncation);
        });

        stream.on('close', (code: number, signal: string) => {
          this.activeChannels--;
          if (settle()) {
            this.lastActivity = new Date();
            const finalStdout = finalizeCapped(stdout, maxOutput, truncation);
            const finalStderr = finalizeCapped(stderr, maxOutput, truncation);
            const stdoutOmittedChars = stdoutChars - finalStdout.length;
            const stderrOmittedChars = stderrChars - finalStderr.length;
            resolve({
              stdout: finalStdout,
              stderr: finalStderr,
              ...(stdoutOmittedChars || stderrOmittedChars ? {
                truncation: { mode: truncation, stdoutOmittedChars, stderrOmittedChars },
              } : {}),
              exitCode: code,
              durationMs: Date.now() - startTime,
              profile: this.profile.name,
              signal: signal || undefined,
            });
            span.setAttribute('ssh.exitCode', code);
            if (signal) span.setAttribute('ssh.signal', signal);
            span.end();
          }
        });
      };

      opened.then(
        (stream) => onExecChannel(undefined, stream),
        (err: Error) => onExecChannel(err, undefined as unknown as ClientChannel),
      );
    });
  }

  /**
   * Remember a stopped command until its channel is gone, for close(). Through `opened`, not
   * the channel: a stop can come first, and the channel is then stopped when it arrives. Each
   * wait has its own limit, so a channel that arrives late still gets the whole kill ladder.
   */
  private trackStop(opened: Promise<ClientChannel>): void {
    const stopped: Promise<unknown> = within(opened, LATE_CHANNEL_WAIT_MS)
      .then((channel) => channel && waitForChannelClose(channel), () => { /* it never opened */ })
      .finally(() => this.stops.delete(stopped));
    this.stops.add(stopped);
  }

  // ─── Sessions (delegated to SessionManager) ──────────────────────────

  async openSession(opts: SessionOpts): Promise<Session> {
    await this.ensureConnected();
    return this.sessions.open(opts);
  }

  getSession(name: string): Session | undefined {
    return this.sessions.get(name);
  }

  listSessions(): Session[] {
    return this.sessions.list();
  }

  async closeSession(name: string): Promise<CloseOutcome> {
    return this.sessions.close(name);
  }

  async reapExpiredSessions(): Promise<void> {
    return this.sessions.reapExpired();
  }

  /**
   * Close the link. The host loses a forwarded agent at once. The link stays until sessions
   * and stopped commands are gone, because the signals that stop them travel over it.
   * Meanwhile it takes no new work.
   *
   * Not for good, unless a reload closed it or it forwards the agent: a call can hold a
   * connection through an approval while it is reaped, and then connects it again.
   *
   * `dependents`: connections running through this one, closed before its link ends.
   */
  close(dependents?: Promise<unknown>): Promise<void> {
    this.closing ??= this.shutDown(dependents).finally(() => { this.closing = null; });
    return this.closing;
  }

  private async shutDown(dependents?: Promise<unknown>): Promise<void> {
    this.closes++;
    if (this.forwardedAgent) {
      this.forwardedAgent.revoke();
      this.refusal ??= SERVED;
    }
    await Promise.all([this.sessions.closeAll(), dependents]);
    // Again, because a command can be stopped while this waits for another.
    while (this.stops.size > 0) await Promise.all(this.stops);
    // Before the client goes: its events are ignored once it is not the current one.
    this.abandonConnect?.(this.closedError());
    if (this.client) {
      this.client.end();
      this.client = null;
    } else {
      // No client owns the bastion's channel: it was never dialled, or the link has gone.
      try { this.bastionSock?.close(); } catch { /* it went with the bastion */ }
    }
    this.connecting = null;
    this.connected = false;
    this.connectedAt = null;
  }

  toInfo(): ConnectionInfo {
    return {
      profile: this.profile.name,
      host: this.profile.host,
      port: this.profile.port,
      user: this.profile.user,
      status: this.isConnected() ? 'connected' : 'closed',
      sessionCount: this.sessions.size,
      activeChannels: this.activeChannels,
      connectedAt: this.connectedAt || undefined,
      lastActivity: this.lastActivity,
    };
  }
}
