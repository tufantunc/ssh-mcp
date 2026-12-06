import { readFile } from 'fs/promises';
import { resolve } from 'path';
import ssh2 from 'ssh2';
import type { Profile, ResolvedCredentials } from '../types.js';
import { OperatorError } from '../errors.js';

let keyringGet: ((service: string, account: string, signal?: AbortSignal) => Promise<string | null>) | null = null;
let keyringSet: ((service: string, account: string, password: string) => Promise<void>) | null = null;

/**
 * How long the server waits for the OS keychain to answer a sudo credential lookup.
 * A locked or unreachable store can leave the platform call pending indefinitely, and
 * the call itself is not reliably cancellable, so the wait is bounded here: at the
 * limit the lookup is asked to cancel via its AbortSignal and the server stops
 * waiting — a late result is discarded, never applied to a command.
 *
 * 10s follows the repo's other in-request external dependency (OPA's
 * DEFAULT_OPA_TIMEOUT_MS); a keychain answer is an interactive-store round trip, and
 * 20s (the connect budget) would hold an approved call hostage longer than the login
 * it precedes.
 */
export const KEYCHAIN_LOOKUP_TIMEOUT_MS = 10_000;

export function isKeychainAvailable(): boolean {
  return keyringGet !== null;
}

export async function initKeychain(): Promise<boolean> {
  try {
    // @ts-ignore — optional dependency, may not be installed
    const mod: any = await import('@napi-rs/keyring');
    // AsyncEntry, not Entry: the lookup runs on the server's event loop, and only
    // the async entry accepts an AbortSignal to cancel with.
    keyringGet = async (service: string, account: string, signal?: AbortSignal) => {
      const entry = new mod.AsyncEntry(service, account);
      return (await entry.getPassword(signal)) || null;
    };
    keyringSet = async (service: string, account: string, password: string) => {
      const entry = new mod.Entry(service, account);
      await entry.setPassword(password);
    };
    return true;
  } catch {
    return false;
  }
}

export async function setKeychainEntry(service: string, account: string, password: string): Promise<void> {
  if (!keyringSet) throw new OperatorError('Keychain not initialized. Install @napi-rs/keyring.');
  await keyringSet(service, account, password);
}

/**
 * The file a keyRef, SSH_MCP_KEY or certificate path names: a leading `~` becomes $HOME,
 * then the path is resolved. The ssh config resolver predicts the certificate through
 * this too, so the file it checks is the file the connect reads.
 */
export function keyFilePath(ref: string): string {
  return resolve(ref.replace(/^~/, process.env.HOME || '~'));
}

/** The certificate OpenSSH pairs with a key: `<key without .pub>-cert.pub`, as a file path. */
export function certFilePath(keyRef: string): string {
  return keyFilePath(`${keyRef.replace(/\.pub$/, '')}-cert.pub`);
}

/**
 * ssh2's own words for a key that is encrypted and was given no passphrase: new-format
 * OpenSSH, old-format PEM and PuTTY keys. Matched exactly, so any other parse failure
 * still reaches the connect, which reports it.
 */
const NO_PASSPHRASE = new Set([
  'Encrypted private OpenSSH key detected, but no passphrase given',
  'Encrypted OpenSSH private key detected, but no passphrase given',
  'Encrypted PPK private key detected, but no passphrase given',
]);

function isEncryptedWithoutPassphrase(key: string): boolean {
  // Through the default import: ssh2 is CommonJS and `utils` is not a named ESM export (see sftp.ts).
  const parsed = ssh2.utils.parseKey(key);
  return parsed instanceof Error && NO_PASSPHRASE.has(parsed.message);
}

/**
 * The bounded lookup rejects with this when the request carrying it was
 * cancelled, so callers can map it to their established cancellation outcome
 * instead of surfacing a new message.
 */
export class KeychainLookupCancelledError extends Error {
  constructor() {
    super('Sudo keychain lookup cancelled with the request.');
    this.name = 'KeychainLookupCancelledError';
  }
}

/**
 * Resolve only the explicitly configured sudo keychain entry, at execution time.
 * `requestSignal` is the signal of the request that carries the lookup: the
 * native call is asked to cancel with it, and the wait ends promptly when it
 * aborts, even if the platform call ignores the signal and never settles.
 */
export async function resolveSudoKeychainPassword(
  profile: Profile,
  requestSignal?: AbortSignal,
): Promise<string | undefined> {
  if (profile.sudoKeychainEntry === undefined) return undefined;

  const entry = profile.sudoKeychainEntry;
  const parts = entry.split('/');
  if (parts.length !== 2 || parts.some((part) => !part || /\s/.test(part))) {
    throw new OperatorError(
      `Invalid sudoKeychainEntry "${entry}" for profile "${profile.name}": must be a service/account pair without whitespace.`,
    );
  }
  if (!keyringGet) {
    throw new OperatorError(
      `Sudo keychain module unavailable for profile "${profile.name}", entry "${entry}": ` +
      'install the optional dependency @napi-rs/keyring.',
    );
  }

  // The platform call may be uncancellable: the server stops waiting at the bound,
  // asks for cancellation via the signal, and discards whatever arrives late. One
  // signal for the native lookup covers both the deadline and request cancellation.
  const controller = new AbortController();
  const lookupSignal = AbortSignal.any(
    requestSignal ? [controller.signal, requestSignal] : [controller.signal],
  );
  let timer: ReturnType<typeof setTimeout> | undefined;
  const racers: Array<Promise<string | null>> = [
    keyringGet(parts[0]!, parts[1]!, lookupSignal),
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new OperatorError(
          `Sudo keychain lookup timed out after ${KEYCHAIN_LOOKUP_TIMEOUT_MS}ms ` +
          `for profile "${profile.name}", entry "${entry}".`,
        ));
      }, KEYCHAIN_LOOKUP_TIMEOUT_MS);
    }),
  ];
  // The native lookup may ignore its signal, so the wait itself also ends on
  // request cancellation instead of holding until the deadline.
  let onAbort: (() => void) | undefined;
  if (requestSignal) {
    racers.push(new Promise<never>((_, reject) => {
      onAbort = () => reject(new KeychainLookupCancelledError());
      if (requestSignal.aborted) onAbort();
      else requestSignal.addEventListener('abort', onAbort, { once: true });
    }));
  }
  const bounded = Promise.race(racers);

  let password: string | null;
  try {
    password = await bounded;
  } catch (err) {
    if (err instanceof KeychainLookupCancelledError) throw err;
    if (err instanceof OperatorError) throw err;
    // A backend exception may contain sensitive data; do not forward it to the client or logs.
    throw new OperatorError(`Sudo keychain lookup failed for profile "${profile.name}", entry "${entry}".`);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (onAbort && requestSignal) requestSignal.removeEventListener('abort', onAbort);
  }
  if (!password || /[\r\n\0]/.test(password)) {
    throw new OperatorError(
      `Missing or invalid sudo keychain credential for profile "${profile.name}", entry "${entry}".`,
    );
  }
  return password;
}

export async function resolveCredentials(profile: Profile): Promise<ResolvedCredentials> {
  const creds: ResolvedCredentials = {};

  const envPrefix = `SSH_MCP_${profile.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`;

  if (process.env.SSH_AUTH_SOCK && profile.auth === 'agent') {
    creds.agentSocket = process.env.SSH_AUTH_SOCK;
  }

  // Warn rather than silently walking down to a weaker credential source: a
  // profile that asked for the OS keychain and got an env var instead has a
  // different security posture than the operator configured.
  if (profile.auth === 'keychain' && !keyringGet) {
    console.error(
      `Profile "${profile.name}" requests auth = "keychain" but @napi-rs/keyring is unavailable ` +
      '(it is an optional dependency). Falling back to the remaining credential sources.',
    );
  }

  if (profile.auth === 'keychain' && profile.keychainEntry && keyringGet) {
    try {
      const [service, account] = profile.keychainEntry.split('/');
      const secret = await keyringGet(service || 'ssh-mcp', account || profile.name);
      if (secret) {
        if (profile.keyRef) {
          creds.privateKey = secret;
        } else {
          creds.password = secret;
        }
      }
    } catch (err) {
      console.error(`Keychain lookup failed for ${profile.keychainEntry}:`, err);
    }
  }

  if (process.env[`${envPrefix}_PASSWORD`]) {
    creds.password = creds.password || process.env[`${envPrefix}_PASSWORD`];
  } else if (process.env.SSH_MCP_PASSWORD) {
    creds.password = creds.password || process.env.SSH_MCP_PASSWORD;
  }

  // Keychain-backed sudo is resolved separately at execution time. Never retain an
  // environment fallback in the connection when an explicit keychain entry is configured.
  if (profile.sudoKeychainEntry === undefined) {
    if (process.env[`${envPrefix}_SUDO_PASSWORD`]) {
      creds.sudoPassword = process.env[`${envPrefix}_SUDO_PASSWORD`];
    } else if (process.env.SSH_MCP_SUDO_PASSWORD) {
      creds.sudoPassword = process.env.SSH_MCP_SUDO_PASSWORD;
    }
  }

  if (process.env[`${envPrefix}_PASSPHRASE`]) {
    creds.passphrase = process.env[`${envPrefix}_PASSPHRASE`];
  } else if (process.env.SSH_MCP_PASSPHRASE) {
    creds.passphrase = process.env.SSH_MCP_PASSPHRASE;
  }

  const keyPath = profile.keyRef || process.env[`${envPrefix}_KEY`] || process.env.SSH_MCP_KEY;
  if (keyPath && !creds.privateKey) {
    try {
      creds.privateKey = await readFile(keyFilePath(keyPath), 'utf8');
    } catch (err: any) {
      if (err.code !== 'ENOENT') throw err;
    }
    // ssh2 throws on a key it cannot decrypt before it ever asks the agent, so an
    // encrypted key with no passphrase would cost the profile the agent that holds it.
    if (creds.agentSocket && creds.privateKey && !creds.passphrase && isEncryptedWithoutPassphrase(creds.privateKey)) {
      creds.privateKey = undefined;
      console.error(
        `Profile "${profile.name}": the key ${keyPath} is encrypted and no passphrase is set, so only the SSH agent is used.`,
      );
    }
  }

  if (profile.cert && creds.privateKey) {
    const certEnv = process.env[`${envPrefix}_CERT`];
    const certPath = certEnv ? keyFilePath(certEnv) : keyPath ? certFilePath(keyPath) : undefined;
    if (certPath) {
      try {
        creds.certificate = await readFile(certPath, 'utf8');
      } catch (err: any) {
        if (err.code !== 'ENOENT') throw err;
      }
    }
  }

  if (!creds.password && !creds.privateKey && !creds.agentSocket) {
    // Naming the method the profile asked for, rather than listing all four,
    // is the difference between "fix the one you chose" and "pick whichever is
    // easiest" — and the easiest is a plaintext password in the environment.
    const asked = profile.auth;
    const why: Record<string, string> = {
      agent: 'SSH_AUTH_SOCK is unset or the agent holds no usable key',
      key: `no key was read${profile.keyRef ? ` from ${profile.keyRef}` : ' — keyRef is not set on the profile'}`,
      keychain: `the OS keychain returned nothing${profile.keychainEntry ? ` for "${profile.keychainEntry}"` : ' — keychainEntry is not set on the profile'}`,
      password: `SSH_MCP_PASSWORD and SSH_MCP_${profile.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_PASSWORD are both unset`,
    };

    throw new OperatorError(
      `No credentials resolved for profile "${profile.name}", which asks for auth = "${asked}": ${why[asked] ?? 'nothing was found'}.\n` +
      'Fix that method rather than switching to another if you can — the fallbacks are ordered by how much ' +
      'they expose. In order: an SSH agent (nothing on disk), an encrypted key with SSH_MCP_KEY, the OS ' +
      `keychain, and last a password in SSH_MCP_PASSWORD, which is readable by every process running as you.`,
    );
  }

  return creds;
}
