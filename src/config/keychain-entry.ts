/**
 * The `service/account` keychain spec, parsed in one place for every consumer:
 * the sudo config schema, the sudo credential lookup and the legacy SSH-auth
 * keychain path. The two modes differ deliberately and are tested against the
 * pre-#353 behaviour (baseline 25436a0):
 *
 * - strict (sudo): exactly one `/`, both sides nonempty, no whitespace. The
 *   config schema rejects anything else, and the lookup refuses it too.
 * - legacy-tolerant (SSH auth): the historical split the SSH-auth path has
 *   always done — take the first two components, default a missing service to
 *   `ssh-mcp` and a missing account to the profile name, ignore extra parts.
 */

/** The strict sudo format: a nonempty `service/account` pair without whitespace. */
export const SUDO_KEYCHAIN_ENTRY_PATTERN = /^[^/\s]+\/[^/\s]+$/;

export interface KeychainEntryParts {
  service: string;
  account: string;
}

function splitKeychainEntry(entry: string): KeychainEntryParts {
  const [service = '', account = ''] = entry.split('/');
  return { service, account };
}

/**
 * Strict parse for the sudo path: `null` unless the spec is exactly one
 * `service/account` pair with both sides nonempty and whitespace-free. The
 * returned parts are the two components verbatim.
 */
export function parseStrictKeychainEntry(entry: string): KeychainEntryParts | null {
  if (!SUDO_KEYCHAIN_ENTRY_PATTERN.test(entry)) return null;
  return splitKeychainEntry(entry);
}

/**
 * Legacy-tolerant parse for the SSH-auth keychain path, matching the historical
 * behaviour exactly: split on `/`, take the first two components, a missing or
 * empty service defaults to `ssh-mcp`, a missing or empty account defaults to
 * `fallbackAccount` (the profile name), and any further components are ignored.
 */
export function parseLegacyKeychainEntry(entry: string, fallbackAccount: string): KeychainEntryParts {
  const { service, account } = splitKeychainEntry(entry);
  return { service: service || 'ssh-mcp', account: account || fallbackAccount };
}
