import { OperatorError } from '../errors.js';

/**
 * Optional native LongMemory adapter.
 *
 * `longmemory` is an optional dependency (see package.json), ESM-only and
 * requires Node.js 20 or newer. This module does not load it at import time:
 * `createLongMemoryProvider` resolves it with a dynamic import only after a
 * caller opts in with `enabled: true`, so the default server path and every
 * existing provider are untouched.
 *
 * Setup:
 *
 *     npm install longmemory@^2.1.6
 *
 * The in-memory form (`createMemory()`, the default) needs no service or
 * network endpoint. The persistent form uses `{ store: 'sqlite', db_path,
 * tenant_id, user_id }`; its native SQLite binding is built by a normal
 * install, so an install that skipped lifecycle scripts cannot use it.
 *
 * Only the verified longmemory@2.1.6 surface is used here: `createMemory`,
 * `ingest({ user_id, text })`, `recall({ text, mode: 'strict' })` and `close`.
 */

export type LongMemoryStore = 'sqlite';

/** The `createMemory` option keys verified for longmemory@2.1.6. */
export interface LongMemoryOptions {
  store?: LongMemoryStore;
  db_path?: string;
  tenant_id?: string;
  user_id?: string;
}

export interface LongMemoryProviderConfig extends LongMemoryOptions {
  /** Explicit opt-in; false by default, so importing this module changes nothing. */
  enabled?: boolean;
}

export interface LongMemoryIngestInput {
  /** Required by the SDK; the memory is recorded under this user. */
  user_id: string;
  text: string;
}

export interface LongMemoryRecallInput {
  text: string;
  /** The verified strict mode; when omitted the SDK applies its own default. */
  mode?: 'strict';
}

export interface LongMemoryProvider {
  ingest(input: LongMemoryIngestInput): Promise<unknown>;
  recall(input: LongMemoryRecallInput): Promise<unknown>;
  close(): Promise<void>;
}

interface LongMemoryModule {
  createMemory(options?: LongMemoryOptions): Promise<LongMemoryProvider>;
}

const SDK_PACKAGE = 'longmemory@2.1.6';

export function isLongMemoryEnabled(
  config: Pick<LongMemoryProviderConfig, 'enabled'> = {},
): boolean {
  return config.enabled === true;
}

/** Load the optional package, turning an absent install into an actionable error. */
export async function loadLongMemoryModule(): Promise<LongMemoryModule> {
  let module: unknown;
  try {
    // @ts-ignore — optional dependency, may not be installed
    module = await import('longmemory');
  } catch {
    throw new OperatorError(
      `LongMemory is unavailable. Install the optional dependency with ` +
      `\`npm install ${SDK_PACKAGE}\` (Node.js 20 or newer).`,
    );
  }
  const candidate = module as Partial<LongMemoryModule> | null;
  if (!candidate || typeof candidate.createMemory !== 'function') {
    throw new OperatorError(
      `The installed longmemory package does not export createMemory(); ${SDK_PACKAGE} is required.`,
    );
  }
  return candidate as LongMemoryModule;
}

function createMemoryOptions(config: LongMemoryProviderConfig): LongMemoryOptions {
  const options: LongMemoryOptions = {};
  if (config.store !== undefined) options.store = config.store;
  if (config.db_path !== undefined) options.db_path = config.db_path;
  if (config.tenant_id !== undefined) options.tenant_id = config.tenant_id;
  if (config.user_id !== undefined) options.user_id = config.user_id;
  return options;
}

/**
 * Create the optional provider, or `null` when the caller has not opted in.
 * The package is imported only after the opt-in check, so disabled callers
 * never load it.
 */
export async function createLongMemoryProvider(
  config: LongMemoryProviderConfig = {},
): Promise<LongMemoryProvider | null> {
  if (!isLongMemoryEnabled(config)) return null;
  const module = await loadLongMemoryModule();
  return module.createMemory(createMemoryOptions(config));
}
