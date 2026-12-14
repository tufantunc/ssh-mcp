import { createHash, randomBytes, randomUUID } from 'node:crypto';
import {
  CLIENT_CAPABILITIES_META_KEY,
  PROTOCOL_VERSION_META_KEY,
  createRequestStateCodec,
  type RequestStateCodec,
  type ServerContext,
} from '@modelcontextprotocol/server';

/**
 * The protocol revision this module understands as "modern".
 *
 * Revision identifiers are ISO dates, so lexicographic comparison orders them
 * chronologically; a later revision needs no change here.
 */
export const MODERN_PROTOCOL_VERSION = '2026-07-28';

/**
 * How long an approval may stay pending, and therefore how long a client has to
 * answer. `APPROVAL_TIMEOUT_MS` in `elicitation.ts` is derived from it, so the
 * 2025-era push prompt gets the same ten minutes.
 */
export const APPROVAL_STATE_TTL_SECONDS = 600;

/**
 * How many approvals may be pending at once in one process.
 *
 * A bound rather than an unbounded map, for the same reason the HTTP session
 * table has one: a client that asks for approval and never comes back must not
 * grow memory without limit. At the cap a new prompt is refused rather than an
 * already-open prompt being evicted — silently invalidating a question someone
 * is looking at is worse than telling the caller to retry shortly.
 */
export const MAX_PENDING_APPROVALS = 1024;

/**
 * What an approval is for. Every field is part of the requestState binding, so
 * a retry that changes any of them gets a new prompt instead of the earlier
 * answer.
 *
 * `command` is the string the user was shown (after sanitize/wrap), which for
 * the upload tools already carries the byte count and SHA-256 of the content.
 * `extra` carries execution flags the prompt does not show (`tty`, `ttlMs`).
 */
export interface ApprovalFingerprint {
  tool: string;
  profile: string;
  command: string;
  resource: unknown;
  /** The SSH session name, where the tool takes one. Modern HTTP has no MCP session. */
  session?: string;
  extra?: Record<string, unknown>;
}

export type ApprovalStatePayload = { n: string };

export type ApprovalConsumeResult =
  | { outcome: 'ok' }
  | { outcome: 'missing' }
  | { outcome: 'mismatch' }
  | { outcome: 'generation' };

/**
 * Whether this request was made under the 2026-07-28 revision.
 *
 * The per-request `_meta` envelope is the wire-level marker: it is absent on a
 * 2025-era connection and carries the revision on a modern request. The
 * deprecated `getNegotiatedProtocolVersion()` would answer for an instance,
 * not for the request, and a per-request HTTP instance never sees `initialize`.
 */
export function isModernRequest(ctx: ServerContext | undefined): boolean {
  const envelope = ctx?.mcpReq?.envelope as Record<string, unknown> | undefined;
  const version = envelope?.[PROTOCOL_VERSION_META_KEY];
  return typeof version === 'string' && version >= MODERN_PROTOCOL_VERSION;
}

/**
 * Whether the request's envelope declares form elicitation.
 *
 * The SDK checks this only after the handler has returned `input_required`, and
 * then replaces that result with a `-32021` protocol error. By then the gate has
 * minted a state nobody can answer and audited a pending round that never
 * reaches the client. Checking the envelope first refuses with the audited
 * `APPROVAL_UNAVAILABLE` instead.
 *
 * An empty `elicitation: {}` means form support (backwards compatibility); a
 * capability that declares only `url` does not.
 */
export function declaresFormElicitation(ctx: ServerContext | undefined): boolean {
  const envelope = ctx?.mcpReq?.envelope as Record<string, unknown> | undefined;
  const capabilities = envelope?.[CLIENT_CAPABILITIES_META_KEY] as
    | { elicitation?: Record<string, unknown> }
    | undefined;
  const elicitation = capabilities?.elicitation;
  if (!elicitation) return false;
  // As the SDK reads it: with neither `form` nor `url`, the empty/legacy
  // capability means form support (an `applyDefaults`-only object is the same
  // case), and a URL-only capability does not cover a form prompt. One
  // difference: the SDK counts any present `form` member as declared, while
  // `form: null` is refused here, because null is not a declaration.
  if (elicitation.form !== undefined) return elicitation.form !== null;
  return elicitation.url === undefined;
}

/**
 * The approval state of one process: a signed nonce per pending prompt, plus
 * the fingerprint it was minted for.
 *
 * The state handed to the client is only the nonce, HMAC-signed with a
 * per-process key and bound to the request method and the authenticated
 * principal. The fingerprint — tool, profile, command as shown, resource and
 * the execution flags — stays on the server, so nothing about the command is
 * on the wire and the client cannot alter what it is approving.
 *
 * The key is per process: a restart or a second instance behind a load
 * balancer invalidates pending approvals. That fails closed, which is the
 * intended direction.
 */
export class ApprovalState {
  private readonly codec: RequestStateCodec<ApprovalStatePayload>;
  private readonly pending = new Map<
    string,
    { fingerprint: string; generation: number; expiresAt: number }
  >();

  constructor(key: Buffer = randomBytes(32), private readonly maxPending = MAX_PENDING_APPROVALS) {
    this.codec = createRequestStateCodec<ApprovalStatePayload>({
      key,
      ttlSeconds: APPROVAL_STATE_TTL_SECONDS,
      // The spec's user-binding requirement: over HTTP the principal is the
      // bearer token the request authenticated with; stdio has a single client
      // and binds to the method only. The codec stores an HMAC of this value,
      // not the value itself.
      bind: (ctx) => `${ctx.mcpReq.method}\0${principalOf(ctx)}`,
    });
  }

  /** Drop-in for `ServerOptions.requestState.verify`. */
  verify = (state: string, ctx: ServerContext): Promise<ApprovalStatePayload> =>
    this.codec.verify(state, ctx);

  /** Number of approvals waiting for an answer; exposed for tests and diagnostics. */
  get pendingCount(): number {
    this.prune(Date.now());
    return this.pending.size;
  }

  /** The configured cap on pending approvals (1024 unless a test lowered it). */
  get capacity(): number {
    return this.maxPending;
  }

  /**
   * Record a pending approval and return the signed state to hand to the
   * client, or `undefined` when the pending table is full.
   */
  async mint(
    fingerprint: ApprovalFingerprint,
    generation: number,
    ctx: ServerContext,
  ): Promise<string | undefined> {
    const now = Date.now();
    this.prune(now);
    if (this.pending.size >= this.maxPending) return undefined;

    const nonce = randomUUID();
    this.pending.set(nonce, {
      fingerprint: fingerprintOf(fingerprint),
      generation,
      expiresAt: now + APPROVAL_STATE_TTL_SECONDS * 1000,
    });
    return this.codec.mint({ n: nonce }, ctx);
  }

  /**
   * Consume the nonce if it is still valid and was minted for this exact call
   * under this config generation.
   *
   * A fingerprint mismatch leaves the entry in place: it still approves the
   * call it was minted for, while the caller is asking about a different one.
   * Everything else removes it, so an answer is single-use.
   */
  consume(
    nonce: string,
    fingerprint: ApprovalFingerprint,
    generation: number,
  ): ApprovalConsumeResult {
    const entry = this.pending.get(nonce);
    if (!entry) return { outcome: 'missing' };
    if (entry.expiresAt <= Date.now()) {
      this.pending.delete(nonce);
      return { outcome: 'missing' };
    }
    if (entry.generation !== generation) {
      this.pending.delete(nonce);
      return { outcome: 'generation' };
    }
    if (entry.fingerprint !== fingerprintOf(fingerprint)) {
      return { outcome: 'mismatch' };
    }
    this.pending.delete(nonce);
    return { outcome: 'ok' };
  }

  private prune(now: number): void {
    for (const [nonce, entry] of this.pending) {
      if (entry.expiresAt <= now) this.pending.delete(nonce);
    }
  }
}

/** The principal a request authenticated as, as a fixed-length hash. */
function principalOf(ctx: ServerContext): string {
  const token = ctx.http?.authInfo?.token;
  if (!token) return '';
  return createHash('sha256').update(token).digest('hex');
}

/** A stable digest of the exact call, so key order and omitted fields cannot matter. */
export function fingerprintOf(fingerprint: ApprovalFingerprint): string {
  return createHash('sha256').update(canonicalJson(fingerprint)).digest('hex');
}

function canonicalJson(value: unknown): string {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const object = value as Record<string, unknown>;
  const keys = Object.keys(object).sort();
  return `{${keys
    .filter((key) => object[key] !== undefined)
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(object[key])}`)
    .join(',')}}`;
}
