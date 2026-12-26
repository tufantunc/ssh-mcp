import { z } from 'zod';
import { LINE_BREAKS } from './line-breaks.js';
import { SUDO_KEYCHAIN_ENTRY_PATTERN } from './keychain-entry.js';

const authMethodSchema = z.enum(['agent', 'key', 'password', 'keychain']);
const approvalModeSchema = z.enum(['auto', 'ask-destructive', 'ask-all', 'deny', 'client-tool']);
const outputTruncationSchema = z.enum(['head', 'tail']);
const keyboardInteractiveModeSchema = z.enum(['off', 'empty', 'password']);
const commandClassSchema = z.enum(['read-only', 'safe', 'destructive', 'privileged']);

/** A profile's `connectTimeoutMs` when it sets none. */
export const DEFAULT_CONNECT_TIMEOUT_MS = 20_000;

/**
 * Role and tier names, which are free strings so operators can define their own.
 *
 * `__proto__` is excluded because merging assigns into a plain object, and that
 * assignment lands on the prototype instead of creating a key: a role by that
 * name would be accepted and then not exist. `constructor` and `prototype` are
 * excluded alongside it rather than reasoned about case by case.
 */
const RESERVED_BINDING_KEYS = ['__proto__', 'constructor', 'prototype'];
const RESERVED_KEY_MESSAGE =
  `Reserved name (${RESERVED_BINDING_KEYS.join(', ')}). Rename the role or tier.`;

/** Only the length rule. The reserved-name rule lives in `checkReservedKeys` below. */
const bindingKeySchema = z.string().min(1);

/**
 * How deep the walk goes: role -> tier -> classes.
 *
 * The schema descends exactly two levels whatever the input looks like, but this
 * function follows the *data*, so without a bound it recurses as deep as the TOML
 * nests. `smol-toml` parses ten thousand levels happily, and the resulting
 * `RangeError` escapes `loadConfigWithDigest` — `safeParse` throws rather than returning
 * `{ success: false }`, and that call sits outside the loader's try/catch — so the
 * operator got a stack trace where zod 3 printed a validation error.
 */
const MAX_BINDING_DEPTH = 2;

/**
 * The reserved-key check, run against the raw object before `z.record` sees it.
 *
 * `bindingKeySchema` alone stopped being enough at zod 4. Its record
 * implementation never hands `__proto__` to the key schema — it drops the key and
 * returns an object without it, so a config naming that role parsed *cleanly* and
 * came out empty. Measured: `Object.keys` on the parsed TOML shows `__proto__`,
 * `z.record` accepts, and the result has zero keys.
 *
 * zod 4 broke it in two separate ways, both measured. `z.record` never hands
 * `__proto__` to the key schema — it drops the key and returns an object without it.
 * And for the keys it does check, zod 4 replaces the key schema's message with its
 * own `Invalid key in record`, so neither the reserved-name text nor `min(1)`'s
 * reached the operator.
 *
 * The dropped key is not prototype pollution — zod 4 declines to write it at all,
 * which is the safe half. What was lost is the refusal, and downstream catches it
 * only when a profile uses the role: `resolvePolicyRules` throws for a role with no
 * bindings, but a binding block no profile references was dropped in silence.
 *
 * So this owns both rules outright rather than layering over the key schema. The
 * reserved-name `refine` came off `bindingKeySchema` at the same time — the pipe
 * short-circuits, so it could never run, and calling it a second layer would have
 * described something that was not there.
 *
 * `getOwnPropertyNames` and a property descriptor rather than `Object.keys` and a
 * property read. Measured, neither changes the outcome for anything this can
 * receive: `smol-toml` yields enumerable string keys, and an own `__proto__` data
 * property shadows the prototype accessor, so even a direct read returns the key.
 * They are kept because a descriptor cannot run a getter, and because whether a key
 * is enumerable is the TOML parser's decision rather than ours.
 */
function checkReservedKeys(
  value: unknown,
  ctx: z.RefinementCtx,
  prefix: (string | number)[] = [],
): void {
  if (typeof value !== 'object' || value === null) return;
  if (prefix.length >= MAX_BINDING_DEPTH) return;

  for (const key of Object.getOwnPropertyNames(value)) {
    // The path carries the ancestry, so a reserved tier names the role it sits under.
    // Reporting only the leaf pointed the operator at a top-level role that was not in
    // their file, which is the opposite of a refusal they can act on.
    const path = [...prefix, key];

    if (RESERVED_BINDING_KEYS.includes(key)) {
      ctx.addIssue({ code: 'custom', message: RESERVED_KEY_MESSAGE, path });
      // `continue` rather than `return`: a config with several bad names should hear
      // about all of them, the way the policy engine's coherence check does.
      continue;
    }
    if (key.length === 0) {
      ctx.addIssue({ code: 'custom', message: 'Role and tier names cannot be empty.', path });
      continue;
    }

    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor && typeof descriptor.value === 'object' && descriptor.value !== null) {
      checkReservedKeys(descriptor.value, ctx, path);
    }
  }
}

export const defaultsSchema = z.object({
  defaultProfile: z.string().optional(),
  // Read only if some profile sets sshConfigHost; defaults to ~/.ssh/config.
  sshConfigPath: z.string().trim().min(1).optional(),
  // Directories an ssh config Include may read from besides ~/.ssh (e.g. ~/.orbstack/ssh).
  sshConfigIncludeRoots: z.array(z.string().trim().min(1)).optional(),
  sessionMaxPerConnection: z.number().int().positive().default(5),
  // 0 = unlimited, as in commandMaxChars below: a session is then bounded only by
  // the connection, not by a clock. Needed for jobs that legitimately run for days.
  sessionIdleTimeoutMs: z.number().int().nonnegative().default(600_000),
  sessionBackgroundMaxMs: z.number().int().nonnegative().default(3_600_000),
  commandTimeoutMs: z.number().int().positive().default(60_000),
  // 0 = unlimited, matching `--maxChars=none` on the CLI. normalizeConfig()
  // maps it to Number.MAX_SAFE_INTEGER so both surfaces hand the rest of the
  // code an identical Profile.
  commandMaxChars: z.number().int().nonnegative().default(5000),
  commandMaxOutputBytes: z.number().int().positive().default(1_048_576),
  // Which end of a command's output survives commandMaxOutputBytes. "head" is the
  // historical answer and stays the default so an existing config sees no change;
  // "tail" is for log reads, where the recent lines are the ones that matter and
  // the oldest-first default made a grep look like it had finished.
  commandOutputTruncation: outputTruncationSchema.default('head'),
  connectionIdleReapMs: z.number().int().positive().default(900_000),
  // 0 = unlimited. A circuit breaker for runaway agents, not a rate limit.
  commandQuotaPerDay: z.number().int().nonnegative().default(0),
  // 0 = every destructive command prompts. Auto-approval weakens the gate, so
  // it is opt-in rather than a default convenience.
  approvalGrantTtlMs: z.number().int().nonnegative().default(0),
  approvalMode: approvalModeSchema.default('ask-destructive'),
  /**
   * Where the streaming SFTP file tools may read and write on this machine.
   *
   * No default, and deliberately not a per-profile key. It names a directory on
   * the machine running this server rather than anything about a remote host,
   * and the gate in tools/local-path.ts insists the directory be 0700 and owned
   * by this account — so an operator who has not chosen one has not consented to
   * those tools touching local disk at all. Absent, they refuse; there is no
   * spelling of it that means "anywhere".
   */
  transferRoot: z.string().optional(),
  // 256 MiB. Also a disk-usage bound on `transferRoot`, because a download is
  // staged there as a `.part` before it is published, so the cap is how much a
  // single call can put in a directory the operator may not be watching.
  //
  // Bounded above at MAX_SAFE_INTEGER because `assertBounds` in ssh/sftp.ts
  // refuses anything larger. Without that bound here, a config naming a bigger
  // number started cleanly and then failed every transfer at call time — the
  // "accepted by the schema but never applied" shape this file's other comments
  // exist to prevent, moved one layer down.
  transferMaxBytes: z.number().int().positive().max(Number.MAX_SAFE_INTEGER).default(268_435_456),
  // An *idle* budget, not a wall-clock one: it bounds one metadata round-trip,
  // or one stretch of the copy with no bytes moving, and is re-armed on progress
  // (see TransferBounds in ssh/sftp.ts). That is what lets a slow-but-live
  // transfer of a large file survive a generous byte cap, so the two do not have
  // to be divided into each other to check they are coherent (#206). It does not
  // make a stall cheaper to notice: a channel that stops delivering still costs
  // one full window, which at this default is five minutes.
  //
  // Capped at 2^31-1, the largest delay `setTimeout` honours — Node clamps a
  // larger one to 1ms, so every step would fail immediately while quoting the
  // value the operator asked for.
  transferTimeoutMs: z.number().int().positive().max(2_147_483_647).default(300_000),
}).strict();

export const profileSchema = z.object({
  name: z.string().min(1),
  description: z.string().refine(
    (text) => !LINE_BREAKS.test(text),
    'description must be a single line',
  ).optional(),
  host: z.string().min(1),
  port: z.number().int().min(1).max(65535).default(22),
  user: z.string().min(1),
  auth: authMethodSchema.default('agent'),
  keyRef: z.string().optional(),
  keychainEntry: z.string().optional(),
  sshConfigHost: z.string().trim().min(1, 'sshConfigHost cannot be empty').optional(),
  // The shared strict parser's pattern, so the schema and the sudo lookup can
  // never disagree about what a valid entry is.
  sudoKeychainEntry: z.string().regex(
    SUDO_KEYCHAIN_ENTRY_PATTERN,
    'sudoKeychainEntry must be a service/account pair without whitespace',
  ).optional(),
  via: z.string().optional(),
  // Drives the role-binding tier. Without it the tier is guessed from the
  // profile name, and an unrecognised name resolves to the strictest tier.
  group: z.string().optional(),
  workdir: z.string().optional(),
  // `.trim().min(1)` rather than a bare string. `trustedHostKey = ""` passed
  // validation and then did nothing: the old gate in connection.ts tested it for
  // truthiness, so an empty pin was silently inert and the operator who wrote the
  // line believed they were pinned. A blank pin is always a mistake, and a loud
  // one at startup beats a profile that quietly verifies nothing. The trim is for
  // the same reason in the other direction — the comparison against a fingerprint
  // is exact, so a trailing newline from a heredoc or an editor refused every
  // key with no hint as to why.
  trustedHostKey: z.string().trim().min(1, 'trustedHostKey cannot be empty').optional(),
  tty: z.boolean().default(false),
  role: z.string().default('operator'),
  readOnly: z.boolean().default(false),
  cert: z.boolean().default(false),
  // Opt-in: 'off' unless set, so a profile that does not need it never sends an extra attempt to
  // a server that counts failed logins. See Profile.keyboardInteractive.
  //
  // Both fields below take their default here rather than being left optional, like tty/cert:
  // a profile that writes the default out and one that leaves it unset must compare equal on a
  // config reload, or adding `keyboardInteractive = "off"` would close a live connection.
  keyboardInteractive: keyboardInteractiveModeSchema.default('off'),
  // Per profile rather than in [defaults]: how long a login takes is a property of the host.
  // Bounded on both sides, like --opaTimeoutMs. Under a second no real login completes. Over ten
  // minutes, a host that accepts the TCP connection and then stalls holds every call to this
  // profile that long, and every call to a profile that uses it as a bastion: they all wait on
  // the one connect in flight.
  connectTimeoutMs: z.number().int().min(1_000).max(600_000).default(DEFAULT_CONNECT_TIMEOUT_MS),
  // A schema-level default rather than a [defaults] entry, like tty/readOnly/cert
  // above: which hosts an operator trusts with the announcement is a property of
  // the individual host, not something worth setting globally and overriding per
  // profile. Defaults to true — the announcement is the feature; the switch is for
  // the host you do not control.
  announceAgent: z.boolean().default(true),
  // Off by default. Forwarding the agent lets the remote host ask it to sign,
  // which is required for sudo via the agent and is not something to grant to
  // every host an operator lists. auth = "agent" is checked below: without an
  // agent there is nothing to forward, and ssh2 refuses the combination.
  forwardAgent: z.boolean().default(false),
  // Left optional on purpose: normalizeConfig() fills these from [defaults], and
  // a schema-level .default() would make "user omitted it" indistinguishable
  // from "user set the default value", silently shadowing [defaults].
  timeout: z.number().int().positive().optional(),
  // 0 = unlimited, as in [defaults].commandMaxChars above.
  maxChars: z.number().int().nonnegative().optional(),
  maxOutputBytes: z.number().int().positive().optional(),
  // Optional like the other per-profile overrides; normalizeConfig() fills it from
  // [defaults].commandOutputTruncation, so "omitted" stays distinguishable.
  outputTruncation: outputTruncationSchema.optional(),
  approvalPolicy: approvalModeSchema.optional(),
  sessionMaxPerConnection: z.number().int().positive().optional(),
  sessionIdleTimeoutMs: z.number().int().nonnegative().optional(),
  sessionBackgroundMaxMs: z.number().int().nonnegative().optional(),
  commandQuotaPerDay: z.number().int().nonnegative().optional(),
  // Per-profile, unlike transferRoot: how large a transfer may be, and how long
  // a silent wire is tolerated, are properties of the link to that host. Same
  // upper bounds as [defaults], for the same reason.
  transferMaxBytes: z.number().int().positive().max(Number.MAX_SAFE_INTEGER).optional(),
  transferTimeoutMs: z.number().int().positive().max(2_147_483_647).optional(),
}).strict().superRefine((profile, ctx) => {
  if (profile.forwardAgent && profile.auth !== 'agent') {
    ctx.addIssue({
      code: 'custom',
      path: ['forwardAgent'],
      message: 'forwardAgent requires auth = "agent"',
    });
  }
});

/**
 * Overrides merged over the compiled-in DEFAULT_RULES at startup.
 *
 * `roleBindings` is keyed role → host group → command classes, and the group
 * key is a free string on purpose: a config that defines its own tier makes
 * `group = "tier-1"` on a profile resolve to that tier instead of falling back
 * to the strictest one.
 *
 * Command classes are validated against the enum rather than accepted as free
 * strings, so `priviledged` fails at load instead of parsing to a grant of
 * nothing, which reads at runtime exactly like a policy decision.
 *
 * `allowlist` is deliberately absent: PolicyRules declares the field but no
 * code reads it, so accepting it here would document a key that does nothing.
 */
export const policySchema = z.object({
  roleBindings: z.unknown()
    .superRefine(checkReservedKeys)
    .pipe(z.record(
      bindingKeySchema,
      z.record(bindingKeySchema, z.array(commandClassSchema)),
    ))
    .optional(),
  denylist: z.array(z.string()).optional(),
}).strict();

// .strict() on the root as well: without it an unknown section (a typo, or a
// key from a newer version) parses cleanly and is dropped with no warning, so
// the operator gets a clean startup and none of the behaviour they configured.
export const configSchema = z.object({
  defaults: defaultsSchema.prefault({}),
  profiles: z.array(profileSchema).min(1),
  policy: policySchema.optional(),
}).strict();

export type RawDefaults = z.infer<typeof defaultsSchema>;
export type RawProfile = z.infer<typeof profileSchema>;
export type RawPolicy = z.infer<typeof policySchema>;
export type RawConfig = z.infer<typeof configSchema>;
