import { describe, it, expect } from 'vitest';
import { spawn } from 'child_process';
import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { SERVER_ENTRY, serverBuilt } from './harness.js';

/**
 * An unconfigured server must still be able to say what it is — and must still refuse to
 * do anything.
 *
 * Measured before this change, against the published image and the built entry point
 * alike: `initialize` and `tools/list` drew **no JSON-RPC response at all** — the process
 * exited on the config check first, printing the config error to stderr. So every MCP
 * directory and every client "add this server" flow saw a crash rather than a tool list.
 * Glama's listing is the visible consequence: it reports the server as one that "cannot be
 * installed" and leaves quality ungraded.
 *
 * This drives the real binary over stdio rather than importing anything, because the thing
 * under test is what an outside harness gets, and the failure was in the process lifecycle
 * rather than in any function. It uses the harness's entry point and build guard so a
 * missing build fails by name rather than as a mysterious missing reply.
 *
 * The refusal half is here rather than only in the unit tests for a reason found in
 * review: `getProfile` tested in isolation proves nothing about a tool call, and the one
 * tool that did not reach `getProfile` — `list-connections` — was answering an
 * unconfigured server with a blank success while three pieces of shipped prose claimed
 * every tool call was refused.
 */

/** The complete registered set. A reduced list would mean the config had leaked into the metadata. */
const TOOL_COUNT = 16;

/**
 * Every tool description, as a client receives it.
 *
 * A description is what the model reads when deciding whether and how to call a
 * tool, and `run-command` and `privileged-command` execute on a remote host — so
 * their wording is part of the approval surface, not documentation about it. MCP
 * clients ask a user to approve a server once and never re-check, which means a
 * reword can change how a remote shell gets driven for someone who approved
 * months ago, with nothing surfacing it (#214, raised from #193).
 *
 * Written out rather than compared against TOOL_DESCRIPTIONS, which would only
 * assert the source equals itself. Updating this table is the point: it makes a
 * reword a deliberate act, and leaves one file that records what the server
 * actually told the model.
 */
const TOOL_DESCRIPTIONS: Record<string, string> = {
  "list-connections": "List all configured SSH profiles and their connection status. Use this to discover available hosts before running commands.",
  "list-sessions": "List active sessions for a given SSH profile.",
  "open-session": "Open a named session on a remote host. Use type=\"interactive\" for stateful shell (CWD/env persists between commands) or type=\"background\" for long-running processes. A background session returns as soon as its command has started, without waiting for it to finish: to start the same action on several profiles at nearly the same time, open one background session per profile back to back. A background session is removed as soon as its command exits, and its output with it, so read-session-output sees output only while the command is still running: check the outcome of a short command with a separate command afterwards.",
  "close-session": "Close a named session. A background session's command is signalled on the host (INT, then TERM, then KILL) before its channel is dropped; an interactive session's shell is ended. The response says so if the command could not be signalled or had not stopped in time.",
  "read-session-output": "Read recent output from a background session (e.g., tail -f logs).",
  "read-command": "Execute a READ-ONLY command from an allowlist (ls, cat, grep, find, stat, df, etc.). This tool does NOT modify the system. Prefer this tool for all read operations. Single-line only: a command containing a line break is refused, so upload a multi-line script with sftp-upload and run it by path.",
  "run-command": "Execute an arbitrary shell command on the remote server. May modify the system. Commands classified destructive or privileged go through the approval gate; approvalPolicy on the profile decides whether that is a prompt, an automatic allow, or a refusal. Single-line only: a command containing a line break is refused, so upload a multi-line script with sftp-upload and run it by path. It waits for the command to finish, and clients may run calls to a tool that is not read-only one at a time even when they are sent together; to start a command on several profiles at once, use open-session with type=\"background\".",
  "destructive-command": "Execute a shell command on a profile with approvalPolicy = \"client-tool\", where calling this tool is the approval: the MCP client asks the user before the call runs. Use it when run-command refuses a destructive or privileged command with APPROVAL_VIA_TOOL; it takes the same arguments. On a profile with any other approvalPolicy it runs nothing and points back at run-command (CLIENT_TOOL_ONLY). Single-line only: a command containing a line break is refused, so upload a multi-line script with sftp-upload and run it by path.",
  "privileged-command": "Execute a command with sudo elevation. Goes through the approval gate; approvalPolicy on the profile decides whether that is a prompt, an automatic allow, or a refusal. The sudo password is piped via stdin for the prompt only (never visible in process list); the command itself runs with stdin at /dev/null, so it can never read the password back. Single-line only: a command containing a line break is refused, so upload a multi-line script with sftp-upload and run it by path.",
  "sftp-upload": "Upload a file to the remote server via SFTP (secure file transfer, not shell-based). Replaces an existing file at that path unconditionally — there is no overwrite flag and no way to require a new destination.",
  "sftp-download": "Read a remote text file via SFTP, decoded as UTF-8, with secrets redacted. If the file is not plain UTF-8 text, bytes that are not UTF-8 come back as U+FFFD and the result ends with a note saying so. Use sftp-download-file for a byte-exact copy of a binary file.",
  "sftp-list": "List a remote directory over SFTP, with a bounded number of entries and a bounded response size. Read-only.",
  "sftp-upload-file": "Upload a local file to the remote host over SFTP, streaming it without passing the contents through model context. The local file must be inside the transferRoot directory the operator configured; without that setting this tool refuses. Use this for binary or large files; use sftp-upload for short text you already have.",
  "sftp-download-file": "Download a remote file to local disk over SFTP, streaming it without passing the contents through model context. The destination must be inside the transferRoot directory the operator configured; without that setting this tool refuses. Use this for binary or large files; use sftp-download when you need to read the contents.",
  "signal-process": "Send a signal (INT, TERM, KILL) to a remote process by PID.",
  "reload-config": "Report or reload the server's config file. action=\"status\" (the default) shows the config path, when it was loaded, the sha256 of its bytes and the result of the last reload; never the contents. action=\"reload\" re-reads the file, validates it exactly as startup does, and applies it only if every check passes; a refused reload changes nothing. Command-line flags are never reloaded. Applying closes connections, with their sessions, whose profile was removed or whose connection fields changed, and clears approval grants.",
};

interface Probe { stdout: string; stderr: string; replies: any[] }

/**
 * Speak JSON-RPC lines to the built server with nothing configured anywhere, and collect the replies.
 *
 * `closeStdin` ends the pipe right after the last request instead of holding it open,
 * the way `printf ... | ssh-mcp` and the CI image smoke test drive it.
 */
async function introspect(
  extra: object[] = [],
  { closeStdin = false, legacyHandshake = true } = {},
): Promise<Probe> {
  const home = await mkdtemp(join(tmpdir(), 'ssh-mcp-introspect-'));
  try {
    // The suite runs under SSH_MCP_DISABLE_MAIN=1, which the child would inherit —
    // main() would never run and the server would never start.
    const { SSH_MCP_DISABLE_MAIN: _omit, ...env } = process.env;
    const child = spawn('node', [SERVER_ENTRY], {
      env: {
        ...(env as NodeJS.ProcessEnv),
        // Point every config lookup at an empty directory: this is the "nothing
        // configured anywhere" case, not a broken config.
        HOME: home,
        USERPROFILE: home,
        XDG_CONFIG_HOME: join(home, '.config'),
        APPDATA: home,
      },
    });

    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d.toString(); });
    child.stderr.on('data', (d) => { stderr += d.toString(); });

    if (legacyHandshake) {
      child.stdin.write(
        `${JSON.stringify({
          jsonrpc: '2.0', id: 1, method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'probe', version: '0' } },
        })}\n`,
      );
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })}\n`);
    }
    for (const req of extra) child.stdin.write(`${JSON.stringify(req)}\n`);
    if (closeStdin) child.stdin.end();

    await new Promise<number | null>((resolve) => {
      // The server holds stdio open, so it is stopped rather than waited for.
      const timer = setTimeout(() => { child.kill('SIGTERM'); }, 4000);
      child.on('close', (c) => { clearTimeout(timer); resolve(c); });
    });
    return { stdout, stderr, replies: stdout.split('\n').filter(Boolean).map((l) => JSON.parse(l)) };
  } finally {
    await rm(home, { recursive: true, force: true });
  }
}

/** A `tools/call` request for a tool that needs no live host to be refused. */
const call = (id: number, name: string, args: object = {}) =>
  ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } });

/** The per-request `_meta` envelope a 2026-07-28 request has to carry. */
const MODERN_META = {
  'io.modelcontextprotocol/protocolVersion': '2026-07-28',
  'io.modelcontextprotocol/clientInfo': { name: 'probe', version: '0' },
  'io.modelcontextprotocol/clientCapabilities': { elicitation: {} },
};
const modern = (id: number, method: string, params: object = {}) =>
  ({ jsonrpc: '2.0', id, method, params: { ...params, _meta: MODERN_META } });

describe.skipIf(!serverBuilt)('introspection without a config', () => {
  it('answers initialize and lists every tool', async () => {
    const { stderr, replies } = await introspect();

    const init = replies.find((r) => r.id === 1);
    expect(init?.result?.serverInfo?.name, `no initialize reply. stderr: ${stderr}`).toBe('SSH MCP Server');

    const tools = replies.find((r) => r.id === 2);
    // Every registered tool, not a reduced set: the definitions are static metadata, and
    // what the config decides is what they may reach. Pinned to the exact count, because
    // "more than zero" would not have caught a set that quietly shrank.
    expect(tools?.result?.tools, `no tools/list reply. stderr: ${stderr}`).toHaveLength(TOOL_COUNT);
    expect(tools.result.tools.map((t: { name: string }) => t.name)).toContain('run-command');
  }, 30000);

  /**
   * A connection that opened with `initialize` is pinned to the 2025 era, and
   * that connection has no modern surface: `server/discover` is Method not found.
   * The modern opening is a different handshake; see the next test.
   */
  it('does not answer server/discover on a 2025-era connection', async () => {
    const { stderr, replies } = await introspect([
      { jsonrpc: '2.0', id: 3, method: 'server/discover', params: {} },
    ]);

    const discover = replies.find((r) => r.id === 3);
    expect(discover, `no server/discover reply. stderr: ${stderr}`).toBeDefined();
    expect(discover.error?.code).toBe(-32601);
  }, 30000);

  it('offers 2026-07-28 to a modern opening, and serves tools/list on it', async () => {
    const { stderr, replies } = await introspect(
      [modern(1, 'server/discover'), modern(2, 'tools/list')],
      { legacyHandshake: false },
    );

    const discover = replies.find((r) => r.id === 1);
    expect(discover, `no server/discover reply. stderr: ${stderr}`).toBeDefined();
    expect(discover.result?.supportedVersions).toContain('2026-07-28');
    expect(discover.result?.capabilities?.tools).toBeDefined();

    const tools = replies.find((r) => r.id === 2);
    expect(tools, `no tools/list reply. stderr: ${stderr}`).toBeDefined();
    expect(tools.result?.tools).toHaveLength(TOOL_COUNT);
  }, 30000);

  it('answers a modern request already read when stdin closes', async () => {
    // The same drain the 2025 path relies on: the transport never sees EOF, the
    // process waits for requests it has read before it cleans up.
    const { stderr, replies } = await introspect(
      [
        modern(1, 'server/discover'),
        modern(2, 'tools/list'),
        modern(3, 'tools/call', { name: 'nope', arguments: {} }),
      ],
      { legacyHandshake: false, closeStdin: true },
    );

    const reply = replies.find((r) => r.id === 3);
    expect(reply, `no tools/call reply before EOF. stderr: ${stderr}`).toBeDefined();
    expect(reply.error?.code).toBe(-32602);
  }, 30000);

  it('answers an unknown tool with a JSON-RPC error, not a tool result', async () => {
    // A v2 change, documented in the changeset: v1 answered `isError: true` with the text
    // "MCP error -32602: Tool nope not found". The 2025-11-25 spec makes an unknown tool a
    // protocol error, and the v2 SDK raises it before any handler of ours runs.
    const { stderr, replies } = await introspect([call(3, 'nope')]);
    const reply = replies.find((r) => r.id === 3);
    expect(reply, `no reply. stderr: ${stderr}`).toBeDefined();
    expect(reply.result).toBeUndefined();
    expect(reply.error).toEqual({ code: -32602, message: 'Tool nope not found' });
  }, 30000);

  it('serves 2020-12 input schemas and no execution block, on the wire', async () => {
    // The other documented `tools/list` change. Asserted on the raw JSON here because the
    // client SDK in the unit harness parses the list before a test can see it.
    const { stderr, replies } = await introspect();
    const tools = replies.find((r) => r.id === 2)?.result?.tools as Record<string, any>[] | undefined;
    expect(tools, `no tools/list reply. stderr: ${stderr}`).toHaveLength(TOOL_COUNT);
    for (const t of tools!) {
      expect(t.inputSchema.$schema, t.name).toBe('https://json-schema.org/draft/2020-12/schema');
      expect(Object.keys(t), t.name).not.toContain('execution');
    }
  }, 30000);

  it('serves the exact descriptions it is supposed to', async () => {
    const { stderr, replies } = await introspect();
    const tools = replies.find((r) => r.id === 2)?.result?.tools as
      | { name: string; description: string }[]
      | undefined;
    expect(tools, `no tools/list reply. stderr: ${stderr}`).toBeDefined();

    // Asserted as one object rather than per tool, so a failure shows every
    // difference at once instead of stopping at the first.
    const served = Object.fromEntries(tools!.map((t) => [t.name, t.description]));
    expect(served).toEqual(TOOL_DESCRIPTIONS);
  }, 30000);

  it('refuses a real tool call, naming the platform config path', async () => {
    const { stderr, replies } = await introspect([call(3, 'run-command', { command: 'echo hi' })]);

    const refusal = replies.find((r) => r.id === 3);
    expect(refusal, `no tools/call reply. stderr: ${stderr}`).toBeDefined();
    expect(refusal.result?.isError).toBe(true);
    expect(JSON.stringify(refusal.result.content)).toMatch(/No config file found and missing required --host\/--user/);
  }, 30000);

  it('answers every request written before stdin closes', async () => {
    // A pipe-driven client writes its requests and closes stdin at once. The v1 transport
    // never watched stdin for EOF, so the process answered what it had read before the
    // EOF cleanup exited it. The v2 transport closes itself on EOF and drops whatever is
    // still in flight: on the first v2 head the tool call here drew no reply at all, and
    // the Docker image smoke test failed on exactly that.
    const { stderr, replies } = await introspect(
      [call(3, 'run-command', { command: 'echo hi' })],
      { closeStdin: true },
    );

    expect(replies.map((r) => r.id).sort(), `stderr: ${stderr}`).toEqual([1, 2, 3]);
    expect(replies.find((r) => r.id === 3).result?.isError).toBe(true);
  }, 30000);

  it('exits when its stdout goes away, rather than staying up deaf', async () => {
    // The transport closes itself on a stdout write error. Nothing used to follow: the
    // process kept running, answering nobody and holding whatever SSH connections it had,
    // until stdin ended. stdin is held open here, so only the stdout path can end it.
    const home = await mkdtemp(join(tmpdir(), 'ssh-mcp-introspect-'));
    try {
      const { SSH_MCP_DISABLE_MAIN: _omit, ...env } = process.env;
      const child = spawn('node', [SERVER_ENTRY], {
        env: { ...(env as NodeJS.ProcessEnv), HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, '.config'), APPDATA: home },
        stdio: ['pipe', 'pipe', 'ignore'],
      });
      const exited = new Promise<boolean>((resolve) => {
        const timer = setTimeout(() => { child.kill('SIGKILL'); resolve(false); }, 10_000);
        child.on('close', () => { clearTimeout(timer); resolve(true); });
      });
      // Wait for it to answer once, so it is serving; then take its stdout away and give
      // it something else to answer.
      const answered = new Promise((r) => child.stdout.once('data', r));
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })}\n`);
      await answered;
      child.stdout.destroy();
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })}\n`);
      expect(await exited).toBe(true);
      child.stdin.destroy();
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  }, 30000);

  it('refuses list-connections too, rather than answering it blank', async () => {
    // The discovery tool, and the one an agent reaches for first — its own description
    // says "use this to discover available hosts before running commands". It reads
    // `listAllProfiles()` and so never touched `getProfile`, which is how it came to
    // return a zero-length success on a server that had nothing configured.
    const { stderr, replies } = await introspect([call(3, 'list-connections')]);

    const refusal = replies.find((r) => r.id === 3);
    expect(refusal, `no tools/call reply. stderr: ${stderr}`).toBeDefined();
    expect(refusal.result?.isError, `list-connections did not refuse: ${JSON.stringify(refusal.result)}`).toBe(true);
    expect(JSON.stringify(refusal.result.content)).toMatch(/No config file found/);
  }, 30000);

  it('refuses a tool call that names a profile with the same explanation', async () => {
    // A client with a profile name baked into its MCP config is a common setup, and that
    // request takes the named branch of `getProfile`. It used to answer `Profile "prod"
    // not found` — telling the operator they mistyped a name when they have no config at
    // all, and omitting the config path this change exists to deliver.
    const { replies } = await introspect([call(3, 'run-command', { command: 'echo hi', profile: 'prod' })]);

    const refusal = replies.find((r) => r.id === 3);
    expect(refusal.result?.isError).toBe(true);
    expect(JSON.stringify(refusal.result.content)).toMatch(/No config file found/);
    expect(JSON.stringify(refusal.result.content)).not.toMatch(/not found/);
  }, 30000);

  it('says on stderr that it is unconfigured, naming the platform config path', async () => {
    // Starting quietly would be the real regression here: an operator who mistypes a flag
    // would get a server that looks healthy and fails once per call.
    const { stderr } = await introspect();
    expect(stderr).toMatch(/starting unconfigured/);
    expect(stderr).toMatch(/No config file found/);
  }, 30000);
});
