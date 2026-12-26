import { connect as tcpConnect } from 'node:net';
import ssh2 from 'ssh2';
import { ed25519KeyPair } from './ed25519.js';

const { Server } = ssh2;
const hostKey = ed25519KeyPair().private;

/** One login on a server below: what it was asked for, in order, and whether it is still up. */
export interface Login { log: string[]; up: boolean }
export interface SshHost {
  port: number;
  logins: Login[];
  /** TCP connections accepted, logged in or not. */
  connections(): number;
  close(): Promise<void>;
}

export interface SshHostOptions {
  refuseForwarding?: boolean;
  onLogin?: () => void;
  /** Called at the first authentication attempt; the login then never completes. */
  stallLogin?: () => void;
  /** Signals a `sleep` does not die to. */
  ignore?: string[];
  /** How the exec request is answered: at once, after this many milliseconds, or not at all. */
  answerExec?: number | 'never';
  /** Answer the exec request by refusing it, or by dropping the link. */
  failExec?: 'refuse' | 'hang up';
}

/**
 * A host that accepts any key and records, per login, each `agent` (forwarding asked for),
 * `exec` and signal. `sleep` runs until it is signalled; everything else exits 0.
 */
export async function sshHost(opts: SshHostOptions = {}): Promise<SshHost> {
  const logins: Login[] = [];
  const clients = new Set<{ end(): void }>();
  let connections = 0;
  // ssh2's server emits no 'signal' event once a command has started, so the request is read
  // from its debug line. Only the latest login runs `sleep` in these tests.
  let onSignal = (_name: string) => {};
  const debug = (line: string) => {
    const name = /CHANNEL_REQUEST \(r:\d+, signal: (\w+)\)/.exec(line)?.[1];
    if (name) onSignal(name);
  };
  const server = new Server({ hostKeys: [hostKey], debug }, (client) => {
    const login: Login = { log: [], up: true };
    connections++;
    clients.add(client);
    client.on('authentication', (ctx) => {
      if (opts.stallLogin) opts.stallLogin();
      else if (ctx.method === 'publickey') ctx.accept();
      else ctx.reject(['publickey']);
    });
    client.on('ready', () => { logins.push(login); opts.onLogin?.(); });
    client.on('close', () => { login.up = false; clients.delete(client); });
    client.on('error', () => { /* the client hangs up mid-test */ });
    client.on('tcpip', (accept, _reject, info) => {
      login.log.push('tcpip');
      const out = tcpConnect(info.destPort, '127.0.0.1');
      out.on('error', () => {});
      const channel = accept();
      channel.on('error', () => {});
      channel.on('close', () => login.log.push('tcpip closed'));
      channel.pipe(out).pipe(channel);
    });
    client.on('session', (accept) => {
      const session = accept();
      session.on('auth-agent', (ok, no) => {
        login.log.push('agent');
        if (opts.refuseForwarding) no?.(); else ok?.();
      });
      session.on('exec', (ok, no, info) => {
        login.log.push(`exec ${info.command}`);
        const run = () => {
          if (opts.failExec === 'refuse') return no?.();
          if (opts.failExec === 'hang up') return client.end();
          const channel = ok();
          if (!info.command.includes('sleep')) { channel.exit(0); channel.end(); return; }
          onSignal = (name) => {
            login.log.push(`signal ${name}`);
            if (opts.ignore?.includes(name)) return;
            // Not at once: a host takes a moment to end a command.
            setTimeout(() => {
              login.log.push(login.up ? 'stopped' : 'link lost');
              channel.exit(130);
              channel.end();
            }, 50);
          };
        };
        if (opts.answerExec === undefined) run();
        else if (opts.answerExec !== 'never') setTimeout(run, opts.answerExec);
      });
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  return {
    port: (server.address() as { port: number }).port,
    logins,
    connections: () => connections,
    close: () => new Promise((resolve) => {
      for (const c of clients) c.end();
      server.close(() => resolve());
    }),
  };
}
