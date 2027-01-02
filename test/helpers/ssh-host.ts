import { connect as tcpConnect } from 'node:net';
import ssh2, { type ParsedKey } from 'ssh2';
import { ed25519KeyPair } from './ed25519.js';
import { fingerprintPublicKey } from '../../src/ssh/host-key.js';

const { Server, utils } = ssh2;
const hostKey = ed25519KeyPair().private;
const fingerprint = fingerprintPublicKey((utils.parseKey(hostKey) as ParsedKey).getPublicSSH());

/** One login on a server below: what it was asked for, in order, and whether it is still up. */
export interface Login { log: string[]; up: boolean }
export interface SshHost {
  port: number;
  /** Of its host key, as `trustedHostKey` takes it. */
  fingerprint: string;
  logins: Login[];
  /** TCP connections accepted, logged in or not. */
  connections(): number;
  close(): Promise<void>;
}

/** Read at each request, so a test can change them on a running host. */
export interface SshHostOptions {
  /** What it says it runs. Read once, at the start. */
  software?: string;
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
  /** Drop the link when a session channel is asked for, before anything is sent on it. */
  dropOnOpen?: boolean;
  /** How long after the client ends an sftp channel or a shell the host closes it, or never. */
  closeAfter?: number | 'never';
  /** How many terminal requests are still refused. */
  refusePty?: number;
  /** Answer a request to connect onwards after this many milliseconds, or never. */
  answerTcpip?: number | 'never';
}

/**
 * A host that accepts any key or password and records, per login, each `agent` (forwarding
 * asked for), `exec` and signal. `sleep` runs until it is signalled; everything else exits 0.
 * Over sftp every directory is empty.
 */
export async function sshHost(opts: SshHostOptions = {}): Promise<SshHost> {
  const logins: Login[] = [];
  const clients = new Set<{ end(): void }>();
  let connections = 0;
  // ssh2's server emits no 'signal' event once a command has started, so the request is read
  // from its debug line, by channel. Only the latest login runs `sleep` in these tests.
  const onSignal = new Map<number, (name: string) => void>();
  const debug = (line: string) => {
    const [, id, name] = /CHANNEL_REQUEST \(r:(\d+), signal: (\w+)\)/.exec(line) ?? [];
    if (name) onSignal.get(Number(id))?.(name);
  };
  const server = new Server({ hostKeys: [hostKey], debug, ident: opts.software ?? 'OpenSSH_10.3' }, (client) => {
    const login: Login = { log: [], up: true };
    connections++;
    clients.add(client);
    client.on('authentication', (ctx) => {
      if (opts.stallLogin) opts.stallLogin();
      else if (ctx.method === 'publickey' || ctx.method === 'password') ctx.accept();
      else ctx.reject(['publickey', 'password']);
    });
    client.on('ready', () => { logins.push(login); opts.onLogin?.(); });
    client.on('close', () => { login.up = false; clients.delete(client); });
    client.on('error', () => { /* the client hangs up mid-test */ });
    client.on('tcpip', (accept, _reject, info) => {
      login.log.push('tcpip');
      const run = () => {
        const out = tcpConnect(info.destPort, '127.0.0.1');
        out.on('error', () => {});
        const channel = accept();
        channel.on('error', () => {});
        channel.on('close', () => login.log.push('tcpip closed'));
        channel.pipe(out).pipe(channel);
      };
      if (opts.answerTcpip === undefined) run();
      else if (opts.answerTcpip !== 'never') setTimeout(run, opts.answerTcpip);
    });
    client.on('session', (accept) => {
      if (opts.dropOnOpen) return client.end();
      const session = accept();
      session.on('auth-agent', (ok, no) => {
        login.log.push('agent');
        if (opts.refuseForwarding) no?.(); else ok?.();
      });
      session.on('pty', (ok, no) => {
        if (!opts.refusePty) return ok?.();
        opts.refusePty--;
        login.log.push('pty refused');
        no?.();
      });
      session.on('sftp', (ok) => {
        login.log.push('sftp');
        const sftp = ok();
        sftp.on('OPENDIR', (id) => sftp.handle(id, Buffer.from('dir')));
        sftp.on('READDIR', (id) => sftp.status(id, utils.sftp.STATUS_CODE.EOF));
        sftp.on('CLOSE', (id) => sftp.status(id, utils.sftp.STATUS_CODE.OK));
        sftp.on('end', () => {
          if (opts.closeAfter === 'never') return;
          setTimeout(() => { login.log.push('sftp closed'); sftp.end(); }, opts.closeAfter ?? 0);
        });
      });
      session.on('shell', (ok) => {
        login.log.push('shell');
        const shell = ok();
        // Enough of a shell to complete the session handshake: it prints what `printf` joins.
        shell.on('data', (d: Buffer) => {
          const [, a, b] = /printf '%s%s\\n' '(\w+)' '([\w-]+)'/.exec(d.toString()) ?? [];
          if (a) shell.write(`${a}${b}\n`);
        });
        shell.on('end', () => {
          if (opts.closeAfter === 'never') return;
          setTimeout(() => { login.log.push('shell closed'); shell.exit(0); shell.end(); }, opts.closeAfter ?? 0);
        });
      });
      session.on('exec', (ok, no, info) => {
        login.log.push(`exec ${info.command}`);
        const run = () => {
          if (opts.failExec === 'refuse') return no?.();
          if (opts.failExec === 'hang up') return client.end();
          const channel = ok();
          if (!info.command.includes('sleep')) { channel.exit(0); channel.end(); return; }
          onSignal.set((channel as unknown as { incoming: { id: number } }).incoming.id, (name) => {
            login.log.push(`signal ${name}`);
            if (opts.ignore?.includes(name)) return;
            // Not at once: a host takes a moment to end a command.
            setTimeout(() => {
              login.log.push(login.up ? 'stopped' : 'link lost');
              channel.exit(130);
              channel.end();
            }, 50);
          });
        };
        if (opts.answerExec === undefined) run();
        else if (opts.answerExec !== 'never') setTimeout(run, opts.answerExec);
      });
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  return {
    port: (server.address() as { port: number }).port,
    fingerprint,
    logins,
    connections: () => connections,
    close: () => new Promise((resolve) => {
      for (const c of clients) c.end();
      server.close(() => resolve());
    }),
  };
}
