import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'events';
import type { Profile } from '../../../src/types.js';
import { fakeSsh2Channel } from '../../helpers/fake-channel.js';
import { makeProfile } from '../../fixtures/profile.js';

/**
 * The cap must be applied to both streams, and the configured end must be the
 * one the caller receives. The helper's own tests cover the arithmetic; this
 * drives the real `exec()` path so a future edit cannot wire one stream or forget
 * the final trim.
 */

let stdoutChunks: (string | Buffer)[];
let stderrChunks: (string | Buffer)[];

beforeEach(() => {
  stdoutChunks = [];
  stderrChunks = [];
  vi.resetModules();
  vi.doMock('ssh2', () => {
    class FakeClient extends EventEmitter {
      connect() { setTimeout(() => this.emit('ready'), 0); return this; }
      exec(
        _cmd: string,
        _opts: unknown,
        cb: (err: Error | undefined, stream: unknown) => void,
      ) {
        const { channel } = fakeSsh2Channel();
        setTimeout(() => cb(undefined, channel), 0);
        // `exec()` attaches its listeners in the promise continuation, so the
        // data has to arrive on a later tick than the callback.
        setTimeout(() => {
          for (const chunk of stdoutChunks) channel.emit('data', typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
          for (const chunk of stderrChunks) channel.stderr.emit('data', typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
          channel.emit('close', 0, null);
        }, 1);
      }
      end() { /* nothing to tear down */ }
    }
    return { Client: FakeClient, default: { Client: FakeClient } };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.doUnmock('ssh2');
  vi.resetModules();
});

async function connect(overrides: Partial<Profile>) {
  const { SSHConnection } = await import('../../../src/ssh/connection.js');
  return new SSHConnection(
    makeProfile({ maxOutputBytes: 5, ...overrides }),
    { password: 'x' } as never,
    new Map(),
    'insecure',
  );
}

async function exec(overrides: Partial<Profile>) {
  return (await connect(overrides)).exec('cat /var/log/big.log', { timeoutMs: 30_000 });
}

describe('exec() applies the configured truncation to both streams', () => {
  // Each stream passes twice the cap mid-stream and ends between one and two caps, so
  // the append and the final trim each change the answer: skipping either, or wiring
  // a stream back to head mode, gives a different string.
  it('tail keeps the last bytes of stdout and stderr', async () => {
    stdoutChunks = ['AAAA', 'BBBB', 'CCCC', 'DD'];
    stderrChunks = ['ERR1', 'ERR2', 'ERR3', 'E4'];
    const result = await exec({ outputTruncation: 'tail' });
    expect(result.stdout).toBe('CCCDD');
    expect(result.stderr).toBe('RR3E4');
  });

  it('head keeps the start of both streams', async () => {
    stdoutChunks = ['AAAA', 'BBBB', 'CCCC', 'DD'];
    stderrChunks = ['ERR1', 'ERR2', 'ERR3', 'E4'];
    const result = await exec({ outputTruncation: 'head' });
    expect(result.stdout).toBe('AAAABBBB');
    expect(result.stderr).toBe('ERR1ERR2');
  });

  it('reads the mode per command, so a reload applies to the next one', async () => {
    stdoutChunks = ['AAAA', 'BBBB', 'CCCC', 'DD'];
    const conn = await connect({ outputTruncation: 'head' });
    expect((await conn.exec('cat x', { timeoutMs: 30_000 })).stdout).toBe('AAAABBBB');
    conn.replaceProfile({ ...conn.profile, outputTruncation: 'tail' });
    expect((await conn.exec('cat x', { timeoutMs: 30_000 })).stdout).toBe('CCCDD');
  });

  it('reports progress as data received, which never goes backwards', async () => {
    // Tail mode shrinks the buffer at each trim; MCP progress must only increase.
    let now = 0;
    vi.spyOn(Date, 'now').mockImplementation(() => (now += 1_000));
    stdoutChunks = ['AAAA', 'BBBB', 'CCCC', 'DD'];
    const reported: number[] = [];
    await (await connect({ outputTruncation: 'tail' })).exec('cat x', {
      timeoutMs: 30_000,
      onProgress: (bytes) => reported.push(bytes),
    });
    expect(reported).toEqual([4, 8, 12, 14]);
  });

  it('scrubs the literal secrets it is given from the progress tail', async () => {
    // Short and low-entropy on purpose: only the literal layer can catch it,
    // so a progress tail redacted with the entropy scan alone would carry it.
    let now = 0;
    vi.spyOn(Date, 'now').mockImplementation(() => (now += 1_000));
    stdoutChunks = ['line one\n', 'hunter22\n'];
    const tails: string[] = [];
    await (await connect({ maxOutputBytes: 1_000 })).exec('cat x', {
      timeoutMs: 30_000,
      literalSecrets: ['hunter22'],
      onProgress: (_bytes, tail) => tails.push(tail),
    });
    expect(tails.at(-1)).toBe('[REDACTED:secret:8]');
  });
});


describe('exec() discloses every omitted part of command output', () => {
  it('reports tail loss in both streams and renders a visible warning', async () => {
    stdoutChunks = ['AAAA', 'BBBB', 'CCCC', 'DD'];
    stderrChunks = ['ERR1', 'ERR2', 'ERR3', 'E4'];
    const result = await exec({ outputTruncation: 'tail' });
    expect(result.truncation).toEqual({
      mode: 'tail', stdoutOmittedChars: 9, stderrOmittedChars: 9,
    });
    const { commandOutput } = await import('../../../src/tools/results.js');
    const output = commandOutput(result);
    expect(output.content[0].text).toContain(
      '[output truncated: stdout omitted 9 characters from the start; stderr omitted 9 characters from the start]',
    );
    expect(output.content[0].text).toContain('CCCDD');
    expect(output.content[0].text).toContain('RR3E4');
    expect(output.isError).toBeUndefined();
  });

  it('reports head loss without changing the historical retained output', async () => {
    stdoutChunks = ['AAAA', 'BBBB', 'CCCC', 'DD'];
    stderrChunks = ['ERR1', 'ERR2', 'ERR3', 'E4'];
    const result = await exec({ outputTruncation: 'head' });
    expect(result.stdout).toBe('AAAABBBB');
    expect(result.truncation).toEqual({
      mode: 'head', stdoutOmittedChars: 6, stderrOmittedChars: 6,
    });
    const { commandOutput } = await import('../../../src/tools/results.js');
    expect(commandOutput(result).content[0].text).toContain(
      '[output truncated: stdout omitted 6 characters from the end; stderr omitted 6 characters from the end]',
    );
  });

  it('accounts for line-boundary trimming and only reports the affected stream', async () => {
    stdoutChunks = ['ok'];
    stderrChunks = ['abc\n123\nX'];
    const result = await exec({ outputTruncation: 'tail', maxOutputBytes: 6 });
    expect(result.stderr).toBe('123\nX');
    expect(result.truncation).toEqual({
      mode: 'tail', stdoutOmittedChars: 0, stderrOmittedChars: 4,
    });
    const { commandOutput } = await import('../../../src/tools/results.js');
    expect(commandOutput(result).content[0].text).toContain(
      '[output truncated: stderr omitted 4 characters from the start]',
    );
  });

  it('does not claim output was omitted at the exact cap or when head retains a whole chunk', async () => {
    stdoutChunks = ['abcde'];
    stderrChunks = ['abcdefgh'];
    const result = await exec({ outputTruncation: 'head' });
    expect(result.stdout).toBe('abcde');
    expect(result.stderr).toBe('abcdefgh');
    expect(result.truncation).toBeUndefined();
    const { commandOutput } = await import('../../../src/tools/results.js');
    expect(commandOutput(result).content[0].text).not.toContain('output truncated');
  });

  it('keeps the omission notice after the final exit status on a failed command', async () => {
    stdoutChunks = ['AAAA', 'BBBB'];
    const result = await exec({ outputTruncation: 'tail' });
    const { commandOutput } = await import('../../../src/tools/results.js');
    const output = commandOutput({ ...result, exitCode: 7 });
    expect(output.isError).toBe(true);
    expect(output.content[0].text).toContain('[exit 7]');
    expect(output.content[0].text).toMatch(/\[output truncated: stdout omitted 3 characters from the start\]$/);
  });

  it('counts UTF-16 code units, not bytes, so multi-byte output is not overcounted', async () => {
    // 'é' is two bytes and one character; '😀' is four bytes and two characters (a surrogate pair).
    stdoutChunks = ['ééé', 'ééé'];
    stderrChunks = ['😀😀😀'];
    const result = await exec({ outputTruncation: 'tail' });
    expect(result.stdout).toBe('ééééé');
    expect(result.stderr).toBe('😀😀');
    expect(result.truncation).toEqual({
      mode: 'tail', stdoutOmittedChars: 1, stderrOmittedChars: 2,
    });
  });
});


describe('exec() withholds incomplete credential-bearing streams', () => {
  for (const mode of ['head', 'tail'] as const) {
    it(`withholds each over-budget stream in ${mode} mode`, async () => {
      stdoutChunks = ['abc', 'def', 'ghi'];
      stderrChunks = ['123', '456'];
      const result = await (await connect({ outputTruncation: mode })).exec('cat x', {
        suppressTruncatedOutput: true,
      });
      expect(result.stdout).toMatch(/^\[Output withheld:/);
      expect(result.stderr).toMatch(/^\[Output withheld:/);
      expect(result.stdout).not.toContain('abc');
      expect(result.stderr).not.toContain('456');
    });
  }

  it('preserves a complete stream independently of an over-budget stream', async () => {
    stdoutChunks = ['123', '45'];
    stderrChunks = ['abcdef'];
    const result = await (await connect({ outputTruncation: 'tail' })).exec('cat x', {
      suppressTruncatedOutput: true,
    });
    expect(result.stdout).toBe('12345');
    expect(result.stderr).toMatch(/^\[Output withheld:/);
  });

  it('reassembles UTF-8 split across chunks and keeps progress free of output', async () => {
    const bytes = Buffer.from('päss');
    stdoutChunks = [bytes.subarray(0, 2), bytes.subarray(2)];
    stderrChunks = stdoutChunks;
    const progress: string[] = [];
    const result = await (await connect({})).exec('cat x', {
      suppressTruncatedOutput: true,
      onProgress: (_bytes, message) => progress.push(message),
    });
    expect(result.stdout).toBe('päss');
    expect(result.stderr).toBe('päss');
    expect(progress.length).toBeGreaterThan(0);
    expect(progress.every(message => message === 'Privileged command output withheld until completion.')).toBe(true);
  });
});
