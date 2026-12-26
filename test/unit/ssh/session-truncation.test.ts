import { describe, it, expect, vi } from 'vitest';
import { EventEmitter } from 'events';
import type { ClientChannel } from 'ssh2';
import { InteractiveSession } from '../../../src/ssh/session.js';
import { commandOutput } from '../../../src/tools/results.js';

/**
 * A command run inside an interactive session keeps the last 2,097,152 characters
 * of what the terminal printed. Plain exec results have said since #371 when the
 * cap dropped output; a session run dropped the start without a word. These tests
 * drive `InteractiveSession.run` with a fake channel that answers in chunks, the
 * way ssh2 delivers a long output.
 */

const SESSION_BUFFER = 2 * 1_048_576;
const CHUNK = 65_536;

function fakeChannel() {
  const writes: string[] = [];
  const channel = Object.assign(new EventEmitter(), {
    writes,
    write: vi.fn((chunk: unknown) => { writes.push(String(chunk)); return true; }),
    signal: vi.fn(() => true),
    end: vi.fn(),
    close: vi.fn(),
    stderr: new EventEmitter(),
  });
  return channel;
}

/** Answer the last written command: begin marker, output, trailer, in `CHUNK`-sized pieces. */
function answer(channel: ReturnType<typeof fakeChannel>, output: string, cwd = '/srv') {
  const line = channel.writes[channel.writes.length - 1];
  const begin = /printf '%s%s\\n' '([^']+)' '([^']+)'/.exec(line);
  const end = /printf '%s%s__%s__%s\\n' '([^']+)' '([^']+)'/.exec(line);
  if (!begin || !end) throw new Error(`no markers in written line: ${line}`);
  const stream = `${begin[1]}${begin[2]}\n${output}\n${end[1]}${end[2]}__0__${cwd}\n`;
  for (let i = 0; i < stream.length; i += CHUNK) {
    channel.emit('data', Buffer.from(stream.slice(i, i + CHUNK)));
  }
}

/** `count` fixed-width lines, each findable by its number. */
function lines(count: number): string {
  const out: string[] = [];
  for (let i = 0; i < count; i++) out.push(`line-${String(i).padStart(6, '0')} ${'x'.repeat(51)}`);
  return out.join('\n');
}

function session() {
  const channel = fakeChannel();
  const sess = new InteractiveSession('id-1', 'work', 'prod', channel as unknown as ClientChannel, 60_000);
  return { channel, sess };
}

describe('session run output past the session buffer', () => {
  it('reports no truncation when the output fits', async () => {
    const { channel, sess } = session();
    const output = lines(1000);
    const pending = sess.run('cat small', 2_000);
    answer(channel, output);
    const result = await pending;

    expect(result.stdout).toBe(output);
    expect(result.truncation).toBeUndefined();
    expect((commandOutput(result).content[0] as { text: string }).text).not.toContain('[output truncated');
  });

  it('says how much it dropped from the start, and the count adds up', async () => {
    const { channel, sess } = session();
    const output = lines(40_000);          // 2,559,999 characters, past the buffer
    expect(output.length).toBeGreaterThan(SESSION_BUFFER);
    const pending = sess.run('cat big', 2_000);
    answer(channel, output);
    const result = await pending;

    // What came back is the end of the output, and the count is exactly the rest.
    expect(output.endsWith(result.stdout)).toBe(true);
    expect(result.truncation).toEqual({
      mode: 'tail',
      stdoutOmittedChars: output.length - result.stdout.length,
      stderrOmittedChars: 0,
    });
    expect((commandOutput(result).content[0] as { text: string }).text).toContain(
      `[output truncated: stdout omitted ${output.length - result.stdout.length} characters from the start]`,
    );
  });

  it('starts what it keeps at a whole line', async () => {
    // The redactor's name-keyed layer reads the name left of `=`; a cut through
    // `DB_PASSWORD=...` that left `SSWORD=...` would pass the value unmasked. Plain
    // exec's tail mode starts at a line for that reason, and so does a session run.
    const { channel, sess } = session();
    const output = lines(40_000);
    const pending = sess.run('cat big', 2_000);
    answer(channel, output);
    const result = await pending;

    expect(result.stdout.split('\n')[0]).toMatch(/^line-\d{6} x{51}$/);
  });

  it('finds the trailer after a long output even when the working directory is long', async () => {
    // Once the buffer was trimmed, the search for the trailer started from where the
    // untrimmed buffer had ended, so a trailer longer than its small overlap was
    // never seen and the run waited for its timeout.
    const { channel, sess } = session();
    const output = lines(40_000);
    const pending = sess.run('cat big', 2_000);
    answer(channel, output, `/srv/${'deeply/nested/'.repeat(8)}project`);
    const result = await pending;

    expect(result.exitCode).toBe(0);
    expect(result.cwd).toBe(`/srv/${'deeply/nested/'.repeat(8)}project`);
  });
});
